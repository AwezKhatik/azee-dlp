import subprocess
import sys

import pytest
from pydantic import ValidationError

from azee.detection import InspectionError, evaluate
from azee.patterns import PatternError, compile_pattern, count_pattern_matches
from azee.schemas import CustomPattern, PolicyInput


@pytest.mark.parametrize("pattern", [r"(?=secret)secret", r"(?<=id:)\d+", r"(secret)\1", "["])
def test_unsupported_patterns_are_rejected_consistently(pattern):
    with pytest.raises(PatternError, match="RE2"):
        compile_pattern(pattern)
    with pytest.raises(ValidationError, match="RE2"):
        CustomPattern(name="test", pattern=pattern)


def test_case_insensitive_matching_counts_redacted_and_bounded():
    assert count_pattern_matches(r"\bEMP-[0-9]{4}\b", "emp-1234 EMP-5678 xemp-1111") == 2
    assert count_pattern_matches("token", "TOKEN " * 200) == 100
    assert count_pattern_matches("a*", "bbb") == 4
    policy = PolicyInput(name="Employee IDs", mode="enforce", action="block",
                         custom_patterns=[{"name": "Employee ID", "pattern": r"\bEMP-[0-9]{4}\b"}]).model_dump()
    result = evaluate([policy], {"text": "emp-1234 EMP-5678"}, b"test")
    assert result["action"] == "block"
    assert result["findings"] == [{"detector": "custom", "label": "Employee ID", "count": 2, "masked": "[redacted]", "detection_checks": {"context_mode": "any", "direction": "both", "required_keywords_count": 0, "excluded_keywords_count": 0, "validator": "none", "min_matches": 1}}]


def test_pathological_backtracking_expression_finishes_in_separate_process():
    # A timeout kills the subprocess if an accidental backtracking fallback returns.
    result = subprocess.run([sys.executable, "-c",
        "from azee.patterns import count_pattern_matches; "
        "assert count_pattern_matches('(a+)+$', 'a' * 1000000 + '!') == 0"],
        capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr


def test_incompatible_stored_policy_fails_closed():
    policy = PolicyInput(name="Legacy", custom_patterns=[{"name": "Legacy", "pattern": "ok"}]).model_dump()
    policy["custom_patterns"][0]["pattern"] = r"secret(?=value)"
    with pytest.raises(InspectionError, match="RE2.*transfer must not proceed"):
        evaluate([policy], {"text": "ordinary"}, b"test")


def custom_result(text, **options):
    policy = PolicyInput(name="Context rule", mode="enforce", action="block", custom_patterns=[
        {"name": "Context finding", "pattern": r"\bID-[0-9]{3}\b", **options}]).model_dump()
    return evaluate([policy], {"text": text}, b"test")


def test_ocr_spatial_regions_do_not_share_proximity_context():
    options = dict(context_keywords=["account"], context_distance=1000)
    assert custom_result("Account:\nID-123", **options)["matched"]
    assert not custom_result("Account:\fID-123", **options)["matched"]
    assert not custom_result("ID-123\fAccount", **options)["matched"]
    policy = PolicyInput(name="Across regions", custom_patterns=[
        {"name": "Boundary", "pattern": "ID-.*123"}]).model_dump()
    assert not evaluate([policy], {"text": "ID-\f123"}, b"test")["matched"]


@pytest.mark.parametrize("text,distance,matched", [
    ("ACCOUNT: ID-123", 2, True), ("ACCOUNT: ID-123", 1, False),
    ("ID-123: account", 2, True), ("ID-123: account", 1, False),
    ("accountID-123", 0, False), ("account-ID-123", 1, True),
    ("subaccount: ID-123", 10, False), ("accounting: ID-123", 10, False),
    ("ID-123", 100, False), ("ID-123: account", 0, False),
])
def test_context_whole_term_case_and_exact_gap(text, distance, matched):
    result = custom_result(text, context_keywords=["account"], context_distance=distance)
    assert result["matched"] is matched


def test_context_zero_gap_punctuation_and_any_phrase():
    assert custom_result("[ID-123", context_keywords=["missing", "["], context_distance=0)["matched"]
    assert custom_result("Account number: ID-123", context_keywords=["account number"], context_distance=2)["matched"]


def test_threshold_only_counts_qualified_candidates_and_hides_below_threshold():
    options = dict(context_keywords=["account"], context_distance=2, min_matches=2)
    result = custom_result("account: ID-123 unrelated ID-456", **options)
    assert not result["matched"] and not result["findings"]
    result = custom_result("account: ID-123 account: ID-456", **options)
    assert result["matched"] and result["findings"][0]["count"] == 2
    assert "ID-123" not in str(result["findings"])


@pytest.mark.parametrize("validator,pattern,good,bad", [
    ("ipv4", r"[0-9.]+", "192.168.1.1", "999.168.1.1"),
    ("ipv4", r"[0-9.]+", "127.0.0.1", "127.00.0.1"),
    ("ssn", r"[0-9-]+", "123-45-6789", "000-45-6789"),
    ("ssn", r"[0-9-]+", "123456789", "666456789"),
    ("ssn", r"[0-9-]+", "123456789", "123000000"),
    ("luhn", r"[0-9 -]+", "4111 1111 1111 1111", "4111 1111 1111 1112"),
])
def test_candidate_validation(validator, pattern, good, bad):
    assert custom_result(good, pattern=pattern, validator=validator)["matched"]
    assert not custom_result(bad, pattern=pattern, validator=validator)["matched"]


@pytest.mark.parametrize("options", [
    {"context_keywords": [" "]}, {"context_keywords": ["a" * 81]},
    {"context_keywords": ["a"] * 21}, {"context_distance": -1},
    {"context_distance": 1001}, {"min_matches": 0}, {"min_matches": 101},
    {"validator": "unknown"},
])
def test_custom_options_validation(options):
    with pytest.raises(ValidationError):
        CustomPattern(name="test", pattern="x", **options)


def test_candidate_budget_fails_closed_instead_of_skipping_later_valid_match(monkeypatch):
    monkeypatch.setattr("azee.detection.MAX_CUSTOM_CANDIDATES", 2)
    with pytest.raises(InspectionError, match="budget exceeded.*transfer must not proceed"):
        custom_result("ID-001 ID-002 account: ID-003", context_keywords=["account"], context_distance=2)


def test_custom_time_budget_fails_closed(monkeypatch):
    monkeypatch.setattr("azee.detection.CUSTOM_PATTERN_SECONDS", -1)
    with pytest.raises(InspectionError, match="budget exceeded.*transfer must not proceed"):
        custom_result("no candidates")


def test_context_across_ocr_lines_preserves_source_locations():
    text = "Account number:\n123456789"
    policy = PolicyInput(name="Account", custom_patterns=[{"name": "Account", "pattern": r"\b[0-9]{9}\b", "context_keywords": ["account number"], "context_distance": 40}]).model_dump()
    extraction = {"inspection_status": "inspected", "segments": [
        {"id": "a", "method": "ocr", "source": {"page": 3}, "start": 0, "end": 15, "confidence": .9},
        {"id": "b", "method": "ocr", "source": {"page": 3}, "start": 16, "end": len(text), "confidence": .8}]}
    result = evaluate([policy], {"text": text, "extraction": extraction}, b"test")
    assert result["matched"]
    assert result["findings"][0]["locations"][0]["source"] == {"page": 3}
    assert result["findings"][0]["locations"][0]["confidence"] == .8


@pytest.mark.parametrize("action", ["block", "warn"])
def test_incomplete_fail_open_never_overrides_matched_enforcement(action):
    policy = PolicyInput(name="Sensitive", mode="enforce", action=action, keywords=["sensitive"]).model_dump()
    decision = evaluate([policy], {"text": "sensitive", "extraction": {"inspection_status": "partial"}, "_inspection_failure_mode": "open", "_inspection_failure_max_risk": 100}, b"test")
    assert decision["action"] == "block"
    assert decision["inspection_complete"] is False
    assert decision["severity"] in {"high", "critical"}


@pytest.mark.parametrize("method", ["native", "ocr"])
def test_keyword_and_exact_value_locations_are_private(method):
    import json
    from azee.detection import digest_value
    text = "Public\fProject Aurora account 123456789"
    segment = {"id": "one", "method": method, "source": {"page": 2}, "start": 7, "end": len(text), "confidence": .95 if method == "ocr" else None}
    policy = PolicyInput(name="Records", keywords=["Project Aurora"]).model_dump()
    policy["exact_hashes"] = [{"hash": digest_value(b"test", "account 123456789"), "words": 2}]
    result = evaluate([policy], {"text": text, "extraction": {"inspection_status": "inspected", "segments": [segment]}}, b"test")
    for kind in ("keyword", "exact_match"):
        finding = next(f for f in result["findings"] if f["detector"] == kind)
        assert finding["locations"][0]["source"] == {"page": 2}
        assert finding["locations"][0]["method"] == method
        assert "123456789" not in json.dumps(finding)
        assert "Aurora" not in json.dumps(finding)
    policy["keywords"] = []
    policy["exact_hashes"] = [{"hash": digest_value(b"test", "Public Project"), "words": 2}]
    assert not evaluate([policy], {"text": text}, b"test")["matched"]
