from test_platform import system
import json
import pytest
from pydantic import ValidationError
from azee.schemas import CustomPattern, PolicyInput
from azee.detection import count_qualified_matches, evaluate


def pattern(**changes):
    return CustomPattern(name="Account", pattern=r"\b[0-9]{9}\b", context_keywords=["account"], **changes).model_dump()


def count(text, **changes):
    return count_qualified_matches(pattern(**changes), text, lambda: None)


def test_context_direction_and_all():
    assert count("Account 123456789", context_direction="before") == 1
    assert count("123456789 account", context_direction="before") == 0
    assert count("123456789 account", context_direction="after") == 1
    item = pattern(context_match="all")
    item["context_keywords"] = ["account", "customer"]
    assert count_qualified_matches(item, "customer account 123456789", lambda: None) == 1
    assert count_qualified_matches(item, "account 123456789", lambda: None) == 0


def test_exclusions_are_local_whole_terms_and_fenced():
    assert count("test account 123456789", context_excluded_keywords=["test"]) == 0
    assert count("contest account 123456789", context_excluded_keywords=["test"]) == 1
    assert count("test\faccount 123456789", context_excluded_keywords=["test"]) == 1
    assert count("account\f123456789") == 0
    assert count("account 123456789", context_distance=1) == 1
    assert count("account  123456789", context_distance=1) == 0


def decision(text, **changes):
    body = PolicyInput(name="Terms", keywords=["secret"], action="block", mode="enforce", **changes).model_dump()
    return evaluate([dict(body, id="p", version=1)], {"text": text}, b"k" * 32)


def test_dictionary_backcompat_and_local_exclusions():
    assert decision("secretary")["matched"]
    assert not decision("secretary", keyword_match="whole_term")["matched"]
    assert decision("secret", keyword_match="whole_term")["matched"]
    assert not decision("sample secret", keyword_exclusions=["sample"])["matched"]
    assert decision("sample\fsecret", keyword_exclusions=["sample"])["matched"]
    assert decision("sample secret " + "x" * 120 + " secret", keyword_exclusions=["sample"])["findings"][-1]["count"] == 1


def test_checks_are_metadata_only():
    body = PolicyInput(name="Private", custom_patterns=[pattern(context_match="all")], mode="enforce", action="block").model_dump()
    result = evaluate([dict(body, id="p", version=1)], {"text": "account 123456789"}, b"k" * 32)
    checks = next(f for f in result["findings"] if f["detector"] == "custom")["detection_checks"]
    assert checks["required_keywords_count"] == 1
    assert "123456789" not in json.dumps(result)
    assert "account" not in json.dumps(checks)


def test_bad_controls_rejected():
    with pytest.raises(ValidationError):
        pattern(context_direction="sideways")
    with pytest.raises(ValidationError):
        pattern(context_excluded_keywords=[" "])


def test_unicode_normalization_keeps_source_offsets():
    from azee.detection import literal_spans
    item = pattern()
    item["context_keywords"] = ["caf\u00e9"]
    text = "cafe\u0301 123456789"
    spans = []
    assert count_qualified_matches(item, text, lambda: None, spans) == 1
    assert text[slice(*spans[0])] == "123456789"
    assert list(literal_spans(text, "caf\u00e9")) == [(0, 5)]
    assert list(literal_spans("Stra\u00dfe", "STRASSE")) == [(0, 6)]


@pytest.mark.parametrize("method", ["native", "ocr"])
@pytest.mark.parametrize("channel", ["managed_transfer", "discovery", "upload_gateway"])
def test_same_context_policy_with_source_metadata(method, channel):
    body = PolicyInput(name="Context", custom_patterns=[pattern(context_direction="before")], mode="enforce", action="block").model_dump()
    text = "account 123456789"
    event = {"text": text, "channel": channel, "extraction": {"inspection_status": "inspected", "segments": [{"start": 0, "end": len(text), "method": method, "source": {"page": 2}, "confidence": 0.9 if method == "ocr" else None}]}}
    result = evaluate([dict(body, id="p", version=1)], event, b"k" * 32)
    assert result["action"] == "block"
    finding = next(f for f in result["findings"] if f["detector"] == "custom")
    assert finding["locations"][0]["source"] == {"page": 2}
    assert "123456789" not in json.dumps(result)


def test_advanced_controls_linked_propagation(system):
    from test_classification_management import library, find, linked, editable
    _, client, headers = system
    original = find(library(client, headers))
    created = client.post("/api/policies", headers=headers, json={"name": "Linked context", "custom_patterns": [linked(original)]})
    assert created.status_code == 201
    updated = editable(original) | {"context_keywords": ["employee", "customer"], "context_match": "all", "context_direction": "before", "context_excluded_keywords": ["sample"]}
    response = client.put("/api/classification-library/definitions/employee_id", headers=headers, json={"revision": 0, "definition": updated})
    assert response.status_code == 200, response.text
    row = next(p for p in client.get("/api/policies", headers=headers).json()["items"] if p["id"] == created.json()["id"])
    assert row["version"] == 2
    for field in ("context_match", "context_direction", "context_excluded_keywords"):
        assert row["custom_patterns"][0][field] == updated[field]


def test_advanced_controls_simulation_discovery_gateway(system):
    from test_platform import enroll, event
    _, client, headers = system
    policy = {"name": "Advanced account", "priority": 0, "action": "block", "mode": "enforce", "custom_patterns": [pattern(context_match="all", context_direction="before", context_excluded_keywords=["sample"])]}
    policy["custom_patterns"][0]["context_keywords"] = ["account", "customer"]
    assert client.post("/api/policies", headers=headers, json=policy).status_code == 201
    _, device, _ = enroll(client, headers)
    for i, (text, expected) in enumerate([("customer account 123456789", True), ("sample customer account 123456789", False), ("account 123456789", False)]):
        response = client.post("/api/policies/test", headers=headers, json={"policy": policy, "text": text})
        assert response.status_code == 200 and response.json()["matched"] is expected
        reported = client.post("/api/agent/events", headers=device, json=event(text=text, channel="discovery", file_path=f"fixture/context-{i}.txt", enforcement="observed"))
        assert reported.status_code == 200
        uploaded = client.post("/api/gateway/upload", headers=headers, files={"file": ("account.txt", text.encode(), "text/plain")})
        assert uploaded.status_code == (403 if expected else 200), uploaded.text
    rows = client.get("/api/discovery", headers=headers).json()["items"]
    assert next(r for r in rows if r["path"] == "fixture/context-0.txt")["classifications"] == ["Account"]
    assert next(r for r in rows if r["path"] == "fixture/context-1.txt")["classifications"] == []

def test_casefold_expansion_respects_exact_context_gap():
    from azee.detection import near_term
    assert near_term('STRASSE:123456789','Straße',8,17,1,'before')
    assert not near_term('STRASSE::123456789','Straße',9,18,1,'before')
