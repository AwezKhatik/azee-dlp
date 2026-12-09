"""Bounded deterministic inspection. Never persist matched raw values."""
import hashlib
import hmac
import re
import time
import ipaddress
import unicodedata
from itertools import islice
from pathlib import Path
from urllib.parse import urlsplit
import regex
from .patterns import PatternError, compile_pattern

MAX_CUSTOM_CANDIDATES = 10000
CUSTOM_PATTERN_SECONDS = 0.1

DETECTORS = [
    {"id": "payment_card", "label": "Payment card", "description": "13–19 digit payment-card candidate validated with Luhn; not proof of a real account."},
    {"id": "email", "label": "Email address", "description": "Email-like personal identifiers."},
    {"id": "ssn", "label": "US social security number", "description": "Formatted US SSN candidates with basic invalid-range exclusions."},
    {"id": "health", "label": "Health information", "description": "Health context plus patient/member identifiers; heuristic, not clinical classification."},
    {"id": "secret", "label": "Credentials & secrets", "description": "Private keys, AWS access identifiers and token/password assignments."},
    {"id": "source_code", "label": "Source code", "description": "Source extensions plus programming constructs; contextual heuristic."},
    {"id": "confidential", "label": "Confidential documents", "description": "Explicit confidential, trade secret and internal-only markings."},
]
KNOWN = {d["id"] for d in DETECTORS}


class InspectionError(ValueError):
    def __init__(self, message, code="extraction_failed"):
        super().__init__(message)
        self.code = code


def extraction_failure_code(error):
    code = getattr(error, "code", None)
    return code if isinstance(code, str) and code in {"ocr_timeout", "ocr_resource_limit", "ocr_input_limit", "ocr_worker_busy", "ocr_runtime_unavailable", "unsupported_format"} else "extraction_failed"


def digest_value(key, value):
    return hmac.new(key, " ".join(value.casefold().split()).encode(), hashlib.sha256).hexdigest()


def prepare_policy(body, key, old=None):
    result = dict(body)
    unknown = set(result["conditions"]["detectors"]) - KNOWN
    if unknown:
        raise ValueError("Unknown detectors: " + ", ".join(sorted(unknown)))
    values = result.pop("exact_values", None)
    result["exact_hashes"] = old.get("exact_hashes", []) if values is None and old else []
    if values is not None:
        if any(len(x.split()) > 16 for x in values):
            raise ValueError("Exact values support at most 16 words per value")
        result["exact_hashes"] = [{"hash": digest_value(key, x), "words": len(x.split())} for x in values]
    if (result['conditions'].get('classification_label_ids') or result['conditions'].get('classification_levels')) and result.get('action') == 'allow':
        raise ValueError('Label claims cannot grant allow exceptions')
    if not any((result["conditions"]["detectors"], result["keywords"], result["custom_patterns"], result["fingerprints"], result["exact_hashes"], result.get("protected_document_ids"), result.get("edm_rules"), result['conditions'].get('classification_label_ids'), result['conditions'].get('classification_levels'))):
        raise ValueError("A policy needs at least one detector, keyword, pattern, exact value or fingerprint")
    return result


def public_policy(body):
    result = {k: v for k, v in body.items() if k not in ("exact_hashes", "exact_values") and not k.startswith("_")}
    result["exact_match_count"] = len(body.get("exact_hashes", []))
    return result


def luhn(value):
    digits = [int(x) for x in value if x.isdigit() and x.isascii()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) < 2:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        n = digit * 2 if i % 2 else digit
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def count_matches(pattern, text):
    try:
        count = 0
        for _ in regex.finditer(pattern, text, flags=regex.I, timeout=0.04):
            count += 1
            if count >= 100:
                break
        return count
    except TimeoutError:
        raise InspectionError("Pattern inspection exceeded the safety deadline; transfer must not proceed")


def valid_candidate(value, validator):
    """Validate whole candidates, never extract a valid substring from invalid data."""
    if validator == "none":
        return True
    if validator == "luhn":
        return bool(re.fullmatch(r"[0-9]+(?:[ -][0-9]+)*", value)) and luhn(value)
    if validator == "ssn":
        if not re.fullmatch(r"(?:[0-9]{9}|[0-9]{3}-[0-9]{2}-[0-9]{4})", value):
            return False
        digits = value.replace("-", "")
        return digits[:3] not in {"000", "666"} and digits[0] != "9" and digits[3:5] != "00" and digits[5:] != "0000"
    if validator == "ipv4":
        try:
            ipaddress.IPv4Address(value)
            return True
        except ipaddress.AddressValueError:
            return False
    raise PatternError("Unknown custom pattern validator")


def whole_term(text, start, end):
    def word(char):
        return char.isalnum() or char == "_" or unicodedata.category(char).startswith("M")
    return (not word(text[start]) or start == 0 or not word(text[start - 1])) and (not word(text[end - 1]) or end == len(text) or not word(text[end]))


def literal_spans(text, term, left=0, right=None):
    """NFC matching with source offsets retained for provenance and distances."""
    right = len(text) if right is None else right
    value = text[left:right]
    term = unicodedata.normalize("NFC", term).casefold()
    starts, ends = [], []
    if not value.isascii():
        pieces = []
        try:
            for cluster in regex.finditer(r"\X", value, timeout=0.1):
                piece = unicodedata.normalize("NFC", cluster.group()).casefold()
                pieces.append(piece)
                starts.extend([cluster.start()] * len(piece))
                ends.extend([cluster.end()] * len(piece))
        except TimeoutError:
            raise InspectionError("Literal normalization exceeded the safety deadline") from None
        value = "".join(pieces)
    for match in re.finditer(re.escape(term), value, re.I):
        a, b = match.span()
        yield (left + starts[a], left + ends[b - 1]) if starts else (left + a, left + b)


def near_term(text, term, start, end, distance, direction="both"):
    # Fence each visual/document region; an exclusion cannot disable another page.
    left = text.rfind("\f", 0, start) + 1
    right = text.find("\f", end)
    right = len(text) if right < 0 else right
    padding = max(len(unicodedata.normalize("NFD", term)), len(unicodedata.normalize("NFD", term.casefold())))
    regions = []
    if direction in {"both", "before"}:
        regions.append((max(left, start - distance - padding), start))
    if direction in {"both", "after"}:
        regions.append((end, min(right, end + distance + padding)))
    for a, b in regions:
        for x, y in literal_spans(text, term, a, b):
            gap = start - y if y <= start else x - end
            if gap <= distance and whole_term(text, x, y):
                return True
    return False


def count_qualified_matches(item, text, budget, spans=None):
    """RE2 candidates followed by bounded validators and literal context checks."""
    compiled = compile_pattern(item["pattern"])
    validator = item.get("validator", "none")
    if validator not in {"none", "luhn", "ssn", "ipv4"}:
        raise PatternError("Unknown custom pattern validator")
    distance = item.get("context_distance", 100)
    keywords = item.get("context_keywords", [])
    threshold = item.get("min_matches", 1)
    if (type(distance) is not int or not 0 <= distance <= 1000
            or type(threshold) is not int or not 1 <= threshold <= 100
            or not isinstance(keywords, list) or len(keywords) > 20
            or any(not isinstance(word, str) or not word.strip() or len(word) > 80 for word in keywords)):
        raise PatternError("Invalid stored custom pattern options")
    mode = item.get("context_match", "any")
    direction = item.get("context_direction", "both")
    excluded = item.get("context_excluded_keywords", [])
    if mode not in {"any", "all"} or direction not in {"both", "before", "after"} or not isinstance(excluded, list) or len(excluded) > 20 or any(not isinstance(w, str) or not w.strip() or len(w) > 80 for w in excluded):
        raise PatternError("Invalid stored context controls")
    deadline = time.monotonic() + CUSTOM_PATTERN_SECONDS
    count = 0
    def has_context(start, end):
        present = [near_term(text, word, start, end, distance, direction) for word in keywords]
        return (not present or (all(present) if mode == "all" else any(present))) and not any(near_term(text, word, start, end, distance, "both") for word in excluded)
    for scanned, match in enumerate(compiled.finditer(text), 1):
        budget()
        if scanned > MAX_CUSTOM_CANDIDATES or time.monotonic() > deadline:
            raise PatternError("Custom pattern candidate or time budget exceeded")
        if "\f" not in match.group() and valid_candidate(match.group(), validator) and has_context(*match.span()):
            if spans is not None:
                spans.append(match.span())
            count += 1
            if count >= 100:
                break
    budget()
    if time.monotonic() > deadline:
        raise PatternError("Custom pattern time budget exceeded")
    return count


def classify(text, filename=""):
    findings = []
    def add(kind, count):
        if count:
            findings.append({"detector": kind, "label": next(d["label"] for d in DETECTORS if d["id"] == kind), "count": min(count, 100), "masked": "[redacted]"})
    try:
        cards = regex.finditer(r"(?<!\d)(?:[0-9][ -]?){12,18}[0-9](?!\d)", text, timeout=0.04)
        count = 0
        for candidate in cards:
            count += luhn(candidate.group())
            if count >= 100:
                break
        add("payment_card", count)
    except TimeoutError:
        raise InspectionError("Payment inspection exceeded the safety deadline; transfer must not proceed")
    add("email", count_matches(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", text))
    add("ssn", count_matches(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", text))
    add("secret", count_matches(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[A-Z0-9]{16}\b|(?:api[_ -]?key|secret|password|access[_ -]?token)\s*[:=]\s*[\"']?[A-Z0-9_+/=-]{12,}", text))
    if count_matches(r"\b(patient|medical record|member id|diagnosis)\b", text):
        add("health", count_matches(r"\b(diagnosis|prescription|patient|treatment|medical record)\b", text))
    add("confidential", count_matches(r"\b(confidential|trade secret|internal use only|restricted distribution)\b", text))
    if Path(filename).suffix.lower() in (".py", ".js", ".ts", ".java", ".rs", ".go", ".cpp", ".cs", ".c"):
        add("source_code", count_matches(r"\b(function|class|def|import|public|package|fn|func)\b", text))
    return findings


def destination_matches(value, rule):
    """Exact host/path or explicitly written wildcard; never substring trust."""
    value = value.casefold().strip()
    rule = rule.casefold().strip()
    if rule == "*":
        return True
    try:
        host = urlsplit(value).hostname if "://" in value else None
    except ValueError:
        host = None
    if rule.startswith("*."):
        candidate = host or value
        return candidate.endswith(rule[1:]) and candidate != rule[2:]
    return value == rule or bool(host and host == rule)


def evaluate(policy_rows, event, key, repeated=0, include_sample_spans=False, include_edm_diagnostics=False):
    edm_diagnostics = [] if include_edm_diagnostics else None
    deadline = time.monotonic() + 1.0
    def budget():
        if time.monotonic() > deadline:
            raise InspectionError("Total policy evaluation budget exceeded; transfer must not proceed")
    text = event.get("text", "")
    baseline = classify(text, event.get("filename", ""))
    all_findings = list(baseline)
    selected = None
    reasons = []
    for policy in sorted(policy_rows, key=lambda x: (x.get("priority", 100), x.get("id", ""))):
        budget()
        if not policy.get("enabled", True):
            continue
        c = policy["conditions"]
        destination = event.get("destination", "")
        if c.get("channels") and event.get("channel") not in c["channels"]:
            continue
        if c.get("destinations") and not any(destination_matches(destination, x) for x in c["destinations"]):
            continue
        if any(destination_matches(destination, x) for x in c.get("excluded_destinations", [])):
            continue
        if c.get("users") and event.get("username") not in c["users"]:
            continue
        if event.get("username") in c.get("excluded_users", []):
            continue
        groups = set(event.get("groups", []))
        if c.get("groups") and not groups.intersection(c["groups"]):
            continue
        if groups.intersection(c.get("excluded_groups", [])):
            continue
        if c.get("applications") and event.get("application") not in c["applications"]:
            continue
        if c.get("endpoint_ids") and event.get("endpoint_id") not in c["endpoint_ids"]:
            continue
        if event.get("file_size", 0) < c.get("min_size_bytes", 0):
            continue
        findings = list(baseline)
        tests = [any(f["detector"] == kind for f in baseline) for kind in c.get("detectors", [])]
        if c.get('classification_label_ids'):
            matched_labels = sorted(set(c['classification_label_ids']).intersection(event.get('classification_label_ids', [])))
            tests.append(bool(matched_labels))
            if matched_labels:
                findings.append({'detector': 'classification_label', 'label': 'Configured classification label claim', 'count': len(matched_labels), 'masked': '[redacted]', 'label_ids': matched_labels, 'trust': 'unverified_metadata'})
        if c.get('classification_levels'):
            level_match = event.get('classification_level') in c['classification_levels']
            tests.append(level_match)
            if level_match:
                findings.append({'detector': 'classification_label', 'label': 'Classification level claim: '+event['classification_level'], 'count': 1, 'masked': '[redacted]', 'trust': 'unverified_metadata'})
        for word in policy.get("keywords", []):
            budget()
            spans = []
            for start, end in literal_spans(text, word):
                budget()
                if policy.get("keyword_match", "substring") == "whole_term" and not whole_term(text, start, end):
                    continue
                if any(near_term(text, term, start, end, policy.get("keyword_exclusion_distance", 100), "both") for term in policy.get("keyword_exclusions", [])):
                    continue
                spans.append((start, end))
                if len(spans) >= 100:
                    break
            count = len(spans)
            tests.append(count > 0)
            if count:
                findings.append({"detector": "keyword", "label": "Configured keyword", "count": count, "masked": "[redacted]", "_spans": spans, "detection_checks": {"keyword_match": policy.get("keyword_match", "substring"), "excluded_keywords_count": len(policy.get("keyword_exclusions", []))}})
        for item in policy.get("custom_patterns", []):
            budget()
            try:
                count = count_qualified_matches(item, text, budget)
            except PatternError as error:
                raise InspectionError(f"Custom pattern inspection failed: {error}; transfer must not proceed") from None
            qualified = count >= item.get("min_matches", 1)
            tests.append(qualified)
            if qualified:
                findings.append({"detector": "custom", "label": item["name"], "count": count, "masked": "[redacted]", "rule_id": item.get("source_definition_id"), "_pattern": item, "detection_checks": {"context_mode": item.get("context_match", "any"), "direction": item.get("context_direction", "both"), "required_keywords_count": len(item.get("context_keywords", [])), "excluded_keywords_count": len(item.get("context_excluded_keywords", [])), "validator": item.get("validator", "none"), "min_matches": item.get("min_matches", 1)}})
        if policy.get("fingerprints"):
            matched = event.get("file_sha256", "").lower() in policy["fingerprints"]
            tests.append(matched)
            if matched:
                findings.append({"detector": "fingerprint", "label": "Exact document fingerprint", "count": 1, "masked": "[digest match]"})
        if policy.get("protected_document_ids"):
            from .idm import IDMError, match_documents
            documents = policy.get("_protected_documents", [])
            if {d["id"] for d in documents} != set(policy["protected_document_ids"]):
                raise InspectionError("Protected document index unavailable; transfer must not proceed")
            try:
                matches = match_documents(text, documents, key, policy.get("idm_min_chars", 120), budget, exclusions=policy.get("_idm_controls", {}).get("exclusions", []))
            except IDMError as error:
                raise InspectionError(str(error)) from None
            tests.append(bool(matches))
            findings.extend(matches)
        if policy.get("edm_rules"):
            from .edm import EDMError, match_datasets
            for edm_rule in policy["edm_rules"]:
                try:
                    matches = match_datasets(text, [edm_rule], policy.get("_edm_datasets", []), key, budget, edm_diagnostics)
                except EDMError as error:
                    raise InspectionError(str(error)) from None
                tests.append(bool(matches))
                findings.extend(matches)
        if policy.get("exact_hashes"):
            tokens = list(re.finditer(r"\S+", text))
            words = [token.group() for token in tokens]
            if len(words) > 100000:
                raise InspectionError("Exact matching token budget exceeded; transfer must not proceed")
            count = 0
            exact_spans = []
            for length in set(x["words"] for x in policy["exact_hashes"]):
                expected = {x["hash"] for x in policy["exact_hashes"] if x["words"] == length}
                for i in range(max(0, len(words) - length + 1)):
                    if i % 128 == 0:
                        budget()
                    start, end = tokens[i].start(), tokens[i + length - 1].end()
                    if "\f" not in text[start:end] and digest_value(key, " ".join(words[i:i + length])) in expected:
                        count += 1
                        exact_spans.append((start, end))
                        if count >= 100:
                            break
            tests.append(count > 0)
            if count:
                findings.append({"detector": "exact_match", "label": "Exact sensitive value", "count": count, "masked": "[redacted]", "_spans": exact_spans})
        matched = bool(tests) and (all(tests) if c.get("match") == "all" else any(tests))
        if matched:
            selected = policy
            all_findings = findings
            reasons = [f"Matched policy: {policy['name']}", f"Condition mode: {c.get('match', 'any')}", "First matching policy by ascending priority"]
            break
    factors = []
    if all_findings:
        factors.append({"label": "Sensitive classification detected", "points": 25})
    if selected:
        factors.append({"label": f"Policy severity: {selected['severity']}", "points": {"low": 5, "medium": 15, "high": 30, "critical": 45}[selected["severity"]]})
    if event.get("destination") and all_findings:
        factors.append({"label": "Sensitive content has a transfer destination", "points": 10})
    if event.get("file_size", 0) > 1024 * 1024 and all_findings:
        factors.append({"label": "Sensitive file larger than 1 MiB", "points": 10})
    if repeated >= 5:
        factors.append({"label": f"Repeated endpoint events in 10 minutes ({repeated})", "points": min(20, repeated)})
    action = "allow"
    if selected:
        action = "audit" if selected["mode"] == "audit" else selected["action"]
    from .classification_library import classification_library
    definitions = {d["id"]: (category["name"], d.get("catalog_id")) for category in classification_library()["categories"] for d in category["definitions"]}
    for finding in all_findings:
        if finding.get("rule_id") in definitions:
            finding["category"], finding["catalog_id"] = definitions[finding["rule_id"]]
    extraction = event.get("extraction") or {}
    complete = extraction.get("inspection_status", "inspected") == "inspected"
    label_incomplete = event.get('classification_label_status') in {'partial', 'failed', 'stale', 'invalid', 'unavailable'} and any(
        p.get('enabled', True) and (p.get('conditions', {}).get('classification_label_ids') or p.get('conditions', {}).get('classification_levels')) and
        (not p['conditions'].get('channels') or event.get('channel') in p['conditions']['channels']) for p in policy_rows)
    complete = complete and not label_incomplete
    if label_incomplete:
        reasons.append('Classification metadata is unavailable or stale; label-dependent inspection is incomplete')
    for finding in all_findings:
        if finding.get("rule_id") is None:
            finding.pop("rule_id", None)
        item = finding.pop("_pattern", None)
        keyword = finding.pop("_keyword", None)
        spans = finding.pop("_spans", [])
        if keyword:
            spans = [match.span() for match in islice(re.finditer(re.escape(keyword), text, re.I), 100)]
        if item:
            count_qualified_matches(item, text, budget, spans)
        if include_sample_spans and spans:
            # Simulation only: offsets refer to the caller's supplied sample.
            # Never persist these fields in operational events/incidents.
            finding['sample_spans'] = [[start, end] for start, end in spans[:100]]
        locations = []
        for segment in extraction.get("segments", []):
            value = text[segment.get("start", 0):segment.get("end", 0)]
            if item or keyword or finding["detector"] in {"keyword", "exact_match", "idm", "edm"}:
                found = any(start < segment.get("end", 0) and end > segment.get("start", 0) for start, end in spans)
            elif finding["detector"] in KNOWN:
                found = any(f["detector"] == finding["detector"] for f in classify(value, event.get("filename", "")))
            else:
                found = False
            if found:
                locations.append({"source": segment["source"], "method": segment["method"], "confidence": segment.get("confidence"), "bbox": segment.get("bbox")})
            if len(locations) >= 100:
                break
        if locations:
            finding["locations"] = locations
    if not complete:
        factors.append({"label": "Incomplete inspection", "points": 100 if extraction.get("inspection_status") == "failed" else 75})
        reasons.append("Incomplete inspection; content must not be considered clean")
        if action != "block":
            guarded_open = action in {"allow", "audit"} and event.get("_inspection_failure_mode") == "open" and min(100, sum(f["points"] for f in factors)) <= event.get("_inspection_failure_max_risk", 25)
            action = "warn" if guarded_open else "block"
    scan_status = ("scanned_findings" if all_findings else "scanned_no_findings") if complete else 'partial' if label_incomplete else extraction.get("inspection_status", "failed")
    severity = selected["severity"] if selected else "low"
    if not complete:
        severity = "critical" if scan_status == "failed" or severity == "critical" else "high"
    budget()
    return {"inspection_complete": complete, "scan_status": scan_status, "extraction": extraction or None, "matched": selected is not None, "action": action, "policy_id": selected.get("id") if selected else None, "policy_version": selected.get("version", 0) if selected else None, "policy_snapshot": public_policy(selected) if selected else None, "policy_name": selected["name"] if selected else "No matching policy" if complete else "Incomplete inspection", "severity": severity, "findings": all_findings, "reasons": reasons, "risk_score": min(100, sum(f["points"] for f in factors)), "risk_factors": factors} | ({"edm_diagnostics": edm_diagnostics} if include_edm_diagnostics else {})


def extract(data, filename, limit=1024 * 1024, metadata=None, ocr_enabled=True):
    from azee_ocr.file_identification import identify_file
    identity = identify_file(data, filename)
    if not identity['supported']:
        raise InspectionError("Unsupported or unidentifiable file content", "unsupported_format")
    suffix = identity['extension']
    routed_filename = Path(filename).stem + suffix
    if suffix in {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif", ".tif", ".tiff", ".pdf", ".docx", ".pptx"}:
        try:
            from azee_ocr import extract_document
            from azee_ocr.report import report_for_event
        except ImportError:
            raise InspectionError("Universal document worker is unavailable", "ocr_runtime_unavailable") from None
        else:
            report = extract_document(data, routed_filename, ocr_enabled=ocr_enabled)
            text, summary = report_for_event(report)
            if len(text.encode()) > limit:
                raise InspectionError("Extracted text exceeds inspection budget")
            if metadata is not None:
                from .schemas import ExtractionMetadata
                metadata.update(ExtractionMetadata.model_validate(summary).model_dump(exclude_none=True))
            elif report["inspection_status"] != "inspected":
                raise InspectionError("Document inspection is incomplete")
            return text
    if suffix not in {".txt", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".env", ".log", ".md", ".html", ".htm", ".sql", ".conf", ".ini", ".py", ".js", ".jsx", ".ts", ".tsx", ".cs", ".c", ".cpp", ".h", ".rs", ".go", ".java", ".sh", ".ps1", ".properties"}:
        raise InspectionError("Unsupported file format", "unsupported_format")
    if b"\0" in data:
        raise InspectionError("Binary content unsupported at this inspection point")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InspectionError("Text input must use UTF-8 encoding")
    if len(text.encode()) > limit:
        raise InspectionError("Extracted text exceeds the inspection budget")
    return text
