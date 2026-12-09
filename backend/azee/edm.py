"""Bounded record-aware exact data matching. Raw cells never leave import memory."""
import csv
import hashlib
import hmac
import io
import json
import re
import unicodedata
from collections import defaultdict

ALGORITHM = "azee-edm-hmac-sha256-v1"
MAX_BYTES = 5 * 1024 * 1024
MAX_ROWS = 10000
MAX_FIELDS = 8
MAX_CANDIDATES = 250000
TOKEN = re.compile(r"\w+(?:[.@+'/-]\w+)*", re.UNICODE)
DIGIT_NORMALIZERS = {"digits", "width_digits"}
FULLWIDTH_DIGITS = str.maketrans("０１２３４５６７８９", "0123456789")
WIDTH_DIGITS = "0123456789０１２３４５６７８９"


class EDMError(ValueError):
    pass


def normalize(value, normalizer):
    value = unicodedata.normalize("NFC", value)
    if normalizer in DIGIT_NORMALIZERS:
        if normalizer == "width_digits":
            value = value.translate(FULLWIDTH_DIGITS)
        if not re.fullmatch(r"[0-9]+(?:[ -][0-9]+)*", value.strip()):
            raise EDMError("Digits fields accept ASCII digits with spaces or hyphens only")
        return re.sub(r"[ -]", "", value.strip())
    if normalizer not in {"literal", "name"}:
        raise EDMError("Unknown EDM field normalizer")
    value = " ".join(value.split())
    return value.casefold() if normalizer == "name" else value


def validate_fields(fields):
    if not isinstance(fields, list) or not 1 <= len(fields) <= MAX_FIELDS:
        raise EDMError("Select 1–8 fields")
    names = set()
    for field in fields:
        if not isinstance(field, dict):
            raise EDMError("Each field must be a schema object")
        name = field.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 80 or any(ord(c) < 32 for c in name):
            raise EDMError("Field names require 1–80 printable characters")
        if name in names or field.get("normalizer") not in {"literal", "name", *DIGIT_NORMALIZERS}:
            raise EDMError("Duplicate field name or invalid normalizer")
        if type(field.get("unique", False)) is not bool:
            raise EDMError("Field uniqueness must be true or false")
        names.add(name)
    return fields


def _read_csv(data):
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise EDMError("CSV must contain 1 byte to 5 MiB")
    try:
        text = data.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        raise EDMError("CSV must be UTF-8") from None
    if "\x00" in text:
        raise EDMError("CSV contains unsupported control characters")
    try:
        rows = csv.reader(io.StringIO(text, newline=""), strict=True)
        headers = next(rows)
        if not 1 <= len(headers) <= 64 or len(set(headers)) != len(headers) or any(not h.strip() or len(h) > 80 or any(ord(c) < 32 for c in h) for h in headers):
            raise EDMError("CSV needs unique nonempty bounded headers")
        result = []
        for number, row in enumerate(rows, 2):
            if len(result) >= MAX_ROWS:
                raise EDMError("CSV exceeds 10000 data rows")
            if len(row) != len(headers):
                raise EDMError(f"CSV row {number} has an incorrect column count")
            if any(len(cell) > 256 or len(cell.split()) > 16 or any(ord(c) < 32 and c not in "\t\n\r" for c in cell) for cell in row):
                raise EDMError(f"CSV row {number} exceeds cell limits")
            result.append(row)
        if not result:
            raise EDMError("CSV needs at least one data row")
        return headers, result
    except (csv.Error, StopIteration):
        raise EDMError("Malformed CSV") from None


def preview_csv(data):
    headers, rows = _read_csv(data)
    return {"headers": headers, "row_count": len(rows)}


def _key_id(key):
    return hmac.new(key, b"azee-edm-key-v1", hashlib.sha256).hexdigest()


def _digest(key, dataset_id, field, value):
    payload = json.dumps([ALGORITHM, dataset_id, field, value], ensure_ascii=False, separators=(",", ":")).encode()
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def build_dataset(data, fields, key, dataset_id):
    validate_fields(fields)
    headers, rows = _read_csv(data)
    if any(f["name"] not in headers for f in fields):
        raise EDMError("Selected field is absent from CSV headers")
    indices = [headers.index(f["name"]) for f in fields]
    records, seen = [], set()
    index = {f["name"]: defaultdict(list) for f in fields}
    lengths = {f["name"]: set() for f in fields}
    for number, row in enumerate(rows, 2):
        record = {}
        for field, column in zip(fields, indices):
            raw = row[column]
            if not raw.strip():
                raise EDMError(f"CSV row {number} has an empty selected cell")
            value = normalize(raw, field["normalizer"])
            # All values must be expressible as bounded token windows, avoiding
            # registering a value the scanner could never inspect.
            tokens = list(TOKEN.finditer(raw.strip()))
            if not tokens or tokens[0].start() != 0 or tokens[-1].end() != len(raw.strip()) or len(tokens) > 16:
                raise EDMError(f"CSV row {number} contains an unsupported field format")
            digest = _digest(key, dataset_id, field["name"], value)
            if field.get("unique") and digest in index[field["name"]]:
                raise EDMError(f"CSV row {number} repeats a value in a unique field after normalization")
            record[field["name"]] = digest
            lengths[field["name"]].add(len(tokens))
        signature = tuple(record.items())
        if signature in seen:
            raise EDMError(f"CSV row {number} duplicates an earlier normalized record")
        seen.add(signature)
        for name, digest in record.items():
            index[name][digest].append(len(records))
        records.append(record)
    return {"algorithm": ALGORITHM, "key_id": _key_id(key), "dataset_id": dataset_id,
            "fields": fields, "row_count": len(records), "records": records,
            "index": {name: dict(values) for name, values in index.items()},
            "lengths": {name: sorted(values) for name, values in lengths.items()}}


def validate_rules(rules, datasets):
    if len(rules) > 20:
        raise EDMError("At most 20 EDM rules are allowed")
    lookup = {d.get("id", d.get("dataset_id")): d for d in datasets}
    for rule in rules:
        dataset = lookup.get(rule.get("dataset_id"))
        if not dataset:
            raise EDMError("EDM dataset unavailable")
        names = {f["name"] for f in dataset["fields"]}
        supporting = rule.get("supporting_fields", [])
        minimum = rule.get("min_supporting_fields", 1)
        if (rule.get("primary_field") not in names or not set(supporting) <= names
                or len(set(supporting)) != len(supporting) or rule["primary_field"] in supporting
                or type(minimum) is not int or not 0 <= minimum <= len(supporting)
                or type(rule.get("proximity", 100)) is not int or not 0 <= rule.get("proximity", 100) <= 1000):
            raise EDMError("Invalid EDM field selection or matching options")


def match_datasets(text, rules, datasets, key, budget=lambda: None, diagnostics=None):
    validate_rules(rules, datasets)
    if len(text) > 1024 * 1024:
        raise EDMError("EDM text exceeds inspection budget")
    lookup = {d.get("id", d.get("dataset_id")): d for d in datasets}
    results, candidate_count = [], 0
    for rule in rules:
        budget()
        dataset = lookup[rule["dataset_id"]]
        if dataset.get("algorithm") != ALGORITHM or not hmac.compare_digest(dataset.get("key_id", ""), _key_id(key)):
            raise EDMError("EDM index algorithm or key changed; reimport before inspection")
        if dataset.get("dataset_id") != rule["dataset_id"] or not dataset.get("index") or not dataset.get("records") or not 1 <= len(dataset["records"]) <= MAX_ROWS:
            raise EDMError("EDM index unavailable or invalid")
        fields = {f["name"]: f for f in dataset["fields"]}
        requested = [rule["primary_field"]] + rule.get("supporting_fields", [])
        if any(not isinstance(dataset.get("index", {}).get(name), dict) or not dataset.get("lengths", {}).get(name) for name in requested):
            raise EDMError("EDM field index unavailable")
        hits = {name: defaultdict(list) for name in requested}
        pair_count = 0
        # Scan the text once for each selected field/window size, never once per
        # source row. The hash index returns only candidate matching record IDs.
        offset = 0
        for region in text.split("\f"):
            tokens = list(TOKEN.finditer(region))
            if len(tokens) > 100000:
                raise EDMError("EDM token budget exceeded")
            for name in requested:
                lengths = range(1, 17) if fields[name]["normalizer"] in DIGIT_NORMALIZERS else dataset.get("lengths", {}).get(name, [])
                for length in lengths:
                    if type(length) is not int or not 1 <= length <= 16:
                        raise EDMError("EDM index token lengths invalid")
                    for i in range(len(tokens) - length + 1):
                        candidate_count += 1
                        if candidate_count % 128 == 0:
                            budget()
                        if candidate_count > MAX_CANDIDATES:
                            raise EDMError("EDM candidate budget exceeded")
                        a, b = tokens[i].start(), tokens[i+length-1].end()
                        try:
                            value = normalize(region[a:b], fields[name]["normalizer"])
                        except EDMError:
                            continue
                        digest = _digest(key, rule["dataset_id"], name, value)
                        row_ids = dataset["index"].get(name, {}).get(digest, [])
                        if row_ids and fields[name]["normalizer"] == "width_digits":
                            # Do not match a shorter token window within a longer numeric run.
                            if ((a >= 2 and region[a-1] in " -" and region[a-2] in WIDTH_DIGITS)
                                    or (b + 1 < len(region) and region[b] in " -" and region[b+1] in WIDTH_DIGITS)):
                                continue
                        for row in row_ids:
                            pair_count += 1
                            if pair_count % 128 == 0:
                                budget()
                            if pair_count > 50000:
                                raise EDMError("EDM matching record budget exceeded")
                            if type(row) is not int or not 0 <= row < len(dataset["records"]):
                                raise EDMError("EDM index record reference invalid")
                            hits[name][row].append((offset+a, offset+b))
            offset += len(region) + 1
        spans, matched_fields = set(), set()
        primary = rule["primary_field"]
        supporting = rule.get("supporting_fields", [])
        minimum = rule.get("min_supporting_fields", 1)
        best_same_record = best_nearby = best_qualified = 0
        for row, occurrences in hits[primary].items():
            if diagnostics is not None:
                best_same_record = max(best_same_record, sum(bool(hits[name].get(row)) for name in supporting))
            for start, end in occurrences:
                budget()
                choices = {}
                for name in supporting:
                    nearby = [(a,b) for a,b in hits[name].get(row, []) if (b <= start or a >= end) and max(0, start-b, a-end) <= rule.get("proximity",100) and "\f" not in text[min(start,a):max(end,b)]]
                    if nearby:
                        choices[name] = sorted(set(nearby), key=lambda span: max(0,start-span[1],span[0]-end))
                # A single occurrence cannot stand in for multiple columns.
                # Augmenting paths find a maximal distinct-occurrence assignment
                # without exponentially enumerating combinations.
                assignments = {}
                def assign(name, visited):
                    budget()
                    for span in choices[name]:
                        if span in visited:
                            continue
                        visited.add(span)
                        if span not in assignments or assign(assignments[span], visited):
                            assignments[span] = name
                            return True
                    return False
                for name in choices:
                    assign(name, set())
                qualifying = [(name, span) for span, name in assignments.items()]
                if diagnostics is not None:
                    best_nearby = max(best_nearby, len(choices))
                    best_qualified = max(best_qualified, len(qualifying))
                if len(qualifying) >= minimum:
                    spans.add((start,end))
                    matched_fields.add(primary)
                    for name, span in qualifying:
                        spans.add(span)
                        matched_fields.add(name)
        if spans:
            primary_spans = {span for values in hits[primary].values() for span in values if span in spans}
            results.append({"detector":"edm", "label":"Structured exact data match", "count":min(100,len(primary_spans)),
                            "masked":"[matched record]", "dataset_id":rule["dataset_id"], "dataset_name":dataset.get("name","EDM dataset"),
                            "dataset_version":dataset.get("version",1), "category":dataset.get("classification", "Structured EDM"),
                            "fields":sorted(matched_fields), "_spans":sorted(spans)[:100]})
        if diagnostics is not None:
            if spans:
                outcome = "matched"
            elif not hits[primary]:
                outcome = "primary_not_matched"
            elif best_same_record < minimum:
                outcome = "same_record_threshold_not_met"
            elif best_nearby < minimum:
                outcome = "proximity_or_region_not_met"
            else:
                outcome = "distinct_occurrences_not_met"
            diagnostics.append({
                "dataset_name": dataset.get("name", "EDM dataset"),
                "dataset_version": dataset.get("version", 1),
                "primary_field": primary,
                "outcome": outcome,
                "required_supporting_fields": minimum,
                "max_same_record_fields": best_same_record,
                "max_qualifying_fields": best_qualified,
                "support_in_other_records": outcome == "same_record_threshold_not_met" and any(
                    row not in hits[primary] for name in supporting for row in hits[name]
                ),
                "proximity": rule.get("proximity", 100),
            })
        budget()
    return results
