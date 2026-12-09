"""Bounded, original Winnowing passage index. Stored records never contain text."""
from collections import defaultdict, deque
import hashlib
import hmac
import unicodedata

ALGORITHM = "winnow-nfkc-v1-k25-w20"
K, WINDOW = 25, 20
MAX_CHARS = 1_048_576
MAX_FINGERPRINTS = 100_000
MAX_PAIRS = 200_000


class IDMError(ValueError):
    pass


def normalize(text):
    if len(text) > MAX_CHARS:
        raise IDMError("Protected content exceeds normalization budget")
    chars, offsets = [], []
    # Normalize base/combining clusters together, preserving source offsets even
    # when compatibility characters expand or combining marks compose.
    def clusters():
        pending, position = "", 0
        def hangul_jamo(value):
            n = ord(value)
            return 0x1100 <= n <= 0x11FF or 0xA960 <= n <= 0xA97F or 0xD7B0 <= n <= 0xD7FF
        for i, original in enumerate(text):
            hangul_continuation = pending and hangul_jamo(original) and (hangul_jamo(pending[-1]) or 0xAC00 <= ord(pending[-1]) <= 0xD7A3)
            if pending and (unicodedata.combining(original) or hangul_continuation) and pending != "\f":
                if len(pending) >= 64:
                    raise IDMError("Unicode combining sequence exceeds inspection budget")
                pending += original
            else:
                if pending:
                    yield pending, position
                pending, position = original, i
        if pending:
            yield pending, position
    for original, i in clusters():
        if original == "\f":
            chars.append("\f")
            offsets.append(i)
            continue
        for c in unicodedata.normalize("NFKC", original).casefold():
            value = c if c.isalnum() else " "
            if value == " " and (not chars or chars[-1] in " \f"):
                continue
            chars.append(value)
            offsets.append(i)
            if len(chars) > MAX_CHARS:
                raise IDMError("Protected content exceeds normalization budget")
    return "".join(chars), offsets


def _fingerprints(normalized, key, budget):
    output = []
    start = 0
    for section in normalized.split("\f"):
        # Polynomial rolling hash selects representatives; HMAC authenticates full grams.
        queue = deque()
        value, power, mask = 0, pow(257, K - 1, 1 << 64), (1 << 64) - 1
        last = -1
        for i, char in enumerate(section):
            if i % 512 == 0:
                budget()
            if i >= K:
                value = (value - ord(section[i-K]) * power) & mask
            value = (value * 257 + ord(char)) & mask
            if i < K - 1:
                continue
            pos = i - K + 1
            while queue and queue[-1][0] >= value:
                queue.pop()
            queue.append((value, pos))
            while queue and queue[0][1] <= pos - WINDOW:
                queue.popleft()
            if pos >= WINDOW - 1 and queue[0][1] != last:
                last = queue[0][1]
                digest = hmac.new(key, (ALGORITHM + "\0" + section[last:last+K]).encode(), hashlib.sha256).hexdigest()
                output.append({"hash": digest, "pos": start + last})
                if len(output) > MAX_FINGERPRINTS:
                    raise IDMError("Protected content fingerprint budget exceeded")
        start += len(section) + 1
    return output


def _meaningful(text):
    words = text.split()
    return len(set(words)) >= 8 and len(set(text.replace(" ", ""))) >= 12


def build_index(text, key, budget=lambda: None):
    normalized, _ = normalize(text)
    if not any(len(s.strip()) >= 80 and _meaningful(s) for s in normalized.split("\f")):
        raise IDMError("Reference needs at least 80 characters of varied text in one region")
    fingerprints = _fingerprints(normalized, key, budget)
    return {"algorithm": ALGORITHM, "key_id": hmac.new(key, b"azee-idm-index-key-v1", hashlib.sha256).hexdigest(), "fingerprints": fingerprints, "normalized_length": len(normalized)}


def match_documents(text, documents, key, min_chars=120, budget=lambda: None, exclusions=None):
    if len(documents) > 100 or not 80 <= min_chars <= 10000:
        raise IDMError("Protected document matching configuration exceeds budget")
    normalized, offsets = normalize(text)
    excluded = []
    if exclusions:
        if len(exclusions) > 20:
            raise IDMError("Exclusion configuration exceeds budget")
        # Match whole fingerprint chains, not individual hashes. A common gram
        # must never suppress a legitimate protected passage.
        for match in match_documents(text, exclusions, key, 80, budget):
            if match["count"] > len(match["_spans"]):
                raise IDMError("Exclusion passage budget exceeded")
            excluded.extend(match["_spans"])
    candidates = defaultdict(list)
    for item in _fingerprints(normalized, key, budget):
        candidates[item["hash"]].append(item["pos"])
    results, pairs = [], 0
    for document in documents:
        budget()
        if document.get("algorithm") != ALGORITHM:
            raise IDMError("Protected document index requires reindexing")
        expected_key = hmac.new(key, b"azee-idm-index-key-v1", hashlib.sha256).hexdigest()
        if not hmac.compare_digest(document.get("key_id", ""), expected_key):
            raise IDMError("Protected document key changed; reindex before inspection")
        entries = document.get("fingerprints", [])
        if len(entries) > MAX_FINGERPRINTS:
            raise IDMError("Protected document index exceeds budget")
        # Exact equal offsets establish ordered, contiguous shared passages. Edits
        # separate passages rather than incorrectly joining unrelated fragments.
        diagonals = defaultdict(list)
        for entry in entries:
            for pos in candidates.get(entry["hash"], []):
                pairs += 1
                if pairs % 512 == 0:
                    budget()
                if pairs > MAX_PAIRS:
                    raise IDMError("Protected document candidate budget exceeded")
                diagonals[pos - entry["pos"]].append((pos, entry["hash"]))
        spans = []
        for hits in diagonals.values():
            hits = sorted(set(hits))
            groups = []
            for pos, digest in hits:
                if not groups or pos - groups[-1][-1][0] > WINDOW:
                    groups.append([])
                groups[-1].append((pos, digest))
            for group in groups:
                # Break the chain at excluded source intervals before checking
                # length, so two short fragments cannot bridge boilerplate.
                retained, fragment = [], []
                for pos, digest in group:
                    if any(offsets[pos] < end and offsets[min(pos+K-1, len(offsets)-1)]+1 > start for start, end in excluded):
                        if fragment:
                            retained.append(fragment)
                            fragment = []
                    else:
                        fragment.append((pos, digest))
                if fragment:
                    retained.append(fragment)
                for fragment in retained:
                    left, right = fragment[0][0], fragment[-1][0] + K
                    piece = normalized[left:right]
                    if right-left >= min_chars and len({h for _, h in fragment}) >= 4 and "\f" not in piece and _meaningful(piece):
                        spans.append((left, right))
        merged = []
        for left, right in sorted(set(spans)):
            if merged and left <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(right, merged[-1][1]))
            else:
                merged.append((left, right))
        if merged:
            results.append({"detector": "idm", "label": "Protected document content", "masked": "[protected passage]", "count": len(merged), "document_id": document["id"], "document_name": document["name"], "document_version": document["version"], "category": document.get("classification", ""), "matched_chars": sum(b-a for a,b in merged), "diagnostics": {"minimum_chars": min_chars, "matching_passages": len(merged), "exclusion_matches": len(excluded), "algorithm": ALGORITHM}, "_spans": [(offsets[a], offsets[b-1]+1) for a,b in merged[:100]]})
    return results
