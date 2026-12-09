# Structured exact data matching

## Register and use a dataset

Open **EDM Datasets**, choose registration and upload a UTF-8, comma-separated CSV. Validation returns column names and row count, never sample cells. Select up to eight columns and a normalizer for each. Enter a dataset name, classification and optional owner, then save.

Normalizers:

| Option | Behavior |
| --- | --- |
| Literal | Unicode NFC and collapsed whitespace; case-sensitive; punctuation preserved |
| Name | Unicode NFC, case folding and collapsed whitespace; punctuation preserved |
| Digits | ASCII digits with optional spaces/hyphens; those separators are removed; leading zeros remain significant |

Create a policy and add an EDM rule. Choose a dataset, primary field, supporting fields, required supporting-field count and maximum character gap (0–1000). Start in audit mode. Primary-only detection requires explicitly choosing zero required supporting fields. Each EDM rule follows the policy's Match any / Match all setting alongside other detection conditions.

For example, import synthetic records Alice Morgan / 001234567 and Bob Taylor / 009876543. With account as primary and customer name required, Alice + 001234567 matches; Alice + 009876543 does not. Seeing an account alone does not meet that two-field rule.

Supporting values must belong to the same imported record as the primary, be nearby and remain in the same extracted region. Their occurrences cannot overlap the primary. One exact occurrence cannot satisfy multiple supporting fields; different supporting field values can overlap one another, such as first name and full name. A plaintext region is not a parsed table row: proximity describes occurrence locations, while record relationships come from the imported dataset.

## Validation and limits

CSV import is atomic. Invalid encoding, duplicate/empty headers, inconsistent row widths, unsupported cell formats, empty selected cells and duplicate normalized selected records reject the entire import. There is no silent bad-row tolerance. Selected values must be expressible as supported token windows. Input is data only; spreadsheet formulas are not executed.

Limits: 5 MiB CSV, 10,000 records per dataset, 64 input columns, eight selected fields, 256 characters/16 words per cell, 50 current datasets and 50,000 aggregate current records. Disabled datasets still occupy storage/budget. Matching limits include 20 rules per policy, 1 MiB input characters, 100,000 tokens per region, 250,000 candidate windows and bounded matching-record combinations, plus the existing policy evaluation deadline. Exhausted inspection budgets fail closed.

## Privacy, updates and history

Only dataset/field-domain HMAC digests, private record relationships and metadata are retained. Original CSV files and raw cell values are not retained by this feature. Lists, version history, agent policy payloads and incident snapshots omit private indices and key identifiers. Findings show a masked record indicator, dataset name/version, field names and available page/slide/frame provenance.

Replacement CSV uses the original selected-column mapping and requires the expected version. It is completely validated before activation; failure preserves the previous dataset. Successful replacement or metadata changes version linked policies and append audit records. Historical incidents retain their original findings/version. Policy rollback resolves available current dataset versions; it does not restore an earlier dataset. Linked datasets cannot be disabled/deleted until unlinked. Explicit dataset deletion purges its private revision indices, while existing masked incident/audit metadata remains.

Retained revisions of existing datasets grow over time; automatic EDM revision retention and schema migrations are not included. To change mapping, register a new dataset and update policies. Preserve server key and database together; changed keys require reimport and cannot silently result in a clean inspection.

No database connector, scheduled refresh, universal outbound traffic interception or fuzzy record matching is added. Existing extraction/OCR quality and coverage limits apply.

## Verification

`../../investigations/azee-dlp/structured-edm/` contains the plan, independent review, real gateway/agent integration results and a reproducible small synthetic benchmark. `scripts/verify-edm.py` uses a temporary database and synthetic records. It checks valid/mixed pairs, normalization, proximity/fences, atomic replacement, linked versions, discovery, blocked correct-pair copies, allowed mixed-pair copies and privacy.
