# Endpoint prototype design: Windows managed-copy validation

2026-11-01. **Proposed; implementation requires separate approval.** One selected channel: an explicitly invoked managed copy between authorized local NTFS source and destination directories, on an agreed Windows 11 x64 test build. No removable-storage generality, browser/clipboard/print hooks, offline classifier, kernel driver, AI, new frontend architecture or cloud connector is included. This extends existing source rather than replacing the agent.

## Product contract and threat boundary

A user explicitly requests a transfer. The tool may copy only the exact bytes evaluated by the server, to the approved destination, under a still-valid decision. Failure, unknown format/partial inspection, revoked device, invalid receipt or unavailable server denies this prototype transfer before destination content is staged. Strict failure behavior is a prototype policy profile, not a claim that all existing policy configurations fail closed. Warn requires an explicit acknowledgement bound to that request. Audit/allow semantics remain deterministic.

An ordinary process outside this tool can still copy a file. A local administrator or same-user compromise can tamper with user-mode state. Server receipt verification establishes a server-issued authorization and matching report; it does not attest that Windows prevented every transfer or that a compromised endpoint told the truth. End-user notice and authorized roots are retained. No monitoring begins automatically.

## Source changes proposed, not made

| Existing source | Narrow responsibility |
|---|---|
| `agent/src/azee_agent/core.py:Agent.controlled_copy` | Retain one-read bounded byte snapshot and pre-write evaluation; add explicit destination-root authorization, file-system checks, receipt matching, durable pre-write journal, no-overwrite publication and cleanup/recovery. Preserve current unsupported-channel warnings. |
| `core.py:read_file`, `reject_links`, `write_private` | Verify Windows handle/path identity and reparse-point behavior for source and destination; fail closed when stable destination identity cannot be established. Tests must determine whether a small Windows-specific handle adapter is necessary; no unchecked pathname fallback. |
| `core.py:Agent.submit`, `flush` | Bounded encrypted spool and journal with idempotent client event IDs; visible full/corrupt spool state. Do not silently discard a successful transfer's report. |
| `agent/src/azee_agent/cli.py:main` | Existing controlled-copy command accepts/validates configured destination scope; prints receipt/decision/outcome and queued-report status without revealing matched content or token. |
| `backend/azee/main.py:agent_evaluate`, `agent_event` | Issue receipt tied to immutable evaluation; validate report receipt/device/digest. Ordinary observation ingestion retains current semantics and no receipt attestation claim. |
| `backend/azee/schemas.py:EventInput` | Optional versioned receipt/outcome fields with size bounds; reject malformed managed-prototype requests. |
| `backend/azee/services.py:store_event` | Store original receipt decision separately from current reevaluation, if performed; don't rewrite the past authorization when policy changes. |
| `backend/azee/db.py` | Small receipt/outcome model, unique nonce/client-event constraint, expiry and indexes via approved migration; no database redesign. |
| `agent/tests/test_agent.py`, `test_backend_integration.py`, backend gateway/platform tests | Extend existing fixtures, plus a Windows-only race/crash/filesystem qualification lane. |

## Message and state flow

1. Validate source/destination roots, current-user permission, local NTFS volume and size limit. Reject UNC paths, alternate data streams, reparse targets, existing destinations and unsupported path forms for the first prototype.
2. Read bounded bytes once. Classify using existing extraction and server evaluator; derive file digest. Keep content transient and out of ordinary logs. Send existing authenticated evaluate request with unique operation ID and normalized destination identity/context.
3. Server issues versioned receipt containing receipt ID/nonce, endpoint ID, operation ID, SHA-256/size, destination identity, policy version/digest, decision, inspection completeness, issued/expiry timestamps and signature key ID. Store immutable issuance data. A proposed two-minute validity is a test parameter, not a universal policy.
4. Agent checks receipt bindings and server authenticity through existing verified TLS plus receipt signature verification if a public-key format is selected. Do not deliver a server signing secret to agents. Reserve bounded spool capacity and persist encrypted operation intent **before** writing.
5. Revalidate destination identity immediately before publication using handle-safe semantics established in Windows tests. Stage only authorized bytes in the approved destination directory, flush, atomically publish without replacing an existing target, then journal completion. Current `os.link` is a baseline to qualify, not evidence it solves reparse races.
6. Submit receipt plus actual outcome; server validates receipt and deduplicates. Persist received outcome without inferring OS-wide trust. Receipt reuse for the same operation can acknowledge retry, but cannot authorize a new transfer or changed destination.
7. On restart, reconcile encrypted journal and any temporary artifact. Report ambiguous state as unknown/needs reconciliation, never fabricate blocked or successful. Cleanup only files proven owned by this operation; do not delete user files.

## Minimal API/storage contract

Extend `/api/agent/evaluate` and `/api/agent/events`, preserving existing clients. Prototype capability flag opts into `decision_receipt_v1`; server rejects unsupported receipt versions for that capability. Receipt issuance and event processing need explicit revocation/expiry semantics: expiry prevents initiating a new transfer, but a delayed valid outcome report remains ingestible after expiry and records lateness. Device revocation rejects further authorization; reporting/quarantine policy for already-issued operations must be specified and tested rather than silently dropping evidence.

Receipt table: id, endpoint_id, operation_id, content_digest, size, destination_digest/context, policy_digest/version, action, inspection_status, issued_at, expires_at, key_id, signature. Outcome table/reference: receipt_id, event_id, reported_outcome, report_time, verification_status. Unique endpoint+operation and unique receipt outcome semantics prevent duplicate logical cases. Do not store raw source bytes in receipts; destination text follows existing metadata retention policy, while a digest binds exact context.

## Failure and security controls

- Online authorization remains mandatory; informational policy cache never grants offline permission. Do not change enterprise-wide failure policy in this prototype.
- Timeout, unreadable/changed source, incomplete inspection, oversized input, disallowed path, revoked token, full spool or corrupt journal denies before staging. No clean verdict from empty extraction.
- Separate receipt-signing key identity from evidence encryption; rotation accepts known prior public keys for existing receipts within bounded validation rules. KMS rollout is independent and not required for the isolated prototype.
- A signed receipt does not fix endpoint-provided user/group claims. Do not grant new exceptions based on unverified groups or applications.
- Preserve no-overwrite semantics and detect destination races. Sensitive authorized bytes may exist briefly in a staged file; disclose and secure it. Process termination during an allowed transfer can leave a private partial artifact; recovery tests must account for it.
- Spool budget proposal: configurable 100 MiB maximum for the lab, bounded event count, no raw text in operational logs; encrypted content retention minimized. Actual quota requires fixture-size measurement.

## Acceptance and falsification matrix

| Test | Required result / evidence |
|---|---|
| Sensitive deterministic fixture under block policy | No destination file or staging content created; decision and reported blocked outcome linked |
| Public fixture under allow/audit | Exact source snapshot SHA-256 equals destination; one logical event after retries |
| Source modified after snapshot | Copies only evaluated snapshot or rejects; never silently rereads changed source |
| Existing destination or concurrent creator | Existing bytes unchanged; explicit failed outcome |
| Junction/reparse/rename race and destination root swap | Transfer rejected or verified stable handle identity keeps all writes within scope; no out-of-scope artifact |
| UNC, ADS, FAT/exFAT, unsupported large/partial files | Clear unsupported/denied response; zero prototype writes |
| Server down/timeout/malformed decision/expired receipt | No transfer begins; reason and bounded journal recorded |
| Receipt content/destination/device/action alteration or reused nonce | Server validation rejects; agent denies invalid authorization; legitimate retry idempotent |
| Policy changes between evaluation and report | Original decision/version retained; current reevaluation visibly separate |
| Warn acknowledgement | Without acknowledgement no write; acknowledgement bound to exact operation |
| Kill before/after staging/publication/report | Restart reconciliation reports correct known/unknown state; no overwriting/deleting unrelated files |
| Disk full/spool full/corrupt state | Denies before new transfer when reporting durability unavailable; health reports failure |
| Arbitrary Explorer/PowerShell copy outside tool | Demonstrates it remains outside prevention coverage; no claim of universal blocked transfer |
| Revoked endpoint and management/device token interchange | Authorization denied, no new transfer; no management access using device token |
| Privacy review | No token, raw match or document content in logs/dashboard list/API errors; authorized roots only |
| Windows performance lab | Record exact build, CPU/RAM/filesystem; proposed p95 <2 s for ≤1 MiB text on local lab server, excluding OCR; no unbounded memory/spool growth over 1,000 operations |

Unit mocks alone cannot pass path-race, crash recovery or Windows filesystem acceptance. Capture test commands, synthetic fixture hashes, result counts and OS build. A failed race case blocks prototype release. No such new prototype tests were run in this analysis.

## Work packages and go/no-go

**Prerequisites:** P0 reporting truthfulness and baseline test failures resolved; evaluator/agent API security regression passes; immutable policy version semantics understood. Then 3–6 engineer-weeks total: 0.5–1 design/Windows path spike; 1–2 receipt/journal integration; 1–2 failure/race/recovery tests; 0.5–1 packaging/measurement/review. Existing signing infrastructure and test machine access are assumptions. Broader NTFS path hardening may extend the range; if stable handle semantics cannot be assured, narrow to an operator-owned non-shared destination or stop, never claim race resistance.

Go only when every security/byte-integrity gate passes and bypass boundaries are plainly documented. No-go triggers: any out-of-scope write, overwritten destination, unbounded spool, loss of accepted reporting, mixed policy attribution, or misleading prevention status. This decision authorizes no production rollout and no driver implementation. Native interception remains a separate later proposal in WINDOWS_ENDPOINT_FEASIBILITY.md.

### Final prerequisite status

The default combined regression rerun again produced 409 passed, 2 failed, 20 skipped (106.59s), while the startup-disabled control produced 411 passed, 20 skipped (111.70s). Prototype prerequisite V0 is open. The two recurring OCR-health failures and causal limits are recorded in ANALYSIS_PROVENANCE.md and VERIFIED_P0_DEFECT_REGISTER.md; this design is not an implementation approval.
