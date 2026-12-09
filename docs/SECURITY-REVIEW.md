# Azee-DLP implementation security review

Review date: 18 October 2026. Scope: management backend in `backend/azee/`, focused on authentication, authorization, endpoint identity, policy evaluation, upload decisions, evidence, retention and audit integrity. The implementation was changing during review; findings below describe the inspected version and are not automatically closed by later edits.

**Current status: the eight initial findings below have implementation fixes and passing focused regressions.** The initial recommendation was to hold a security-ready claim; the report preserves those initial findings for traceability. This remains an evaluation MVP, not a penetration-test certification, production load test or audit of the entire operating environment. The coordinating implementation agent performed final closure checks after the independent reviewer identified the issues.

## Closure checks — 18 October 2026

| Finding | Fix and regression evidence |
|---|---|
| R1 | Gateway injects its authoritative endpoint ID before evaluation. `test_gateway_device_scope_uses_same_decision_for_enforcement` asserts 403, blocked and no retained object. Context matching also has destination/exception coverage. |
| R2 | Explicit expiring UploadObject model; default no file retention; retention disabled rejects retain requests; analyst/admin-only audited retrieval; expiry and purge covered by `test_upload_expiry_and_disabled_evidence`. |
| R3 | All Word text paragraphs, including headers/footers and adjacent runs, inspected; image/embedded/alternate-chunk/drawing/object/unsupported parts rejected. Reviewer found an additional altChunk HTML bypass during follow-up; that is now rejected with backend and agent regressions. PDF image and form rejection is tested in the agent suite. Parser isolation remains outstanding. |
| R4 | Shared casefold/whitespace normalization for both enrollment and lookup; `test_exact_whitespace_and_total_budget` covers spaces/tabs/newlines and overlong phrases. |
| R5 | Cooperative total one-second evaluation deadline, policy count/token/phrase caps, per-pattern deadlines. Regression forces total-budget exhaustion and requires failure. This does not provide OS-enforced parser CPU/memory limits or production load-test evidence. |
| R6 | Detailed events stored encrypted; viewer timeline deliberately projected; analyst event reads audited. Disabling evidence stops new detailed event storage. `test_event_details_encrypted_viewer_denied_and_revision_preserved` verifies no plaintext path copy and viewer access rejection. Searchable incident metadata remains plaintext in the database. |
| R7 | Peak risk factors update only when a new peak score is adopted. `test_peak_risk_factors_stay_with_peak_score` verifies correlated lower-score events preserve the peak explanation. |
| R8 | Decisions and retained policy evidence include version and immutable public configuration snapshot. Revision preservation asserted in the evidence regression; history/rollback retains monotonic revisions. |

Additional checks cover OIDC signature/issuer/audience/expiry/algorithm boundaries, weak production setup rejection, request size limits, non-echoing validation errors, encrypted spooling, enrollment reuse/expiry/revocation, endpoint/session separation, evidence/audit tamper detection, webhook SSRF rejection, CSV injection escaping and fail-closed transfers.

Dependency audit initially reported advisories for cryptography 48.0.1. Updated both backend and agent to 50.0.2 and reran encryption/integration tests. The upstream [cryptography changelog](https://cryptography.io/en/latest/changelog/) documents the fixes in 49/50. The final pinned Python dependency audit reports no known vulnerabilities; this is advisory matching, not proof that packages or the host are free of malicious code. Frontend results and execution limits are recorded in VALIDATION.md.

## Findings sent to the coordinator

### R1 — P1: gateway endpoint-scoped policy can say block while accepting bytes

Location at initial review: `backend/azee/main.py:560` through `:567`; `backend/azee/services.py:78` through `:83`.

The gateway first evaluates an event without `endpoint_id` and derives its `deny` flag. `store_event` then injects the real endpoint ID and evaluates again. A policy restricted to `endpoint_ids=["managed-gateway"]` is skipped in the first evaluation but matches in the second. The response and persisted evidence can therefore say `action=block`, `enforcement=allowed`, HTTP 200, with an accepted object ID and retained bytes.

Reproduced with an admin-created enforce/block keyword rule of priority 1, keyword `UNIQUEBLOCKTOKEN`, scoped to `managed-gateway`. Posting a text file containing that keyword returned HTTP 200, `action=block`, `enforcement=allowed`, and a `gateway:` object ID.

Required fix: construct authoritative context before evaluation and use one decision for enforcement, incident persistence and response. Regression must assert HTTP 403 and zero object writes for endpoint-scoped blocks, including differing user, application and destination conditions.

### R2 — P1: accepted uploads bypass evidence controls and retention

Location at initial review: `backend/azee/main.py:567`; retention at `:482`.

Allowed uploads store the entire file as encrypted `Evidence` with a synthetic `incident_id="gateway:<uuid>"` for which no Incident exists. Retention only deletes evidence attached to old resolved/false-positive incidents, so these content objects never become eligible. The upload path also writes them when `evidence_enabled=False`. The response provides an object ID without a corresponding authorized retrieval/lifecycle API.

Reproduced: disabled evidence collection, uploaded ordinary text, received HTTP 200 and a gateway object ID; the database still contained a `managed_upload` Evidence row with base64 file content and an orphan incident target. This was a separate upload after the R1 case; both content objects were retained.

Required fix: either do not retain allowed upload bytes, or model uploads explicitly with owner/access checks, bounded retention, audited retrieval, lifecycle/deletion and honest configuration semantics. Tests must cover acceptance with evidence disabled, object access by other roles/users, expiry, deletion and missing/tampered payloads.

### R3 — P1: DOCX headers and other unsupported parts produce false clean results

Location at initial review: `backend/azee/detection.py:209`; gateway marks inspection complete after this extractor succeeds.

DOCX extraction only joins body paragraphs and first-level table cells. Headers, footers and other text-bearing package parts are omitted. A sensitive document can therefore return an allow decision even though its ordinary supported format contains a forbidden value. Images and embedded documents require an explicit unsupported result when OCR/recursive extraction is unavailable, rather than a claim of complete inspection.

Reproduced with a generated DOCX containing `4111 1111 1111 1111` only in its header and a harmless body. Extracted text was `Ordinary business memo`; the payment-card block rule returned `allow`.

Required fix: extract all supported text-bearing document parts and reject any content-bearing parts the implementation cannot inspect. Apply equivalent rules to image/scanned PDFs. Regression fixtures should cover headers, footers, nested tables, comments/text boxes, embedded files and images; never infer clean from empty extracted text.

### R4 — P2: exact-value enrollment and lookup normalize whitespace differently

Location at initial review: `backend/azee/detection.py:29`, `:164`.

Enrollment hashes `value.strip().casefold()`. Evaluation splits text into words and rejoins with one space before hashing. Thus an exact value containing two internal spaces fails to match identical content.

Reproduced with `exact_values=["customer  record"]` and input `customer  record`: decision was `allow`.

Required fix: use one documented normalization function for enrollment and evaluation, including whitespace and case. Add tests for multiple spaces, line breaks, tabs, Unicode and punctuation. Do not silently claim database-record exact matching; this implementation compares normalized token windows.

### R5 — P1: aggregate exact-match workload has no inspection deadline

Location at initial review: `backend/azee/detection.py:162` through `:172`; write serialization at `backend/azee/main.py:56`.

The evaluator iterates up to 100,000 candidate windows for every distinct configured phrase length, hashing a newly joined string each time. The policy limits permit many distinct lengths. Agent event processing runs this inside the global transaction lock, blocking other writes and local logins while it runs. Per-regex timeouts do not bound this loop, nor the combined workload across many policies.

Measured locally: a valid policy with 64 distinct exact-value lengths and a 39,999-character harmless input required **4.734 seconds** for one evaluation. The allowed input and phrase-length space are substantially larger. This timing is an observation on the review environment, not a production benchmark or extrapolated timing guarantee.

Required fix: enforce an aggregate evaluation work/time budget and fail closed on exhaustion; bound candidate lengths/windows and cumulative policy work. Regression must test the whole evaluation deadline, not only an individual regex, and verify that an expensive client cannot hold all write operations indefinitely.

### R6 — P2: protected evidence metadata is mirrored in an unaudited viewer route

Location at initial review: `backend/azee/main.py:373` through `:380`; `backend/azee/services.py:88` through `:89`.

The evidence API requires analyst/admin and audits reads. However, incident detail returns full `Event.body` to any authenticated user, including viewers. That body includes the file path, digest, process, groups, destination and complete decision, duplicating the separately protected evidence components. Hiding the `evidence` array from viewers therefore does not prevent access to the same source information. The duplicate fields also remain plaintext in the database even though the evidence component is encrypted.

Required fix: define a deliberate viewer projection and gate/audit access to detailed event fields consistently. Document that searchable incident metadata remains database plaintext unless storage-level encryption covers it. Do not claim that AES-GCM encryption of one duplicate protects every stored copy.

### R7 — P2: peak risk and displayed factors can disagree after correlation

Location at initial review: `backend/azee/services.py:98`.

Correlated incidents keep `max(old_score, new_score)` but always replace factors with the newest event's factors. If a burst subsides after the 10-minute repeat window while the 15-minute correlation window remains active, a later event can produce a lower score. The stored peak is retained while its explanation is replaced by a lower-scoring factor list.

Required fix: preserve factors from the event that established the retained peak, or expose separate current and peak score/factor pairs. Test decreasing repetition across the two time windows and assert that the displayed explanation corresponds to the displayed score.

### R8 — P2: evidence does not identify the exact policy revision evaluated

Location at initial review: `backend/azee/services.py:60` and `backend/azee/detection.py:192`.

The policy input passed to evaluation contains its ID but not its stored revision; the resulting decision contains policy name and ID without an immutable version or policy digest. Policy history exists, but an investigator cannot reliably identify which revision produced an older event, especially during edits, rollbacks and correlated events.

Required fix: capture the individual policy revision and global policy-set revision, or an immutable snapshot digest, in every decision/evidence record. Regression should create an event, change/rollback the policy, and show that the original incident still resolves to the exact evaluated configuration.

## Controls inspected with no demonstrated bypass

- User session tokens and endpoint tokens use separate lookup paths. Both are random and stored as hashes. Existing tests confirm endpoint tokens cannot access the overview and user tokens cannot access agent policies.
- Local passwords use Argon2. User creation validates minimum password length. The initial bootstrap password configuration is a separate operator-controlled boundary.
- Enrollment token consumption is a conditional SQL UPDATE on unused/unexpired state in the same transaction as endpoint creation. It does not rely on a read-then-write boolean alone. Existing tests confirm sequential replay and expiry rejection; concurrent PostgreSQL enrollment was not exercised here.
- Mutating event and heartbeat routes recheck revocation in their write transaction. Existing tests confirm basic revocation.
- OIDC verifies RS256, issuer, audience, expiry and subject against a configured HTTPS JWKS URL. No live identity provider was exercised. Local session lifetime after OIDC exchange and enterprise deprovisioning behavior require deployment policy.
- The audit chain uses canonical JSON, HMAC, previous hash and explicit verification. Mutation callers hold an in-process lock through commit; PostgreSQL additionally takes a transaction-scoped advisory lock. Existing tests detect modified audit/evidence data. Multi-process PostgreSQL concurrency and external anchoring were not tested. Local valid-chain verification cannot detect removal of trailing history without a trusted checkpoint.
- Evidence uses AES-GCM with object/kind associated data and digest verification; stored raw matches are redacted. R2 and R6 limit the actual privacy guarantees.
- At initial review custom regex syntax was validated and individual searches had a timeout, but aggregate work lacked a bound. See the R5 closure entry above for the implemented total deadline and its limitations.
- Webhook delivery validates public HTTPS destinations, pins a validated IP for the connection, preserves TLS hostname verification, refuses redirects and signs the canonical payload. Existing retry/validation tests use controlled test senders; no external notification was sent during review.
- CSV output prefixes formula-like cell values. Existing test covers the implemented escape behavior.

## Endpoint metadata and truth boundaries

Authenticated endpoint identity is injected server-side rather than read from a submitted endpoint ID, and the server overrides demonstration status from its stored endpoint record. This protects device-row attribution. User, groups, application, file digest, timestamp and reported enforcement remain client assertions. An enrolled client can submit a group excluded by policy or claim a file was blocked. The `agent_reported` label and block-count note are therefore material, not cosmetic.

Do not present these claims as independently attested identities or enforcement. For trusted group exceptions, derive membership from an enterprise identity mapping or clearly scope the exception to cooperative agents. The controlled-copy agent can enforce its own transfer path; possession of its credential does not prove every operation on that computer was observed. No claim of arbitrary OS-level prevention follows from these APIs.

## Independent review checks before remediation

1. Read all backend modules listed in the scope, plus the newly added outbox worker and the current backend test suite.
2. Ran `backend/tests/test_platform.py` against isolated temporary SQLite databases: **11 passed**, one Starlette/httpx deprecation warning.
3. Independently reproduced R1 and R2 through FastAPI TestClient with isolated temporary storage, synthetic harmless content and an administrator-created test policy.
4. Independently reproduced R3 and R4 by calling the actual extractor/evaluator with synthetic inputs.
5. Measured the bounded synthetic EDM case described in R5.

No product implementation files were changed by the reviewer. No external webhooks, real endpoint monitoring or sensitive user files were used. These tests do not establish PostgreSQL, TLS proxy, live OIDC, agent installer or production concurrency behavior.

## Original closure criteria

| Gate | Required evidence |
|---|---|
| Authoritative gateway decision | One evaluation context; endpoint/user/application/destination block tests; no accepted object on block/warn. |
| Managed upload lifecycle | Explicit object model or no retention; access tests; expiry/deletion; evidence setting semantics documented and tested. |
| Complete-or-denied document inspection | Header/footer and embedded/image fixtures; unsupported parts return denied/incomplete; extraction limits verified. |
| Aggregate inspection budget | Deadline or work bound across detectors/policies/EDM; safe error response; no transfer on incomplete evaluation. |
| Exact matching consistency | Shared normalization with whitespace/case/Unicode regression tests. |
| Evidence authorization | Viewer cannot read protected fields through another route; detailed reads audited; plaintext metadata scope documented. |
| Explainable risk | Each displayed score has matching factors, including correlated events and declining bursts. |
| Reproducible decisions | Policy and policy-set version/digest persisted and stable across edits and rollback. |
| Core security regressions | Re-run auth, enrollment replay/revocation, evidence/audit tampering, fail-closed upload, retention and webhook tests after fixes. |

See the dated closure table at the top and VALIDATION.md for the coordinator's subsequent regression results. Independent re-review, process-isolated parser testing and production deployment validation remain required before a production security claim.
