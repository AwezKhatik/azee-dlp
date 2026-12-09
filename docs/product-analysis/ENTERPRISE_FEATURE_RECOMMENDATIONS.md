# Enterprise feature recommendations and implementation blueprint

> **Current validation scope:** Only P0 evidence review and the proposed Windows managed-copy prototype are the next bounded slice. Broad native endpoint, AI, UI redesign and architecture programs below are deferred options, not approved or required implementation. Read the validation refinement at the end and [verified P0 register](VERIFIED_P0_DEFECT_REGISTER.md), [analysis provenance](ANALYSIS_PROVENANCE.md), and [prototype design](ENDPOINT_PROTOTYPE_DESIGN.md).

Analysis date: 2026-11-01. All designs below are **proposals**, not implemented capabilities or Trellix parity claims. Paths are relative to the Azee-DLP project. Read CURRENT_ARCHITECTURE.md and TRELLIX_CAPABILITY_ANALYSIS.md for verified boundaries. Estimates are engineer-weeks, including focused tests, excluding procurement and customer rollout; uncertainty is approximately ±50% pending prototypes.

## Preserve the working foundation

Retain deterministic classification (`backend/azee/detection.py`, `patterns.py`), versioned EDM datasets and protected documents (`edm_datasets.py`, `protected_documents.py`, `idm_controls.py`), bounded extraction/OCR, policy history, encrypted evidence, device enrollment, and durable integration delivery. `agent/src/azee_agent/core.py:Agent.controlled_copy` inspects the same bytes it writes; its watcher is observation only. `ml_evaluation.py:evaluate_samples` already provides ephemeral ML evaluation and explicitly does not enforce. Improve these components incrementally. The product is an original implementation informed by MyDLP, not a drop-in Erlang/MySQL fork.

## B1. Truthful coverage and enforceable decision receipts — P0, 2–4 weeks

**Problem/evidence:** `services.py:overview` supplies fixed percentage deltas and channel coverage; `Agent.controlled_copy` obtains a decision before a separately evaluated event report. Policy decisions and actual enforcement must remain distinct.

**Requirements:** Calculate time-window deltas from observations; return unknown for absent denominators; show declared, configured, healthy and tested coverage separately. Bind each managed-transfer authorization to endpoint, bytes, destination, policy revision, expiration and nonce.

**Architecture/workflow:** Existing evaluator issues a signed short-lived receipt; agent performs allowed operation and reports receipt plus outcome. Ingestion validates signature, digest, identity, expiry and replay policy before correlating. Store decision and outcome independently; untrusted reports remain explicitly attributed.

**Frontend:** Overview evidence drilldowns, coverage matrix and incident decision/outcome badges. **Backend:** Extend overview and event ingestion, add receipt service. **Database:** DecisionReceipt with unique nonce, immutable policy digest, expiry and outcome reference; aggregate windows. **API:** Extend `/api/agent/evaluate`, `/api/agent/events`, `/api/overview` without removing legacy response fields initially.

**Security/performance/dependencies:** Server-side signing key separated from evidence keys; bounded receipt lifetime; signature validation must not imply OS attestation. Reuse current idempotent event IDs and policy revisions. Indexed window aggregation rather than per-request full scans.

**Tests/acceptance:** Empty deployment shows unknown coverage and no fabricated change. Known fixtures yield exact deltas. Policy changes between decision and report preserve original authorization. Modified/replayed/foreign-device receipts fail closed. Actual blocked count excludes observations and merely requested block decisions.

## B2. Production identity, evidence keys and audit integrity — P0/P1, 6–10 weeks

**Evidence:** `main.py:183` exchanges OIDC identity for local sessions; `security.py:Security` derives encryption/audit/matching keys from one secret; `Security.verify` states suffix-truncation limitation. Roles are admin/analyst/viewer in `frontend/src/api.ts`.

**Requirements:** Browser authorization-code/PKCE login, identity lifecycle, separately scoped evidence privileges, session revocation, key rotation without evidence loss, external audit anchoring. Keep single-customer deployments until isolation is proven.

**Architecture/workflow:** Identity adapter maps validated subject and group claims to internal roles; short sessions recheck revocation. Envelope-encrypt evidence using versioned data keys wrapped by configured KMS. Export audit head and sequence to immutable external storage periodically; verify local history against anchors.

**Frontend:** SSO login, role/identity administration, evidence access reasons and audit verification status. **Backend:** Identity adapter, authorization policy module, key provider, anchor worker. **Database:** ExternalIdentity, RoleBinding, revoked sessions, key_id on ciphertext, AuditAnchor and access reason. **API:** `/api/auth/authorize`, callback, session revoke, role bindings, key status, audit anchor verification; privileged actions require server authorization.

**Security/performance/dependencies:** PKCE/state/nonce, fixed redirect URIs, break-glass account controls; no client secrets in browser; KMS availability and identity provider integration. Cache wrapped keys briefly with bounded expiry; rotate matching indices explicitly because changing HMAC keys changes lookup values.

**Tests/acceptance:** Wrong issuer/audience/nonce denied; deprovisioned identity loses access within agreed five-minute target; evidence role denied to unrelated viewers; old/new evidence decrypts during rotation; lost audit suffix detected against anchor; restore drill proves key recovery. Cost medium: KMS operations and immutable storage; no need for AI.

## B3. Bounded inspection and measurable detection quality — P0/P1, 5–8 weeks

**Evidence:** Existing RE2/context validation, EDM, IDM and OCR are substantive implementations. Application budgets are not process isolation; `ml_evaluation.py` already rejects overlapping training/test groups.

**Requirements:** Enforce CPU/memory/wall-clock and archive expansion limits outside parser processes; preserve partial/failed extraction outcomes; measure per-format precision, recall and latency on independently labeled corpora. Do not treat absence of extracted text as a clean document.

**Architecture/workflow:** API schedules bounded inspection jobs to isolated workers without network access; worker emits typed segments and coverage reasons; existing deterministic evaluator consumes segments. Version detector configuration and fixture corpus. Add source-group holdouts and language-specific OCR slices.

**Frontend:** Classification quality page, false-positive review queue, extraction coverage explanation. **Backend:** Inspection supervisor and evaluation runner around existing modules. **Database:** InspectionJob, DetectorEvaluation, corpus version/digest and aggregate metrics; sensitive samples remain in restricted storage. **API:** `/api/inspection-jobs`, `/api/detector-evaluations`, evaluation results.

**Security/performance/dependencies:** Process/container resource controls, short-lived encrypted scratch storage, explicit deletion, queue backpressure. Keep synchronous bounded text path for interactive policy tests. Costs medium to high for OCR CPU and labeled datasets; GPU optional only if benchmark justified.

**Tests/acceptance:** Malformed, oversized, encrypted, nested and timeout fixtures never return clean success; killed workers cannot stall API; exact-record synthetic tests preserve row relationships; benchmark reports precision/recall with sample counts and uncertainty. Launch gates are chosen per detector/business use, not one unsupported global accuracy claim.

## B4. Governed policy lifecycle and simulation — P1, 5–8 weeks

**Evidence:** `main.py` policy test/history/rollback routes and `App.tsx:PolicyEditor`, `PolicyHistory` already exist. Extend them rather than rebuilding policy CRUD.

**Requirements:** Draft/review/approved/active lifecycle; separation of author and approver where enabled; conflict explanations; targeted canary deployment; simulation against privacy-minimized representative events; controlled rollback.

**Architecture/workflow:** Immutable policy bundle compiler produces digest and coverage requirements. Simulation compares current/candidate decisions; approved bundle moves through canary rings; agents acknowledge revision before effective coverage changes.

**Frontend:** Guided editor (scope → detection → action → exceptions → test → review), diff viewer, impact preview and deployment progress. **Backend:** Bundle compiler, approval state machine, simulation worker. **Database:** PolicyBundle, Approval, SimulationRun, DeploymentRing, DeviceAcknowledgement. **API:** `/api/policy-bundles`, `/simulate`, `/approve`, `/activate`, `/rollback` under bundle resources.

**Security/performance/dependencies:** Immutable approval target prevents edit-after-approval; bounded replay; no raw evidence exposed to authors without permission. Reuse policy revisions, EDM/IDM indices and B1. Keep deterministic stable priority semantics; simulation reflects incomplete replay context explicitly.

**Tests/acceptance:** Self-approval blocked when required; stale revisions rejected; rollback preserves old semantics; canary failure pauses rollout; simulation reports decision differences and uninspectable cases. Cost low-medium; no LLM is necessary for authoring correctness.

## B5. Credible endpoint prevention — P1 staged, 20–40 weeks for first Windows pilot

**Evidence:** `core.py:Agent.heartbeat` caches informational policies; `controlled_copy` denies transfers without server authority. Native interception, tamper protection and offline evaluation are separate engineering work.

**Requirements:** Signed service and updates, OS-protected credentials, bounded encrypted spool, health inventory, supported Windows removable-media/file-transfer enforcement, signed offline policies and expiry behavior. Clipboard/printing/browser require separate adapters and acceptance suites. macOS and Linux are separate products/coverage tracks.

**Architecture/workflow:** Privileged narrow enforcement service talks to unprivileged extraction/evaluation worker over authenticated local IPC. Signed bundles contain evaluator compatibility version and expiry; reconcile events on reconnect. Start with one well-defined channel; do not promise universal interception.

**Frontend:** Coverage per OS/channel/version, policy freshness, rollout rings, update failures and reconnect diagnostics. **Backend:** Device inventory, signing, update manifest and deployment coordinator. **Database:** DeviceCertificate, AgentRelease, Deployment, ChannelHealth. **API:** `/api/agent/releases`, `/api/agent/attestation`, `/api/agent/health`, rollout controls.

**Security/performance/dependencies:** Windows signing and native engineering, driver review if chosen, uninstall authorization, local IPC ACLs, anti-rollback and certificate revocation. Administrators controlling a host remain a threat boundary; avoid impossible tamper-proof claims. No monitoring outside authorized scope.

**Tests/acceptance:** Supported blocked copy writes no destination bytes; offline behavior deterministic; stale/replayed bundle denied; signed rollback recovery works; unauthorized service stop detected; stress suite proves no filesystem deadlocks. Agree p95 interactive latency and CPU budget on reference hardware before pilot. Cost high: specialist engineering, signing, OS lab and ongoing compatibility maintenance.

## B6. Incident casework, exceptions and integration — P1, 5–8 weeks

**Evidence:** `main.py:incident_update` stores status and replaces a note; incident detail and evidence access are audited. Webhook outbox exists, but full case assignment and approval-driven exceptions need explicit models.

**Requirements:** Owner/queue, immutable comments, SLA, reason-coded false positives, scoped expiring exception requests, evidence access controls, reliable SIEM/SOAR delivery.

**Architecture/workflow:** Event correlation retains immutable underlying events; case changes append timeline entries. Exception approval creates a scoped versioned rule with expiry; delivery worker emits versioned minimal events with idempotency keys and signed payloads.

**Frontend:** Searchable triage queue, saved filters, assignment, evidence drawer, decision explanation and case timeline. **Backend:** Case/exception services and export adapter registry. **Database:** CaseAssignment, Comment, CaseTransition, ExceptionRequest, delivery schema version. **API:** `/api/incidents/{id}/comments`, `/assign`, `/exceptions`; paginated timeline and delivery retry.

**Security/performance/dependencies:** Authorize every case/evidence object; redact outgoing fields; avoid exporting full matches by default. Reuse outbox and roles, strengthen with B2. Acceptance: concurrent assignments reject stale updates; comments remain historical; expired exception stops allowing; duplicate deliveries produce one downstream case; unauthorized evidence access is denied and logged. Cost medium; conventional reason codes outperform speculative automatic tuning initially.

## B7. Scalable, operable single-customer platform — P0/P1, 6–10 weeks

**Evidence:** `main.py:analytics` loads all incidents; incident/discovery pagination occurs after loading; `db.py:database` uses create_all; `worker.py` holds delivery transaction during outbound request. Docker Compose is a single-host topology.

**Requirements:** SQL pagination/aggregation, migrations and constraints, bounded retries/queues, worker leases, health SLOs, backup/restore and capacity evidence. Avoid microservices until measured load requires separation.

**Architecture/workflow:** Retain FastAPI modular monolith/PostgreSQL; use DB outbox leases with expiry, send outside long transaction, acknowledge by lease token. Add indexed summaries and cursor pagination, scheduled retention, migration deploy gate. Separate extraction workers first.

**Frontend:** System health with queue age, extraction failures, policy lag, database pressure and backup freshness. **Backend:** Repository/query layer, migrations, metrics, retention scheduler. **Database:** Explicit foreign keys after orphan cleanup, indexes, lease fields and aggregate tables. **API:** Cursor versions of list endpoints; restricted `/api/system/health` and job status.

**Security/performance/dependencies:** Authenticated operational metrics; aggregate labels must not contain usernames or secrets; tested database recovery and resource budgets. Proposed initial benchmark: 1 million incident rows, 100 sustained event/s, p95 list response <500 ms on documented hardware, no lost accepted events across worker restart; revise targets using expected fleet size. Restore target RPO ≤15 minutes/RTO ≤4 hours requires suitable managed DB/backups, not code alone. Cost medium and load dependent.

## B8. Network/email and cloud discovery adapters — P2, 8–16 weeks per first adapter

**Evidence:** Managed upload endpoints do not transparently inspect browsers or forward to destination. Current integrations are webhooks; they are not SaaS data scanning.

**Requirements:** Choose one customer-driven integration first: SMTP relay, ICAP with supported gateway, Microsoft 365, or Google Workspace discovery. Distinguish inline prevention from API-based retrospective scanning/remediation.

**Architecture/workflow:** Adapter authenticates trusted gateway or scoped cloud identity, checkpoints inventory/deltas, retrieves permitted content, sends to existing inspection engine, records decision and adapter-supported outcome. Remediation is separately authorized, reversible where possible, and idempotent.

**Frontend:** Connector setup with scope preview, scan progress, coverage gaps, throttling, retention and remediation review. **Backend:** Connector interface with discover/fetch/checkpoint/remediate; secret broker and isolated workers. **Database:** Connector, ScopeGrant, ScanJob, Checkpoint, ExternalObjectVersion, RemediationJob. **API:** `/api/connectors`, `/test`, `/scan-jobs`, `/remediation-jobs` and explicit approve action.

**Security/performance/dependencies:** Official provider APIs and license review at implementation; least privilege, webhook verification, token rotation, residency/consent, egress allowlists. HTTPS network visibility requires a supported TLS-terminating gateway; API cloud scanning does not provide real-time browser blocking. Delta sync, rate-limit backoff and content-hash cache control cost.

**Tests/acceptance:** Revoked scope immediately stops reads; checkpoints survive crashes; deleted/updated objects reconcile; throttling does not drop objects; remediation only touches approved object/version; coverage reports excluded repositories. Cost medium-high: API licensing, egress, storage and parser workloads.

## Differentiation decisions

| Enhancement | Feasibility/infrastructure | Value and cost | Privacy and difficulty | Recommendation |
|---|---|---|---|---|
| Context-aware detection | Existing context validators, groups/destinations; strengthen trusted identity | High false-positive reduction; low runtime cost | Endpoint identity currently self-reported; medium | P1 B3/B4, first priority over AI |
| Risk-based enforcement | Existing explainable risk factors; calibrated per-channel model | Useful triage; cheap computation | Avoid treating a heuristic score as proof of intent; medium | P2 after outcome calibration; human approval for new blocks |
| False-positive tuning | Labeled case outcomes and offline replay | High value; analyst labeling dominates cost | Poisoned/biased labels could disable protection; medium | Suggest changes, never automatically relax policy |
| Cloud discovery/DSPM | B8 object inventory plus exposure/permissions graph | High value for excessive sharing; medium-high recurring scan cost | Consent, residency and repository access; high | P2 inventory, P3 exposure graph |
| Data lineage | Source object IDs and provider revision/event metadata | Useful where provenance exists; high integration cost | Must report inferred links/confidence; high | P3; do not infer lineage from hash equality alone |
| UEBA/insider risk | Stable identity, time-series baselines, case labels | Potential value but sparse ground truth; high operations cost | Workforce surveillance and bias risks; high | P3 opt-in, aggregate baselines and explainable analyst signals |
| AI-assisted investigation | Redacted case facts with provenance, isolated optional model gateway | Can reduce reading effort; token/inference and evaluation cost | Prompt injection, sensitive evidence disclosure; high | P3 grounded summaries with citations and no autonomous actions |
| Natural-language policy authoring | Typed schema compiler plus deterministic simulation | Convenience; medium cost | Ambiguity and malicious instructions; medium-high | P3 draft only, human approval mandatory; existing form remains authoritative |
| Intelligent classification | Existing local ML evaluation plus broader holdout corpus | Useful for semantic documents; less suitable for exact IDs | Training-data exposure and drift; high | Experiment only until measured precision/recall beats deterministic baseline |
| Compliance reporting | Versioned policy/case/audit snapshots and report templates | High enterprise value; low-medium cost | Minimize exported personal data; medium | P1 scoped evidence reports, no unsupported certification claims |

No new dependency is installed by this analysis. Reuse standard detection for exact identifiers, EDM, fingerprinting and validation: it is easier to explain, cheaper and more predictable than an LLM. AI output must never become an unreviewed enforcement decision.

## Validation refinement: selected endpoint scope

For the next proposed implementation slice, B5 is explicitly deferred beyond the **3–6 engineer-week managed-copy prototype** described in [ENDPOINT_PROTOTYPE_DESIGN.md](ENDPOINT_PROTOTYPE_DESIGN.md). B1 receipt work overlaps that prototype and must not be double-counted. [WINDOWS_ENDPOINT_FEASIBILITY.md](WINDOWS_ENDPOINT_FEASIBILITY.md) compares Microsoft-supported mechanisms and current signing uncertainty. No minifilter/device policy/browser extension is installed or selected for this first experiment.

The bounded slice preserves FastAPI, SQLAlchemy, React, the Python agent and existing deterministic detection. It introduces no AI work or frontend rewrite. Wider B2–B8 proposals remain separately gated future options, not immediate dependencies of a laboratory prototype. The startup-disabled 411-pass/20-skip rerun improves evidence but does not close default-startup reliability. Reported blocked outcomes are separate from attested enforcement; preserve the existing distinction where verified rather than claiming all blocked counters are fabricated.


## Final default-configuration validation

The unchanged default combined command was rerun: **409 passed, 2 failed, 20 skipped, 2 warnings in 106.59s**. The same OCR-health failures recurred: `backend/tests/test_ocr_health.py:44` expected 200 but received 409, and line 63 timed out waiting for the startup probe to enter. The controlled startup-disabled run remains **411 passed, 20 skipped in 111.70s**. Default-suite reliability is therefore an open P0 gate, not pending validation. Global-lock/background-lifecycle contention is supported by source and controlled probes; the exact earlier lock holder was not instrumented, so the complete causal sequence is not proven. No production fix was made. See [provenance](ANALYSIS_PROVENANCE.md) and [verified defect register](VERIFIED_P0_DEFECT_REGISTER.md).
