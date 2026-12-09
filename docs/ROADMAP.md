# Product phases and acceptance criteria

## Delivered evaluation MVP

React management console; FastAPI APIs; development SQLite and PostgreSQL deployment configuration; roles and sessions; optional OIDC token verification; scoped native folder observation and discovery; controlled-copy and managed-upload enforcement; deterministic detectors; prioritized policies with exceptions and revisions; correlated incidents, explainable risk, encrypted evidence and audit; retention, reporting and webhook outbox. MyDLP source inventory and reuse decisions are in MYDLP-ANALYSIS.md. All runtime implementation is original.

The supported controls protect only participating inspection points. A watcher is observational, and a device credential does not attest the operating system, actor or reported result. Initial acceptance uses generated sensitive fixtures, actual API enrollment and real local file writes, with labels wherever synthetic dashboard records are loaded.

## Phase 2 — production service and operating-system adapters

Build and independently assess a signed Windows service and minifilter with handle-based file operations and tamper protection. Define user-visible policy notices and explicit authorization. Add device identity, signed policy distribution, signed decision receipts, offline behavior and bounded encrypted queues. Separate removable-media interception from managed copying; test supported filesystems and device types. Add print and clipboard adapters with documented coverage per Windows version and application. Browser upload adapters must be explicitly deployed enterprise extensions or an approved proxy; no claim of universal HTTPS inspection.

Acceptance: unauthorized test transfers are refused before bytes reach the destination; same-account race and service-stop threats are tested; warning/override paths are audited; agent upgrades and rollback are signed; unsupported paths visibly report coverage gaps; no covert capture occurs.

## Phase 3 — network, email and cloud

Detection accuracy work now includes custom RE2 candidate matching with optional
nearby literal context, explicit validators and minimum occurrence thresholds.
See CONTEXT-DETECTION.md. These settings improve existing local discovery and
managed inspection; they do not add source connectors. Remaining discovery
coverage now includes bounded PDF/Office/multipage image OCR (see OCR.md). Remaining priorities are archive extraction and individually
authorized email, database and cloud adapters with tested scope and reporting
of inaccessible/uninspectable content.

Implement isolated ICAP and SMTP adapters informed by MyDLP's verified architecture, using maintained protocol libraries and strict MIME/archive limits. Integrate approved proxies for HTTPS visibility and provider-specific cloud/SaaS APIs with narrowly scoped permissions. Handle asynchronous cloud scan versus synchronous blocking explicitly. Add bounded extraction workers, malware scan integration, expanded OCR, supported archives and recursive attachment policies with total expansion budgets. Preserve source-specific evidence components and time synchronization.

Acceptance: supported proxy/gateway enforcement tested end-to-end; TLS fails closed; attachments and malformed containers have bypass regressions; connector revocation and retries work; cloud permission/scope and encrypted-traffic blind spots are displayed.

## Phase 4 — scale, enterprise identity and operational security

Move aggregate analytics/search into indexed database queries; add an event queue when measured ingestion volume justifies it. Introduce migration tooling, API pagination throughout, per-tenant authorization if multitenancy is required, shared rate limits, OIDC authorization-code/PKCE, enterprise MFA/provisioning, external secret management and key rotation. Export audit checkpoints to independently controlled immutable storage. Define backups, recovery objectives, retention schedules and monitored capacity.

Acceptance: measured load SLOs, retry/deduplication and crash recovery, verified migrations/rollback and backup restores, cross-role/tenant access tests, key-rotation rehearsals, and detection of audit-tail truncation from an external checkpoint. Kubernetes deployment follows these tests rather than replacing them.

## Phase 5 — behavior analytics and optional AI

Develop explainable mass-copy/upload and unusual-destination baselines with documented observation windows, data quality and sensitivity weighting. Evaluate false-positive rates using labeled, consented datasets; distinguish a recommendation from an enforcement decision. Add opt-in AI classification/summaries behind a redaction and data-residency boundary, preserving deterministic detection. Keep model output untrusted and avoid automatically changing policy or initiating remediation without operator authorization.

Acceptance: calibrated precision/recall and false-positive investigation; known cold-start and missing-telemetry behavior; analyst-visible reasons, model/version provenance, deterministic fallback and exportable evaluations; no silent external transfer of file content.

## Phase 6 — authorized incident screen evidence

Only after explicit enterprise authorization, implement limited event-triggered screenshots with visible notices where required, scope and retention controls, encrypted object storage and analyst audit. Keep screen snapshots separate from file/process timelines; synchronize timestamps and report clock uncertainty. Camera, microphone and continuous screen surveillance are outside this product plan.

Acceptance: collection-disabled tests, consent/notice and policy-scope tests, data minimization, role restrictions, integrity verification and deletion/retention tests. A screenshot should never be treated as reliable proof of an unobserved transfer.

