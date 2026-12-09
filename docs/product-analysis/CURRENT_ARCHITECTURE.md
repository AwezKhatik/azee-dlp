# Current architecture and verified capability baseline

Review date: 2026-11-01. Target: `projects/azee-dlp`, API version 0.1.0. Parent toolkit HEAD: `b0b485abff802b79d238dd24a9fa4abd0713d3ee`; target project is currently untracked in that parent repository, so that commit does **not** pin the application. All source references below are relative to the target root. This analysis does not certify a deployed environment.

## Scope and evidence standard

Inventoried application backend, frontend, agent, OCR, scripts, deployment manifests, tests and documentation. Inspected the executable source paths identified below; did not exhaustively inspect every generated asset, installed dependency, packaged executable, runtime state, or historical MyDLP file. Existing architecture documents are contextual claims, not substitutes for source evidence. No credential files were read. Production code was not changed. **Verified source** means code path exists; **tested** applies only to the explicit test results below; **unverified** includes production throughput, actual enterprise deployments and platform interception not tested here.

This is an **original MyDLP-informed implementation**, not a running MyDLP fork. The application uses Python/React rather than the historical Erlang/Java/Flex stack. `README.md` and `docs/MYDLP-ANALYSIS.md` document this distinction. Historical source in `../../investigations/mydlp/source` and `ui-source` is reference material. No runtime import of those components was established. Reuse the present detector/policy/evidence contracts; do not import old installers, parsers or cryptography merely to obtain nominal feature parity.

## Component and flow map

| Layer | Actual implementation | Evidence / boundary |
|---|---|---|
| Console | React, TypeScript, Vite; `frontend/src/App.tsx`, `api.ts`, feature helpers and CSS | API-backed screens coexist with unsupported capability labels and misleading overview metrics; UI availability alone is not enforcement. |
| API/control plane | FastAPI `backend/azee/main.py:create_app` (57), nested authenticated routes | Single large application module; management sessions and endpoint credentials have separate dependencies. |
| Persistence | SQLAlchemy, PostgreSQL or SQLite | `db.py:19–217`: JSON-heavy entities; SQLite WAL; startup `create_all`; no declared foreign keys or tenant discriminator. |
| Classification | `detection.py:classify` (189), `evaluate` (231), `extract` (408) | Built-in detectors, regex/keyword context, exact-value HMAC, file SHA-256, EDM and IDM. |
| Agent | `agent/src/azee_agent/core.py:Agent` (309), `cli.py`, Windows launcher/bundle | Authorized folder observer and explicit controlled-copy. No universal OS interception or tamper-protected service. |
| OCR/document extraction | `ocr/documents.py`, `worker.py`, `client/azee_ocr/__init__.py` | Local bounded subprocess, credential-filtered environment, timeout/memory checks; availability depends on configured runtime/models. |
| Events/evidence | `services.py:store_event` (78), `add_evidence` (72) | Server re-evaluates agent-supplied text/context; drops text before persistence; typed encrypted evidence and incident correlation. |
| Integration delivery | `worker.py:deliver` (18), `process_once` (46) | HMAC signed HTTPS webhook, public-address validation/pinning, no redirects, retry up to five attempts; not SMTP inspection or a SaaS connector. |
| Deployment | `Dockerfile`, `compose.yaml`, `scripts/` | API + worker + PostgreSQL; loopback published API, read-only containers, dropped capabilities; not demonstrated HA. |

Flow: local authorized file -> bounded extraction -> authenticated evaluate API -> deterministic policy decision -> controlled-copy enforcement -> encrypted local outbox -> event ingestion -> incident/evidence -> durable webhook delivery. Watcher/discovery begins **after** filesystem activity and cannot retroactively prevent copying. Managed upload accepts/rejects bytes into its own sink, not an arbitrary external destination (`main.py:999–1068`).

## Verified capabilities and limits

| Capability | Status | Source proof and functional boundary |
|---|---|---|
| Authentication/RBAC | Implemented, limited enterprise lifecycle | `main.py:110 require_user`, `122 analyst`, `127 admin`, `161 login`: Argon2 passwords, hashed expiring session tokens. `183 oidc` validates RS256 issuer/audience/expiry, then issues local session. No browser PKCE flow or continuous IdP revocation proof. |
| Agent enrollment | Implemented | `main.py:690 enroll`, `702 revoke`, `712 heartbeat`; one-time enrollment and hashed device credential distinct from management authorization. |
| Deterministic policy engine | Implemented | `detection.py:231 evaluate`: ascending priority then ID; first match; any/all; users/groups/apps/device/channel/destination predicates, allow exceptions and audit mode. Context from endpoint remains reported, not attested. |
| Policy administration | Implemented | `main.py:544 simulate`, `555 add_policy`, `573 edit_policy`, `598 rollback`; revisions and simulation exist. No approval/staged rollout workflow identified. |
| Pattern classification | Implemented | `patterns.py:13 compile_pattern` uses RE2; `detection.py:149 count_qualified_matches` includes proximity, validators and counts. Catalog entries become active through policy linking, not merely because listed. |
| Structured EDM | Implemented bounded subset | `edm.py:95 build_dataset`, `150 match_datasets`; `edm_datasets.py` revision hydration/propagation; API at `main.py:334–418`. This is distinct from whole-file hash matching. |
| Indexed document matching | Implemented bounded subset | `idm.py:94 build_index`, `102 match_documents`; versioned protected documents via `main.py:420–531`; keyed Winnowing passage matching, not semantic paraphrase detection. |
| OCR/document coverage | Implemented optional pipeline | `ocr/documents.py`, client subprocess bounds; `schemas.py:179 Coverage`, `223 ExtractionMetadata`; failed/partial extraction stays explicit. Production accuracy for languages, layouts and hostile files unverified. |
| ML | Evaluation only | `ml_evaluation.py:16 evaluate_samples`: ephemeral Naive Bayes with train/test separation, abstention and deterministic baseline; no deployed model or AI enforcement. |
| Discovery | Implemented narrow scope | `core.py:247 authorized`, `254 read_file`, `471 iter_files`; API `main.py:831 discovery`. Authorized filesystem roots, not Microsoft 365/Google Workspace repositories. |
| Pre-transfer blocking | Implemented only managed paths | `core.py:controlled_copy` requests authoritative decision before writing exact inspected bytes; gateway `main.py:1050`. Other applications bypass these paths. |
| Offline behavior | Partial resilience, no offline evaluation | `core.py:heartbeat` encrypted cache is informational; `submit/flush` spool events. `controlled_copy` fails closed when server unavailable. |
| Incident workflow | Implemented basic | `services.py:78` correlates; `main.py:766 incident_detail`, `788 incident_update`; status/note, risk reasons, evidence, CSV export. Case ownership/SLA/approval workflow not established. |
| Evidence/audit | Implemented with trust limitations | `security.py:23 Security`, AES-GCM and HMAC chain; `main.py:799 evidence` audits analyst reads. External anchoring/key rotation absent. |
| Analytics | Partial, correctness weakness | `services.py:152 overview` loads retained records; lines 199–231 include hardcoded coverage/health/deltas, including 94% on no events. Must not be represented as verified protection. |
| Enterprise channels | Missing implementations in reviewed application | No native USB/clipboard/print/screen interception, SMTP/ICAP relay, TLS proxy or SaaS protection adapter identified; `services.py:CAPABILITIES` explicitly marks planned/limited. |
| Multi-tenancy/HA | Missing application isolation; deployment unverified | `db.py` lacks tenants; shared roles are global; Compose single DB. PostgreSQL availability alone does not establish HA, failover or tenant isolation. |

## Database relationships and constraints

`db.py`: User -> Session (19/27); Policy -> PolicyRevision (34/42); ProtectedDocument -> revision (52/63); EDMDataset -> revision (73/84); Endpoint -> Event and Discovery (94/128/150); Incident -> Event/Evidence (116/128/139); Integration -> Delivery (187/197). Links are string IDs maintained by application code, **not SQL foreign keys**. Unique constraints protect policy revision pairs, document/dataset versions, endpoint event IDs and endpoint/path discovery. Body JSON holds event/incident/policy details; times are ISO strings. These choices ease initial development but require deliberate migrations, typed indexes, transactional lifecycle tests and tenant scope before enterprise scaling.

## Detection and security controls worth retaining

Keep deterministic priority and explicit inspection failure, RE2 constraints, built-in regex deadlines, total cooperative evaluation budget, masked findings, source-location metadata, EDM/IDM version validation, exact inspected byte publication, credential separation, single-use enrollment, hashed tokens, AES-GCM evidence, audited evidence reads, webhook DNS pinning and CSV formula escaping. Do not rewrite these merely for architectural fashion.

## Validation and unknowns

Existing suites cover auth roles, enrollment replay/revoke, idempotency, evidence/audit tampering, simulation/rollback, regex limits, OCR incomplete coverage, EDM/IDM, upload failures, installer restrictions and real test-server agent flows (`backend/tests/test_platform.py`, named feature tests, `agent/tests/test_backend_integration.py`, `ocr/tests`). Test execution result will be recorded in the review. Passing synthetic/temporary SQLite tests does not demonstrate PostgreSQL concurrency, load, production OCR quality, signed installer integrity or OS-wide endpoint prevention. No commercial parity or full platform support is inferred.

### Executed validation

Using the existing project virtual environment, with `PYTHONPATH=backend;agent/src;ocr/client`, ran `python -m pytest backend/tests agent/tests ocr/tests -q -p no:cacheprovider`: **409 passed, 2 failed, 20 skipped**, 95.00 seconds. No dependencies installed. Fixtures use temporary state/test servers rather than production storage. Failures were `test_admin_endpoint_audits_code_only` (expected 200, received 409) and `test_startup_check_is_nonblocking_once_and_caches` (background probe did not enter within one second). Isolated rerun `python -m pytest backend/tests/test_ocr_health.py -q -p no:cacheprovider`: **11 passed**, 2.19 seconds. Full-suite success is therefore **not established**. The module-global health lock (`backend/azee/ocr_health.py:11`, startup thread at 42, manual check at 119) is consistent with timing/shared-state interference, but root cause was not proved. Fix test lifecycle/cleanup and assess real health-check contention before treating CI as reliable. Skipped tests are not passing platform/OCR proof. Warnings included TestClient/httpx deprecation and an intentionally short HMAC key in a JWT fixture; neither alone establishes a production vulnerability.

Additional analytics defect: `services.py:183–195` falls back to all incidents as PII and all blocked incidents as Financial Data. Classification counts must instead derive from explicit finding categories, with Unknown when absent.

## Follow-up validation

Combined suite with **process-local** `AZEE_OCR_STARTUP_CHECK=false`: **411 passed, 20 skipped, 2 warnings in 111.70s**. The two explicit startup tests still opt in via monkeypatch. This removes automatic host-configured startup work; it does not establish that the default full-suite run is reliable or that installed OCR models are ready. The original two failures remain a test-isolation release gate. See [verified defect register](VERIFIED_P0_DEFECT_REGISTER.md) for reproduced metrics, lock contention and enforcement attribution, and [provenance](ANALYSIS_PROVENANCE.md) for source SHA-256 snapshot and environment.

### Default-configuration reproduction completed

Repeated original combined command with `AZEE_OCR_STARTUP_CHECK` absent: **409 passed, 2 failed, 20 skipped, 2 warnings in 106.59s**. Same failures reproduced: `backend/tests/test_ocr_health.py:44 test_admin_endpoint_audits_code_only` receives409 instead of200; `:63 test_startup_check_is_nonblocking_once_and_caches` probe entry wait returnsFalse after1s. Thus these are repeatable in this host/default suite, while startup-disabled control passes411. The observed409 establishes that module lock was held. A candidate earlier starter is `backend/tests/test_agent_gateway.py:10` entering application lifespan; exact holding thread was not instrumented, so that causal attribution remains unverified. No default source fix was made. Rehashed all122 manifest entries after execution: **0 changed**.
