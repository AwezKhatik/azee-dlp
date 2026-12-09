# Azee-DLP capability audit

Assessment date: November 6, 2026. Status reflects source behavior and recorded
verification. The [channel matrix](CHANNEL_COVERAGE_MATRIX.md) separates
enforcement from observation.

| Capability | Status | Source and evidence |
| --- | --- | --- |
| Built-in detectors and reusable definitions | Implemented | `backend/azee/detection.py` defines the engine detectors. `classification_library.py` provides the editable, versioned pattern catalog. Stable pattern references are resolved on policy save and simulation. |
| Classification profiles and tests | Implemented within supported methods | `backend/azee/main.py` stores profiles separately from enforcement. Policy assignment carries source ID and revision with a detection snapshot. `backend/tests/test_classification_workflow_resources.py` covers EDM, IDM and SSN profiles. |
| Structured EDM | Implemented centrally | `edm.py` matches fields from the same imported record. `edm_datasets.py` manages linked revisions. The refresh API stages and validates replacements before activation. |
| Windows EDM enforcement | Verified on Windows loopback | The source agent and server exercised managed copy, gateway, refresh, policy synchronization, masked incidents and offline denial. A second Windows PC, packaged enrollment and real LAN TLS remain deployment checks. [Verification record](EDM-WINDOWS-VERIFICATION.md) |
| Document fingerprinting | Implemented for supported extracted text and whole-file hashing | `idm.py` matches copied passages. `protected_documents.py` binds registered document revisions. Coverage depends on extractable text and configured thresholds. |
| OCR | Partially supported | `ocr/documents.py` and `ocr/worker.py` process supported images, PDFs and Office content within budgets. Readiness is runtime specific. |
| Classification labels | Partially supported | `labeling.py`, `label_metadata.py` and agent `file_labels.py` support mapped metadata claims, local tags and explicit inheritance. Claims are unverified and can add restrictions. |
| Windows USB/WPD controls | Partially supported | The separate native service applies configured class-wide device restrictions. Physical verification depends on Windows edition, driver stack and hardware. [Device controls](DEVICE-CONTROL.md) |
| Origin attribution and lineage | Partially supported | Event context is endpoint reported. Local tag inheritance records supported parent relationships. Enterprise cloud provenance and original-process interception are outside current coverage. |
| Semantic ML | Experimental | `backend/azee/ml_evaluation.py` evaluates models and baselines. Production decisions use the existing deterministic engine. |
| Offline EDM | Unavailable | `agent/src/azee_agent/core.py` caches policy metadata and queues encrypted observations. The server retains the private index and returns authoritative decisions. |
| Universal interception | Unavailable | Managed copy and gateway are explicit enforcement entry points. Browser, clipboard, print and ordinary application transfers have no dedicated interception adapter in this deployment. |

The recorded Windows result uses Windows 10.0.26300.0, temporary files and a
real HTTP listener bound to loopback. Use the separate-PC checklist to verify
certificate trust, approved account permissions, package behavior and actual
destination filesystem before expanding the deployment. [Windows verification](EDM-WINDOWS-VERIFICATION.md)

| Area | Code locations | Limitation and required change | Priority |
|---|---|---|---|
| RE2, context and checksums | `backend/azee/patterns.py`, `backend/azee/detection.py` | Bounded format and proximity rules. Maintain regression samples for lookalikes and qualifiers. | P2 |
| Keywords and dictionaries | `backend/azee/detection.py`, `backend/azee/classification_library.py`, `frontend/src/DictionaryManager.tsx` | Literal terms are copied into the chosen configuration. Record version and evaluate real false positives before changing semantics. | P2 |
| Dataset refresh | `backend/azee/main.py`, `backend/azee/edm_datasets.py`, `scripts/push_edm_refresh.py` | Synthetic exporter verified. Connect an approved source and add activation canaries. | P1 |
| Endpoint package and sync | `agent/src/azee_agent/windows_launcher.py`, `agent/src/azee_agent/core.py`, `backend/azee/installer.py`, `backend/azee/endpoint_health.py` | Missing console forwarding and delayed cache acknowledgment were targeted in Phase 1. Verify clean installation and policy sync on the second PC. | P0 |
| Transport and enrollment | `backend/azee/agent_gateway.py`, `scripts/prepare-lan-agent.py`, `agent/src/azee_agent/core.py` | Verify trusted and invalid certificate paths over real TLS locally, then verify the deployed LAN listener. | P0 |
| Enforcement and evidence | `agent/src/azee_agent/core.py`, `backend/azee/main.py`, `backend/azee/services.py`, `frontend/src/App.tsx` | Managed paths are scoped. Verify both actual destination effects and versioned evidence in the deployment. | P0 |
| OCR and IDM | `ocr/documents.py`, `ocr/worker.py`, `backend/azee/idm.py`, `backend/azee/idm_controls.py` | Representative corpus and per-format performance baseline are needed. | P2 |
| Labels and ML | `backend/azee/label_metadata.py`, `backend/azee/labeling.py`, `backend/azee/ml_evaluation.py` | Authenticated vendor labels and representative shadow-model evaluation remain future work. | P3 |

