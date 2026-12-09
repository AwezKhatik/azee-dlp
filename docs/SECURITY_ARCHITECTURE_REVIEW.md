# Security architecture review

Assessment date: November 6, 2026. The managed copy and upload gateway are the
principal content enforcement boundaries. The server holds classification
configuration and private indices. The Windows endpoint supplies local content
and reports the result of an explicit managed copy.

| Boundary | Existing control | Residual exposure or verification |
| --- | --- | --- |
| Management and endpoint authentication | Separate role-checked management sessions and enrolled device credentials. Enrollment tokens expire and are single use. | Agent context remains endpoint reported. Verify remote HTTPS and revocation from the target endpoint. `backend/azee/main.py` |
| Remote agent listener | Agent gateway permits health and agent API routes. Agent validates TLS certificates and refuses redirects. | Same-machine HTTP tests establish application behavior. The target PC still needs LAN reachability and certificate trust verification. `backend/azee/agent_gateway.py`, `agent/src/azee_agent/core.py` |
| Private EDM index | Domain-separated keyed hashes and record relationships stay server side. Index data and keys are omitted from public policy responses. | Protect database and server key together. The server is required for endpoint EDM decisions. `backend/azee/edm.py`, `edm_datasets.py`, `services.py` |
| Refresh authority | Dataset-scoped refresh credential and version validation. Activated revisions propagate to linked policies. | Test scheduled exports with the intended service identity and store credentials securely. `backend/azee/main.py`, `scripts/push_edm_refresh.py` |
| Managed copy | Agent reads and hashes a bounded snapshot, requests a server decision, then publishes the inspected bytes using an exclusive hard link. Failed decisions deny writing. | Verify destination filesystem and endpoint account. Same-account filesystem races and privileged endpoint interference remain outside the trusted deployment boundary. `agent/src/azee_agent/core.py`, [agent contract](AGENT.md) |
| Transfer evidence | Authenticated decision receipt binds the evaluation to the reporting endpoint and event context. Delayed reports retain evaluated policy revision. | Reports remain agent assertions about the file operation. Regression tests cover tampering, cross-endpoint misuse and replay. `backend/azee/main.py`, [Windows test record](EDM-WINDOWS-VERIFICATION.md) |
| Extraction | Bounded input and OCR processing, explicit partial or failed status, and configured incomplete-inspection behavior. | Format support, model readiness and extraction quality need deployment and corpus validation. `backend/azee/detection.py`, `ocr/worker.py` |
| Embedded labels | Unverified claims may add restrictions. Policy preparation rejects label-based allow conditions. | Authenticate enterprise labels through a separately reviewed trust integration if trusted issuance is required. `backend/azee/labeling.py`, `detection.py` |
| Evidence and gateway storage | Masked findings, encrypted evidence and retained upload bytes, and integrity-checked retrieval. Gateway retention requires explicit opt-in. | Verify expiry cleanup, backup policy and access governance in production. `backend/azee/security.py`, `main.py` |
| Audit | HMAC-authenticated audit chain and role-restricted verification. | Independent audit anchoring and key lifecycle remain deployment hardening work. `backend/azee/security.py`, [architecture](ARCHITECTURE.md) |

The Windows loopback record covers source-agent enforcement, receipt reporting
and server behavior. Second-PC package validation and physical USB/WPD behavior
are separate checks. [Windows verification](EDM-WINDOWS-VERIFICATION.md) · [Device verification](DEVICE-CONTROL.md)

