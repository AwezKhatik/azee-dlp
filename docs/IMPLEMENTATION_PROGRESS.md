# Implementation progress

## Phase 0

Reviewed the first-party repository structure and enforcement boundaries,
including the detection engine, policy and dataset storage, receipts and
incidents, dashboard, endpoint source, package and native service, HTTPS
surface, OCR worker, and test harnesses. See the
[capability audit](AZEE_DLP_CAPABILITY_AUDIT.md),
[security review](SECURITY_ARCHITECTURE_REVIEW.md), and
[channel coverage matrix](CHANNEL_COVERAGE_MATRIX.md).

Baseline: 568 backend, agent and OCR tests passed, zero failed, 20 skipped.
Frontend: 81 passed. Logs: `.local/enterprise-baseline.log` and
`.local/enterprise-frontend-baseline.log`.

## Phase 1

**Status: local engineering checks passed. Deployment gate open.**

| Area | Result |
|---|---|
| Existing capabilities | Single-use enrollment, revocable endpoint credentials, TLS verification, server evaluation, explicit managed copy/upload, versioned EDM refresh, and transfer-time incident receipts. |
| New implementation | Packaged `controlled-copy`, `heartbeat`, and `flush` commands use the existing CLI. One heartbeat fetches and validates the cache, persists it, and reports that version. Cache-write failure leaves it unacknowledged. A version race reports outdated. Endpoint health separates cache state from device policy results. |
| Backend and agent tests | 577 passed, zero failed, 20 skipped. Skips were optional OCR runtime dependencies and unprivileged symbolic links. |
| Frontend | 82 passed, zero failed, production build passed. |
| Windows verification | Four transport tests passed. The Windows source agent exercised real loopback transfers and refresh. A personalized executable opened its enrollment overlay and executed heartbeat, blocked copy with no destination, and allowed copy with identical destination bytes. |
| TLS | Synthetic trusted enrollment and heartbeat, untrusted CA, hostname mismatch, revocation, redirect refusal and no HTTP fallback passed through live loopback connections. |
| Remaining limitations | **NOT VERIFIED** on a clean second PC over LAN HTTPS. Clean installation, optional SCM restart/recovery, the deployment account and filesystem, and scheduled production export remain open. |
| Security risks | The personalized package contains an expiring bearer token and remains unsigned. Keep it private. The Windows file agent has scoped, user-invoked enforcement. EDM stays on the server. |
| Next step | Run the [second-PC checklist](WINDOWS_ENDPOINT_ENFORCEMENT_TESTS.md) before expanding channels or starting Phase 2. |

### Modified code and tests

- `agent/src/azee_agent/core.py`, `agent/src/azee_agent/cli.py`,
  `agent/src/azee_agent/windows_launcher.py`
- `backend/azee/endpoint_health.py`
- `frontend/src/App.tsx`, `frontend/src/devices.ts`, `frontend/src/devices.test.ts`
- `agent/tests/test_agent.py`, `agent/tests/test_backend_integration.py`,
  `agent/tests/test_bundle.py`, `agent/tests/test_device_reporting.py`
- `backend/tests/test_edm_windows_transport.py`,
  `backend/tests/test_enterprise_endpoint_tls.py`

### Evidence and rollback

- `.local/enterprise-phase1-tests.log` records the regression run.
- `.local/enterprise-phase1-windows.log` records the packaged and TLS runs.
- `.local/enterprise-phase1-package.log` records the Windows build.
- `.local/enterprise-p0-artifacts/Azee-DLP-Agent.exe` is the tested base
  artifact. SHA-256
  `6156a264b84ed5f2170957c3b0c67a1085343fba03a08f51eaa0e1b60c45170b`.

The artifact was built alongside the current release. Retain the previous
server build and agent artifact when promoting it. The changes use existing
API fields and storage, so rollback requires no schema reversal.
The lab tests used temporary databases and authorized synthetic folders.
