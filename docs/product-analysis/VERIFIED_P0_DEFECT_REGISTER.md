# Verified P0 defect register

Scope: source manifest and execution details in [provenance](ANALYSIS_PROVENANCE.md). Distinguish **reproduced defect**, **verified capability limitation**, and **engineering risk requiring measurement**. P0 means a release gate, not necessarily an exploitable vulnerability.

| ID | Status / source | Reproduction or evidence | Release gate |
|---|---|---|---|
| P0-01 Metrics integrity | Reproduced; `backend/azee/services.py:199–231 overview` | Empty in-memory database returns 94% coverage, denominator 1, 3 active channels and fixed +8% incidence delta. Static rows say Healthy without sensor proof. | Empty/unknown metrics honest; real timestamps/windows and measured sensor state; no fabricated deltas. |
| P0-02 Classification integrity | Reproduced; `services.py:177–195` | A single Corporate Confidential finding yields Corporate=1 **and PII=1**. Adding one blocked event yields Financial=1 without any financial finding. | Count actual categories with documented unit (findings versus incidents); unknown stays unknown; fixture exact totals. |
| P0-03 Validation isolation | Original combined run failed twice; `ocr_health.py:11,42–50,119`; `main.py:78–81` | Manual health expected200 got409 and next startup probe did not enter within1s. Isolated module11pass. Global lock is shared across app instances; lifespan starts daemon thread and does not join it at shutdown. A deterministic held-lock probe reproduced both contention conditions; release allowed startup immediately. | Test startup/background cleanup must be isolated and deterministic; full suite repeated cleanly; real manual health409 remains valid when another probe intentionally runs. Do not claim production health failure solely from test expectation. |
| P0-04 Coverage boundary | Verified limitation; `core.py:Agent.controlled_copy`, `services.py:CAPABILITIES` | Only managed copies/uploads enforce. Folder observation does not prevent OS/browser/USB operations. | Product claims and UI state explicitly scope coverage. Native adapters are later substantial work, not an immediate production patch. |
| P0-05 Context trust | Verified trust gap, no exploit demonstrated; `main.py:727`, `services.py:78`, `detection.py:231` | Authenticated device supplies identity/group/process/extraction claims and content. | Do not authorize sensitive exceptions from unverified claims; server corporate identity mapping and adversarial tests. |
| P0-06 Scale/migration gates | Source risk, capacity failure not benchmarked; `main.py:66,145,763`; `services.py:153–154`; `db.py:209` | Process-wide transaction lock, in-memory paging/full-table aggregation, startup create_all without migration framework. | Measured load target and upgrade/restore test before enterprise deployment; do not label unmeasured throughput as a proven outage. |
| P0-07 Key/audit lifecycle | Verified architectural limitation; `security.py:23–64` | One master derives keys; no key-version envelope; local chain cannot establish omitted tail without external anchor. | Document recovery/rotation and checkpoint trust; rehearsal before regulated evidence claims. Not proof current AES-GCM is broken. |

## Decision versus enforcement

`services.py:156` counts **event.body.enforcement == blocked**, not requested decision action. Synthetic requested `action=block` plus `enforcement=observed` yielded blocked=0; a second `enforcement=blocked` event yielded1. That distinction is correct and must be retained. However agent-reported blocked is not independent proof of physical prevention. `store_event` records attribution `agent_reported` or `gateway_observed`; server re-evaluation can differ from a prior decision if policy changes. Show requested decision/version, adapter outcome and trust/confirmation source separately. Gateway confirmation proves refusal in the gateway's own sink only. No universal transfer denominator exists from this telemetry.

## Test-failure diagnosis confidence

Confirmed mechanism: module-global lock causes manual409 and waits startup behind a prior probe. Confirmed lifecycle weakness: daemon background thread has no lifespan join/cancellation. **Not established:** exact earlier test/host configuration responsible for holding that lock in the original combined run. Host-local OCR configuration may influence startup, because the optional OCR client resolves LOCALAPPDATA settings; that is a hypothesis until traced. Do not inspect private user configuration or install models to force reproduction. Controlled startup-disabled suite isolates that dependency without altering production settings.

## Follow-up validation

Combined suite with **process-local** `AZEE_OCR_STARTUP_CHECK=false`: **411 passed, 20 skipped, 2 warnings in 111.70s**. The two explicit startup tests still opt in via monkeypatch. This removes automatic host-configured startup work; it does not establish that the default full-suite run is reliable or that installed OCR models are ready. The original two failures remain a test-isolation release gate. See [verified defect register](VERIFIED_P0_DEFECT_REGISTER.md) for reproduced metrics, lock contention and enforcement attribution, and [provenance](ANALYSIS_PROVENANCE.md) for source SHA-256 snapshot and environment.

A subsequent default-configuration combined rerun was requested and executed; see final result below. Synthetic lock contention remains mechanism evidence and does not alone identify the original lock holder.


### Default-configuration reproduction completed

Repeated original combined command with `AZEE_OCR_STARTUP_CHECK` absent: **409 passed, 2 failed, 20 skipped, 2 warnings in 106.59s**. Same failures reproduced: `backend/tests/test_ocr_health.py:44 test_admin_endpoint_audits_code_only` receives409 instead of200; `:63 test_startup_check_is_nonblocking_once_and_caches` probe entry wait returnsFalse after1s. Thus these are repeatable in this host/default suite, while startup-disabled control passes411. The observed409 establishes that module lock was held. A candidate earlier starter is `backend/tests/test_agent_gateway.py:10` entering application lifespan; exact holding thread was not instrumented, so that causal attribution remains unverified. No default source fix was made. Rehashed all122 manifest entries after execution: **0 changed**.
