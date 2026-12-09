# Enterprise implementation roadmap

| Gate | Work | Completion evidence |
|---|---|---|
| Phase 0 | Inventory backend, dashboard, Windows launcher, service, HTTPS gateway, matcher, persistence, and tests. Record current coverage and baseline. | Capability audit and repeatable baseline results. |
| Phase 1, P0 | Expose managed copy and sync through the Windows launcher. Validate policy downloads and acknowledge the version successfully cached. Verify HTTPS, revocation, reconnect behavior and transfer evidence. | Regression tests, actual filesystem and gateway outcomes, plus a clean second Windows PC over LAN HTTPS. |
| Phase 2, P1 | Use the existing snapshot receiver and exporter with an approved source. Add matching canaries before activation. | Source schedule and valid/malformed/cross-record canary evidence, with rollback and continued policy enforcement. |
| Phase 3, P1 | Scope removable storage first, then one browser and one email integration. Evaluate additional channels individually. | A pre-transfer enforcement hook and actual destination-side checks per channel. |
| Phase 4, P2 | Benchmark existing OCR extraction and IDM passage matching before changing thresholds or preprocessing. | Document-family-separated test corpus, latency and completeness results, false-positive review. |
| Phase 5, P3 | Review authenticated label integration and compare local text models in shadow mode. | Verified label trust contract and representative model evaluation with an agreed false-alert budget. |
| Phase 6, future | Assess demand for disconnected operations before designing local indexes. | Approved threat model, scoped index distribution design and expiry/revocation tests. |

Phase 1 changes are confined to `agent/src/azee_agent/windows_launcher.py`,
`agent/src/azee_agent/core.py`, their tests, endpoint health reporting, and the
HTTPS and enforcement integration tests. Keep the live evaluator and EDM
index format. Add no database columns. Use the existing incident evidence and
authenticated transfer receipts to validate causality. Start with synthetic
loopback tests before testing a personalized package on a separate endpoint.
Keep the previous agent executable and matching server source for rollback.
The management console stays on its existing local origin.

Advance to Phase 2 only after Phase 1 passes on the approved second PC.
