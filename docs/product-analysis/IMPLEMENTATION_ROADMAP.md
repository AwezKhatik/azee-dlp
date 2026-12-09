# Prioritized implementation roadmap

> **Current validation scope:** Only P0 evidence review and the proposed Windows managed-copy prototype are the next bounded slice. Broad native endpoint, AI, UI redesign and architecture programs below are deferred options, not approved or required implementation. Read the validation refinement at the end and [verified P0 register](VERIFIED_P0_DEFECT_REGISTER.md), [analysis provenance](ANALYSIS_PROVENANCE.md), and [prototype design](ENDPOINT_PROTOTYPE_DESIGN.md).

2026-11-01. **Proposal only.** No implementation authorization is implied. Estimates are engineer-weeks including unit/integration work; ±50% uncertainty, excluding procurement, audit certification and rollout. Assume a core team of four engineers (backend/security, frontend, detection, endpoint), shared QA/SRE and access to signing/identity/cloud test environments. Parallelism depends on specialist availability. Calendar totals are planning envelopes, not promises.

| Sequence / item | Priority | Business value | Complexity / effort | Dependencies | Acceptance gate |
|---|---|---|---|---|---|
| 1. Truthful metrics and coverage labels | P0 quick win | Prevents false assurance and incorrect buying decisions | Low, 1–2 weeks | Source contracts in services.overview | Empty and seeded fixtures reconcile all metrics; no fixed deltas or assumed coverage; decisions separate from outcomes |
| 2. Baseline regression and threat model | P0 quick win | Establishes safe change boundary | Medium, 1–2 weeks | Current source inventory | Existing tests recorded by environment; negative role/device tests; supported channel/format matrix signed off; no unsupported protection claim |
| 3. SQL pagination/aggregates and schema migrations | P0 foundation | Predictable load and safe upgrades | Medium, 3–5 weeks | 2; inspect existing data before constraints | Million-row read benchmark bounded; migration upgrade/restore tested; FK/orphan migration validates without data loss |
| 4. Parser resource isolation and failure semantics | P0 foundation | Limits hostile-file impact and false clean results | High, 4–6 weeks | 2, current extraction modules | CPU/memory/time/archive budgets enforced outside parser; malformed/timeout cases explicit; API survives worker death |
| 5. Decision receipts and bounded endpoint spool | P0 foundation | Preserves enforcement evidence across policy changes/outages | Medium, 2–4 weeks | 2, policy revisions | Signed receipt binds device/content/destination/revision; invalid/replayed receipts rejected; spool cap and overflow alert tested |
| 6. Key rotation, audit anchor and restore drills | P0/P1 foundation | Protects evidence and recovery | High, 4–7 weeks | 3, managed key/storage selection | Rotation preserves old evidence/index behavior; truncation detected externally; agreed RPO/RTO demonstrated |
| 7. SSO lifecycle and evidence privilege | P1 essential | Enables enterprise onboarding and least privilege | Medium-high, 4–6 weeks | 2, IdP tenant; B2 | PKCE/state/nonce tests pass; revoked identity/session access expires within target; object authorization matrix passes |
| 8. Case ownership, comments, exceptions and export contracts | P1 essential | Reduces analyst effort and supports governed response | Medium, 5–8 weeks | 3, 7, existing incident/outbox | Immutable history, concurrency control, expiring approved exceptions, idempotent redacted downstream delivery |
| 9. Policy approval, replay simulation and canary bundles | P1 essential | Reduces business disruption from policy mistakes | High, 5–8 weeks | 5, 7; retain existing history/test APIs | Approval bound to immutable version; self-approval restriction; shadow result differences and rollout acknowledgements visible |
| 10. Detection corpus and quality dashboard | P1 essential | Improves precision/recall with measurable evidence | Medium-high, 4–6 weeks then ongoing | 4, analyst labels | Source-group holdouts, per-format/locale results and confidence intervals; no automatic tuning without approved replay |
| 11. Health, worker leases, retention scheduler, backup operations | P1 essential | Reliable daily operation | Medium, 3–5 weeks | 3, 6 | Crash/retry loses no accepted events; old leases recover; queues/retention/backups alert with runbooks |
| 12. Signed Windows service and first prevention adapter | P1 substantial project | Expands defensible endpoint coverage | Very high, 20–40 weeks | 5, 9, signing and OS lab | Defined channel blocked before destination write; service/IPC/update security tested; offline bundle expiry and recovery tested |
| 13. UI workflow modernization | P1 incremental | Faster administration and fewer mistakes | Medium, 4–7 weeks spread across 1/7–11 | Backend features as delivered | Keyboard/zoom/contrast checks; ≥90% pilot task completion; no cosmetic feature masquerading as enforcement |
| 14. First network/email adapter | P2 substantial project | Adds one commercially relevant inline channel | High, 8–16 weeks | 4, 5, 11, gateway partner | Supported protocol/TLS topology stated; bypass/failure/queue tests; actual forwarding/quarantine behavior verified |
| 15. First M365 or Workspace discovery connector | P2 substantial project | Finds sensitive exposed cloud data | High, 8–16 weeks per provider | 4, 7, 11, cloud test tenant | Least-privilege scope, delta checkpoints, throttling recovery; approved remediation only; API scanning distinct from inline blocking |
| 16. Risk calibration, false-positive suggestions and compliance reports | P2 | Prioritizes analyst time and differentiates explainability | Medium-high, 5–9 weeks | 8, 10, stable identity | Held-out calibration, transparent factors, human approval for tuning, report source/retention provenance |
| 17. UEBA, exposure graph/DSPM and lineage pilots | P3 research | Potential insider-risk/exposure value | High, 8–16 weeks for bounded pilot, not full product | 15, privacy review, stable identity | Opt-in scopes, false-alert evaluation, inferred lineage labeled; go/no-go based on measured analyst value |
| 18. AI investigation and natural-language drafts | P3 research | Potential reading/authoring time reduction | High, 6–10 weeks bounded pilot | 8–10, redaction and model contract | Grounded citations; prompt-injection tests; no automatic enforcement; human review; measurable task time gain without accuracy loss |

## Sequencing and release gates

**Foundation (roughly 6–10 calendar weeks):** items 1–5, begin 6. Do not market comprehensive enterprise prevention. Exit after regression evidence, truthful metrics, bounded inspection and safe migration/restore plan are demonstrated.

**Enterprise administration (next 10–16 weeks):** complete 6–11 and incremental 13. Start endpoint research in parallel only with a dedicated qualified engineer; feature work must not displace security gates. Exit on customer pilot with casework, identity, reproducible detection results and operational runbooks.

**Coverage expansion (approximately months 6–12+, resource dependent):** deliver 12 and choose 14 or 15 based on target customers. Avoid building every adapter simultaneously. Each OS/channel/provider has an independent support and failure-mode matrix.

**Differentiation (after stable telemetry):** 16; commission 17/18 only after explicit measurable hypotheses and privacy review. Lack of ML/UEBA is less urgent than unsupported prevention claims, unsound reporting or unreliable operations.

## Commercial readiness gates

A limited production pilot needs documented supported OS/channel/file matrices, signed installers where deployed, incident response ownership, backup recovery, vulnerability handling and dependency inventory, authorized monitoring scopes, end-user notice, and measured fleet capacity. Broad availability needs repeated customer-specific acceptance tests, high-availability failure exercises and a maintained compatibility program. Multi-tenancy is not included in the initial deployment: use isolated customer stacks. Shared tenancy would require tenant keys on every entity/query, storage isolation, separate cryptographic context, quotas and cross-tenant negative tests, estimated 8–16 additional engineer-weeks plus migration and assurance review.

Effort does not include formal certifications or universal clipboard/print/screenshot/browser interception. Those must be separately scoped. Preserve working EDM/IDM/OCR and policy history rather than repeating already completed feature work. See ENTERPRISE_FEATURE_RECOMMENDATIONS.md B1–B8 for APIs, schema changes, workflows and detailed test gates.

### Baseline validation gate refinement

The executed combined backend/agent/OCR run had 409 passes, 2 failures and 20 skips; the isolated OCR-health run passed 11 tests. Item 2 must reproduce and resolve the combined-suite failures, verify startup/background task teardown, and require repeatable combined runs. Skipped OCR model tests need an explicitly provisioned optional-model CI lane before claiming those runtime paths qualified. Also add category-count fixtures: absent PII/Financial findings must not inherit total/blocked incident counts from `services.py:183–195`.

## Validation-phase backlog refinement

The following dependency-aware slice supersedes treating all earlier rows as immediately approved work. Existing P3 ideas are historical options only; **no AI feature, frontend rewrite or new distributed architecture is proposed for the next implementation slice**.

| Order | Work package | Dependencies | Effort range | Exit criterion |
|---|---|---|---|---|
| V0 | Resolve default OCR-startup suite reliability | Reproduce original failing configuration; preserve startup-disabled control | 2–5 engineer-days for diagnosis, re-estimate fix if deeper | Repeated combined default runs pass with explicit task teardown; skips and runtime model lane disclosed |
| V1 | Correct fabricated metrics/category fallbacks | Reproduced P0 fixtures | 2–5 days | Empty/known-category/time-window API fixtures exact; reported outcome distinguished from attestation |
| V2 | Freeze evaluator/agent contracts and threat boundary | V0/V1, existing tests | 2–4 days | Negative auth/device, policy-version, partial-extraction and copy-byte fixtures pass |
| V3 | Windows managed-copy prototype | V2, isolated Windows lab; no kernel signing dependency | 3–6 engineer-weeks | All ENDPOINT_PROTOTYPE_DESIGN.md path/race/receipt/crash gates pass; arbitrary-copy bypass explicitly demonstrated |
| V4 | Select next production hardening investment | V3 evidence plus customer scale/channel requirement | 2–3 days decision review | Decide measured query/migration/key/identity needs; approve one bounded scope rather than broad rewrite |

Startup-disabled rerun: 411 passed/20 skipped, compared with original default-startup 409 passed/2 failed/20 skipped. V0 remains open; do not average the results or call the entire suite unconditionally green. Scale, key lifecycle and missing migrations remain architecture risks, not reproduced throughput failures or demonstrated exploits. Earlier total estimates overlap shared infrastructure: B1/B5 and roadmap receipts/prototype must not be counted twice. Native 20–40+ engineer-weeks, signing lead time and maintenance remain separate future scope.


## Final default-configuration validation

The unchanged default combined command was rerun: **409 passed, 2 failed, 20 skipped, 2 warnings in 106.59s**. The same OCR-health failures recurred: `backend/tests/test_ocr_health.py:44` expected 200 but received 409, and line 63 timed out waiting for the startup probe to enter. The controlled startup-disabled run remains **411 passed, 20 skipped in 111.70s**. Default-suite reliability is therefore an open P0 gate, not pending validation. Global-lock/background-lifecycle contention is supported by source and controlled probes; the exact earlier lock holder was not instrumented, so the complete causal sequence is not proven. No production fix was made. See [provenance](ANALYSIS_PROVENANCE.md) and [verified defect register](VERIFIED_P0_DEFECT_REGISTER.md).
