# DLP feature gap matrix

Evidence date: 2026-11-01. Paths are relative to `projects/azee-dlp/`. **Implemented** means executable source exists; it does not mean production-qualified or independently exercised in this research. **Partial** means a narrower real mechanism exists. **Missing** means no implementation found in inspected application routes/models/agent; it is not a claim about every upstream MyDLP artifact. Vendor source IDs link to the exact URLs in [Trellix analysis](TRELLIX_CAPABILITY_ANALYSIS.md#source-register). Unverified means the evidence does not settle the question. Priorities are recommendations; P0 correctness/security, P1 enterprise essentials, P2 broader coverage, P3 exploratory work.

## Source anchors

- A: `backend/azee/detection.py:231` `evaluate`, `:149` `count_qualified_matches`, `:408` `extract`; context, prioritized policy decisions, failure behavior.
- B: `backend/azee/edm.py:95` `build_dataset`, `:150` `match_datasets`; 10,000-row, 8-selected-field bounds at module top. `edm_datasets.py` persists versioned datasets; `main.py:334–408` routes.
- C: `backend/azee/idm.py:94` `build_index`, `:102` `match_documents`; `protected_documents.py`; `main.py:420–518` registration/version routes.
- D: `agent/src/azee_agent/core.py:323` `heartbeat`, `:347` `event`, `:366` `submit`, `:387` `observe`, `:391` `controlled_copy`; `agent/src/azee_agent/cli.py` watch/discovery commands.
- E: `backend/azee/main.py:537–631` policy CRUD/test/history/rollback; `:632–741` enrollment/heartbeat/policy/events.
- F: `backend/azee/main.py:743–811` incident/evidence handlers; `backend/azee/services.py` `store_event`, `overview`; `backend/azee/db.py:116–149` incident/event/evidence models.
- G: `backend/azee/main.py:110–143` `require_user`, `analyst`, `admin`, `require_endpoint`; `:160–235` local/OIDC/user routes; `backend/azee/security.py` `Security`.
- H: `backend/azee/main.py:903–999` settings/audit/retention/integrations; `backend/azee/worker.py` webhook delivery; `backend/azee/db.py:170–207` audit/config/integration/delivery models.
- I: `backend/azee/main.py:1045–1068` managed upload routes; `backend/azee/agent_gateway.py`.
- J: `frontend/src/App.tsx`, `api.ts`, `OCRHealth.tsx`, `MLEvaluation.tsx`, `IDMControls.tsx`; API-backed management components, not evidence of endpoint interception.
- K: `backend/tests/test_platform.py`, `test_agent_gateway.py`, `test_context_controls.py`, `test_edm.py`, `test_edm_datasets.py`, `test_idm.py`, `test_protected_documents.py`; `agent/tests/test_agent.py`. Existing tests are evidence of intended regressions, not proof they passed in this sub-analysis.

## Detection and discovery

| Capability | My Tool | Trellix DLP | Gap | Business Impact | Priority |
|---|---|---|---|---|---|
| At-rest discovery | Partial: configured endpoint roots, D | Endpoint T1, remote Discover T7 | No governed remote scan scheduler/connectors | Unseen repositories | P1/P2 |
| In-motion protection | Partial: controlled copy and managed upload, D/I | Prevent SMTP/ICAP T5 | No transparent enterprise egress adapter | Unmanaged egress remains open | P1 |
| In-use protection | Partial watcher observation, D | Endpoint channels T2/T4 | OS interception absent | Copies outside managed command bypass control | P1 |
| Regex and validators | Implemented A, RE2 custom patterns and validators | T2 documents patterns/validators | Accuracy corpus and compatibility qualification | False positives/negatives | P0 |
| Dictionaries/context | Implemented A, keywords, proximity, direction, exclusions | Dictionaries T2; application context T4 | Benchmark and explain interactions | Administrator confidence | P1 |
| Exact values | Implemented HMAC values, A | EDM T8 | Single values must not be presented as relational EDM | Misleading coverage if conflated | P0 |
| Structured EDM | Implemented bounded relational index, B | Legacy/Enhanced distinct T8–T11 | Scale and Unicode/tokenization differ; no parity claim | Enterprise datasets exceed bounds | P1 |
| Document fingerprints | Implemented exact SHA-256 plus keyed passage IDM, A/C | Registered documents/fingerprinting T2 | Independent mutation/fragment/language tests | IP protection confidence | P1 |
| File metadata | Partial filename/hash/size/context, A/D | Fine-grained metadata Unverified | Specify magic/type/label/property support | Policy blind spots | P1 |
| Unstructured extraction/OCR | Implemented bounded extraction A, OCR modules | Content types T5; exact OCR scope Unverified | Format coverage and isolation certification | Parser risk and missed content | P0 |
| False-positive reduction | Implemented validators/context/EDM/IDM; K | Relational/proximity/exclusions T8/T10 | Representative evaluation and feedback governance | Analyst workload | P1 |
| Classification performance | Bounded application budgets A/B | No comparable measured benchmark established | Need workload-specific latency/recall tests | Capacity uncertainty | P0 |
| Labels/classification interoperability | Missing native persistent AIP/MIP integration | T2 documents AIP support with qualifications | Connector and label authority design | Office ecosystem friction | P2 |

## Endpoint and network coverage

| Capability | My Tool | Trellix DLP | Gap | Business Impact | Priority |
|---|---|---|---|---|---|
| USB/device controls | Partial managed-copy path only D | T1/T2 device/removable coverage | No device identity or OS-wide enforcement | Ordinary copy bypass | P1 |
| Arbitrary file copying | Missing interception; controlled_copy implemented D | Transfer/duplication T1 | Native enforcement adapter | Core endpoint positioning gap | P1 |
| Clipboard | Missing D/J | T4 Windows/macOS | Supported-app connector and prompt lifecycle | Text exfiltration | P2 |
| Printing | Missing D/J | T1/T3 | Print interception and compatibility lab | Hard-copy leakage | P2 |
| Screen capture | Missing; no covert capture should be added | T2 control documented; matrix Unverified | Evaluate narrowly scoped prevention only | High cost and bypass limitations | P2 |
| Browser uploads | Partial explicit API uploads I; no browser interceptor | T3 browser API with exclusions | Managed browser integration | Web egress coverage | P1 |
| Endpoint email attachments | Missing | T2; exact client support Unverified | Mail client/gateway integration | Email leakage | P2 |
| Application-based policy | Partial A: self-reported application, D reports agent itself | T4 application filters | Trustworthy process context | Spoofable attribution | P0/P1 |
| Offline enforcement | No local evaluator; cache informational, D:323 | Unverified | Define signed offline policy and safe expiry | Disconnected device utility | P1 |
| Agent health | Heartbeat/version/capabilities implemented E | Detailed guarantees Unverified | Measured sensor health and coverage | Silent gaps | P0/P1 |
| Tamper protection | Missing privileged managed protection; private local files D | Unverified in reviewed sources | Signed service/update/uninstall control | User can disable observation | P1 |
| Windows | Python watcher and packaging D/E | T1 | Supported-version/installer qualification | Deployment friction | P1 |
| macOS/Linux | Python source portability; production support Unverified | macOS T1; Linux Unverified | Platform-specific testing/permissions | Unsupported promises | P2 |
| Passive network monitoring | Missing | Monitor T6/T17 | Network sensor and protocol decoding | Network visibility gap | P2 |
| SMTP enforcement | Missing; webhook is not email inspection H | Prevent with MTA T5/T6 | Durable relay, queue and retry semantics | Email coverage | P2 |
| HTTP/HTTPS enforcement | Partial managed upload I | Proxy-based Prevent T5 | ICAP plus TLS-aware gateway integration | No arbitrary TLS visibility | P1/P2 |
| FTP/IM protocols | Missing | T5 conditional on proxy support | Protocol-specific test matrix | Legacy channel risk | P2 |
| SaaS at-rest scanning | Missing | Discover Box T7; Skyhigh integration T16 | Least-privilege API connectors | Cloud exposure | P2 |
| M365/Google Workspace | Missing | Exact native breadth Unverified | Dedicated connectors and approvals | Cloud market access | P2 |

## Governance, investigations and administration

| Capability | My Tool | Trellix DLP | Gap | Business Impact | Priority |
|---|---|---|---|---|---|
| Central policy CRUD/templates | Implemented E | T1/T3/T5 | Staged deployment workflow | Safer administration | P1 |
| Conditions/exceptions | Implemented A | T4 for clipboard; other scope Unverified | Authenticated identity and channel validity | Avoid misleading rules | P0/P1 |
| User/group targeting | Partial endpoint-reported identity A/D | User filters T4; LDAP dependency T6 | Directory-backed authoritative context | Policy evasion | P0/P1 |
| Device targeting | Endpoint ID implemented A/E | Device controls T1 | Device class/serial posture | Precise control | P1 |
| Priority/conflict handling | Deterministic first match ascending priority A | Exact semantics Unverified | Conflict previews and shadow analysis | Avoid accidental allow precedence | P1 |
| Monitor/warn/block | Real on controlled paths A/D/I | T1/T4 | Effective versus requested action distinction | Honest protection claims | P0 |
| Quarantine | Missing workflow | Exact per-channel behavior Unverified | Reversible custody/restore authorization | Containment operations | P2 |
| Policy testing | Implemented single simulation E:544 | Unverified | Batch replay and deployment gates | Fewer outages | P1 |
| Approval workflow | Missing | Unverified | Dual-control proposal | Insider/admin risk | P1 |
| Versioning/rollback | Implemented E | Unverified | Rollout receipts and fleet convergence | Safe recovery | P1 |
| Dashboard | Real queries plus fabricated defaults/deltas in F overview | Reports/dashboard T16 | Remove 94% default, fixed deltas and Healthy states | Decision integrity | P0 |
| Severity/risk | Implemented deterministic factors A | Severity editing T13; numerical scoring Unverified | Calibrate and display rationale | Triage confidence | P1 |
| Evidence | Encrypted components and role checks F/G | Evidence permissions T12/T15 | Retention/rotation/hold lifecycle | Privacy and forensics | P0/P1 |
| Investigation | Implemented detail/status/notes F | Reviewer/evidence context T13 | Case timeline and assignments | SOC productivity | P1 |
| Cases and ownership | Missing models/routes F | Cases T14, reviewer T13 | Case/assignment/escalation schema | Workload management | P1 |
| False-positive handling | Status exists F | Exact dedicated state Unverified | Reviewed feedback, no automatic rule weakening | Detection quality | P1 |
| Exception request workflow | Missing | Justification T4/T13; approval lifecycle Unverified | Expiring scoped exceptions | Operational friction | P1 |
| Audit | HMAC chain H; no trusted external anchor | Specific immutable mechanism Unverified | External anchors/restore verification | Truncation detection | P0 |
| Export/reporting | CSV and analytics F/H | T16 | Truthful denominators, scheduled reporting | Compliance evidence | P1 |
| SIEM/SOAR | Durable HTTPS webhook H | Portfolio integration T18, REST T15 | Versioned schemas/connectors/replay | Enterprise integration | P1 |
| RBAC | Admin/analyst/viewer G | Granular evidence/incident privileges T12/T15 | Separate policy/evidence/audit duties | Least privilege | P1 |
| Multi-tenancy | Missing tenant model in db.py | Unverified | Choose isolated deployments before shared tenancy | Cross-customer risk | P2 |
| Authentication | Local and OIDC bearer verification G | Specific federation protocols Unverified | Browser PKCE, MFA via IdP, lifecycle | Enterprise access | P1 |
| Agent deployment/update | Enrollment and installer E; managed updater absent | Central deployment T1; updater details Unverified | Signing, staged updates, rollback | Fleet safety | P1 |
| HA/scaling | PostgreSQL deployment option; unbounded aggregate loads F | Current sizing/HA Unverified | Query aggregation, queues, failover drills | Availability | P0/P1 |
| API | REST routes present E–I | Incident REST T15 | Stable versions/permissions/rate budgets | Integrator reliability | P1 |
| Retention/privacy | Retention handler and encrypted evidence H | Deployment privacy guidance T17 | Scheduling, legal holds, deletion proofs | Data governance | P1 |
| System health | Basic health and OCR diagnostics E/J | Detailed operational checks Unverified | Queue age, parser health, policy lag SLOs | Detect protection failure | P0/P1 |
| AI/UEBA/DSPM | ML evaluation isolated; no enforcement model | Not established in reviewed DLP evidence | Optional later controlled experiments | Avoid unsupported marketing | P3 |

## Interpretation and release gates

Do not count UI labels or marketing claims as coverage. A managed transfer block is a valid narrow capability, whereas arbitrary endpoint blocking is absent. A successful unit test does not establish compatibility with applications, browsers or adversarial local administrators. Before claiming enterprise readiness, require an exact tested channel/OS/application matrix, independent detection corpus, operational load/failure tests, and a documented deployment boundary. MyDLP website capabilities do not automatically transfer to this original implementation.

## Additional competitive evidence

[Cross-vendor technical comparison](CROSS_VENDOR_FEATURE_COMPARISON.md) extends this matrix without changing the verified Azee source status. In particular, offline enforcement may mean cached verdicts, a local classifier, or a blanket allow/block fallback depending on vendor and channel. Azee currently has informational cached policies and online controlled-copy authorization; do not relabel that as local offline enforcement. Native driver existence and tamper controls are also distinct from resistance to unrestricted administrators. Source anchor F correctly names `services.py::store_event`.
