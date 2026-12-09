# MyDLP source assessment and modernization decisions

Prepared for **Azee-DLP**, 18 October 2026. This is an evidence-based source assessment, not a claim that the historical product runs on current systems or that its binaries are safe.

## Scope and reproducibility

| Source | Pinned revision | Local evidence |
|---|---|---|
| [MyDLP core](https://github.com/mydlp/mydlp/tree/14d3fa1da2a212746f24fa2316d62e2b5f1f5ea1) | `14d3fa1da2a212746f24fa2316d62e2b5f1f5ea1`, commit dated 27 February 2014 | `investigations/mydlp/source/` |
| [MyDLP UI](https://github.com/mydlp/mydlp-ui/tree/09908c37400780e840821a69de5a0d67653d341f) | `09908c37400780e840821a69de5a0d67653d341f`, the exact gitlink recorded by core | `investigations/mydlp/ui-source/` |
| Tika XPS extension | `5009c62c6ce2b13de621a24b6b269e5fad7cd6fa`, recorded gitlink | Pointer inventoried; extension contents were not fetched or reviewed |

The complete core tree contains **425 tracked entries**: 420 text files, three binaries, and two submodule pointers. The pinned UI contains **858 tracked files**: 733 text files and 125 binary files. All 1,281 locally present regular files were read for SHA-256 inventory; all 1,153 text files were indexed. The machine-readable inventory is `investigations/mydlp/inventory.json`, including path, size, hash, line count, license markers and selected review flags. The three core binaries are the bundled Thrift compiler, Windows DeviceConsole and Seclore integration JAR. UI binaries include assets and bundled libraries.

Manual analysis focused on every major implementation area: protocol handlers, detection, policy compilation/evaluation, endpoint coordination, discovery, incident storage, administration, schemas, build manifests and operational scripts. Inventorying/indexing the entire tree is not the same as manually proving every line correct. Binary contents were not executed or decompiled. No upstream build, dependency installer, database migration, agent, network service or package script was run. Git metadata and source retrieval were the only upstream-related runtime operations.

Evidence notation below: **C:** is relative to the core snapshot; **U:** is relative to the UI snapshot. Every cited line belongs to the pinned revision above. **Implemented** means an actual source implementation exists; it does not imply runtime validation, modern compatibility or complete coverage. **Partial** means contracts, supporting code or a subset exist. **Not evidenced** means the searched source does not establish the capability; it is not a claim about all historic commercial editions or repositories.

## Architecture observed in source

```mermaid
flowchart LR
  Proxy[Enterprise proxy] --> ICAP[ICAP adapter]
  MTA[Mail gateway] --> SMTP[SMTP adapter]
  Native[External native endpoint components] --> SEAP[SEAP and object container]
  FS[Local / remote / web discovery] --> Container[Content objects]
  ICAP --> ACL[Erlang policy evaluator]
  SMTP --> ACL
  SEAP --> ACL
  Container --> ACL
  ACL --> Extract[Java Tika via Thrift / archive tools / OCR]
  ACL --> Match[Matchers and fingerprints]
  ACL --> Result[Channel-specific action]
  Result --> Logs[Incident queue / quarantine / syslog]
  UI[Flex / BlazeDS / Spring UI] --> SQL[MySQL policy, logs, reports]
  SQL --> Compile[Policy compilation]
  Compile --> Mnesia[Mnesia rule tables / endpoint sync]
  Mnesia --> ACL
  Logs --> SQL
```

The Erlang application starts MySQL, Mnesia, incident, spool and ACL workers (`C:src/mydlp/mydlp.app.in:74`), with ICAP, SMTP and SEAP protocol listeners (`:94`). OTP supervisors separate listeners, connection state machines and workers (`C:src/mydlp/mydlp_sup.erl:45`). The policy compiler selects enabled rules in priority order (`C:src/mydlp/mydlp_mysql.erl:637`) and populates runtime tables. ACL calls support network queries, discovery rules and endpoint channels (`C:src/mydlp/mydlp_acl.erl:79`). Content extraction is a separate Java service over Thrift (`C:src/thrift/mydlp.thrift:23`; `C:src/backend/src/main/java/com/mydlp/backend/thrift/MydlpImpl.java:115`).

The management application is a separate multi-module repository: Flex/ActionScript views, Java domain models, DAO, services, BlazeDS remoting, web application and Thrift client. Its actual dependencies are declared in `U:pom.xml:42`, including Flex 4.5.1, Spring 3.0.6 and Hibernate 3.6.8. The original UI is therefore a historical implementation to study, not an appropriate frontend to ship in the new product.

## Capability inventory and gap analysis

| Capability | Source status | Evidence and actual boundary | Azee-DLP decision |
|---|---|---|---|
| Network web inspection | Implemented; legacy runtime | `C:src/mydlp/mydlp_icap_fsm.erl:515` evaluates content; `:542` handles block; `:618` returns HTTP 403. REQMOD/RESPMOD are represented at `:571`. | Preserve adapter-to-engine separation. Build an authenticated inspection contract first; add a production ICAP adapter separately. |
| HTTPS visibility | Partial; upstream inspection dependency | ICAP receives content supplied by a proxy; plain listener defaults in `C:src/mydlp/mydlp.app.in:95`. These files do not establish universal TLS decryption or visibility into pinned applications. | Require an authorized TLS-terminating proxy, endpoint integration or cloud API. Report uninspected traffic explicitly. |
| Email body and attachments | Implemented; legacy runtime | `C:src/mydlp/mydlp_smtp_fsm.erl:255` names body parts, `:292` handles denied mail, `:482` records incident/payload; MIME extraction in `C:src/mydlp/mydlp_api.erl:2015`. | Preserve message/body/attachment separation. A mail adapter needs delivery, retry, MIME and enforcement tests before being advertised. |
| Native endpoint content policy | Partial in this repository | `C:src/mydlp/mydlp_container.erl:228` builds endpoint queries; `:242` dispatches printer inspection. `C:src/mydlp/mydlp_sync.erl:204` receives policy data. Native OS hooks are not present as complete source here. | Implement a new visible agent with explicit supported operations. A file watcher is detection after change, not pre-copy blocking. |
| USB/removable storage | Policy/evaluation support implemented; interception partial | Device objects in `C:src/mydlp/mydlp_container.erl:764`; device rejection in `C:src/mydlp/mydlp_acl.erl:232`; removable/inbound/encryption rule channels in `C:src/mydlp/mydlp_mysql.erl:1731`. | Preserve channel model. Do not claim general USB blocking until OS-native device/file enforcement is built and tested. |
| Printing and print-to-PDF | Printer channel implemented; OS interception partial | `C:src/mydlp/mydlp_container.erl:646` recognizes printerName; channel actions at `C:src/mydlp/mydlp_mysql.erl:1758`. No complete native print interception source was identified. | Separate future print integration from API/managed-transfer enforcement. Print-to-PDF needs its own tested coverage statement. |
| Clipboard monitoring | Not evidenced | Searches of core endpoint/container modules and pinned UI found UI clipboard convenience code, e.g. `U:mydlp-ui-tools-uploader/src/main/flex/MyDLPUploader.mxml:224`, not a clipboard DLP agent. | Develop only with explicit user notice, bounded event collection and a platform adapter. |
| Screenshot prevention | Partial native capability | `C:src/mydlp/mydlp_dynamic.erl:580` sets `prtscr_block` and process names in Windows registry. `C:src/mydlp/mydlp_mysql.erl:1782` allows pass/block screenshot rules. | Treat as screenshot-prevention configuration; do not describe it as evidence screenshot capture. |
| Browser uploads and application-specific transfers | Network inspection implemented; universal endpoint coverage not evidenced | ICAP web handler above; application names are used by screenshot rules (`C:src/mydlp/mydlp_api.erl:3307`). No general browser interception extension or complete application hook source was found. | A managed upload/transfer path can enforce before transfer. Ordinary browsers outside that path remain unsupported until integrated. |
| File/document extraction | Implemented; obsolete parser stack | Java Tika detect at `C:src/backend/src/main/java/com/mydlp/backend/thrift/MydlpImpl.java:88`, parse at `:123`; archives/MIME in `C:src/mydlp/mydlp_api.erl:1137`, `:1867`, `:2015`. | Use bounded extraction workers with current parsers, archive limits and explicit unsupported/encrypted status. |
| OCR | Implemented integration; external dependencies | `C:src/mydlp/mydlp_ocr.erl:61` uses ImageMagick, `:63` Tesseract; queue/thread bounds at `:98`. | Retain as an optional isolated later-phase worker. OCR errors cannot silently mean clean content. |
| Regex and keywords | Implemented | `C:src/mydlp/mydlp_matchers.erl:178` regex and `:185` keyword declarations; compiled matching at `:160`. | Reimplement deterministic matchers with bounded input, safe regex execution and redacted results. |
| PII and national identifiers | Implemented patterns/validators | Export inventory at `C:src/mydlp/mydlp_matchers.erl:33`; examples: SSN at `:523`, Turkish identifier at `:371`, India PAN/TAN at `:383`, Canada SIN and other countries in the same module. | Revalidate each identifier independently. Pattern matches are indicators, not proof of identity or legal sensitivity. |
| Payment/financial data | Implemented patterns/validators | Card validation `C:src/mydlp/mydlp_matchers.erl:189`, tracks `:222`, IBAN `:264`, ABA `:354`. Financial dictionaries are under `C:src/resources/`. | Start with tested payment checks such as Luhn plus context. Avoid copying dictionaries without provenance review. |
| Healthcare data | Partial classification | ICD10 matcher at `C:src/mydlp/mydlp_matchers.erl:311`; disease, drug, ICD9 and national drug code resources are present. This does not establish diagnosis accuracy or a modern PHI context model. | Use explicitly labeled patterns/context and optional classifiers; require health-domain evaluation before compliance claims. |
| Source code and intellectual property | Partial heuristic classification | `C:src/mydlp/mydlp_matchers.erl:712` scores source-code regex suites; document fingerprints below cover registered documents. | Modernize configurable code/confidentiality signals and fingerprints. Source-code presence alone is not an ownership determination. |
| Exact file matching | Implemented, MD5-based | `C:src/mydlp/mydlp_matchers.erl:695` computes MD5 and checks a configured hash group. | Replace with SHA-256 or keyed digest design. Do not call file hashes structured record exact-data matching. |
| Partial document fingerprinting | Implemented | `C:src/mydlp/mydlp_matchers.erl:705`; `C:src/mydlp/mydlp_pdm.erl:40` constructs fingerprints, `:97` uses Erlang phash2, `:107` normalizes characters. Training at `C:src/mydlp/mydlp_document_trainer.erl:319`. | Preserve the concept; implement and test an independent similarity scheme with documented collision/threshold behavior. |
| Structured exact-data matching | Not established as a complete feature | The observed exact matcher is a file-hash group (`C:src/mydlp/mydlp_matchers.erl:695`), distinct from protected database row matching. | Build keyed normalized field/record matching, rotation and secure enrollment separately. |
| API keys, secrets and credentials | User-defined patterns possible; dedicated modern catalog not evidenced | Generic regex channel and matcher exist; matcher export inventory does not establish a modern provider-specific secret detector catalog. | Add original secret patterns with confidence and allow lists. Never retain raw secrets in match descriptions. |
| Context-sensitive rules | Implemented subset | Source/destination, user, host, endpoint and type/threshold records at `C:src/mydlp/mydlp_schema.hrl:41`, `:132`, `:150`; AD user/group/OU queries at `C:src/mydlp/mydlp_mysql.erl:661`; matcher distance at `:681`. | Preserve context predicates, make all/any semantics explicit, and use validated versioned policy documents. |
| Priority, enable/disable, actions | Implemented | Enabled rules ordered by priority at `C:src/mydlp/mydlp_mysql.erl:637`; action/channel compatibility at `:1742`; UI save/reorder/state operations at `U:mydlp-ui-remoting-blazeds/src/main/java/com/mydlp/ui/remoting/blazeds/RuleBRSImpl.java:36`, `:62`, `:107`. | Implement deterministic priority plus explicit block/audit/warn semantics and channel capability checks. |
| Policy revisions and rollback | Implemented historical DB snapshot workflow | Save/hash/revision insertion at `C:src/script/mydlp-revision-save:92`, `:105`; restore SQL at `C:src/script/mydlp-revision-restore:51`. | Replace database-wide restore with immutable policy revisions, validation, audit and atomic activation. |
| Policy simulation | Partial query capability; dedicated safe simulation not established | `C:src/thrift/mydlp_ui.thrift:58` exposes apiQuery. Calling a real inspection API does not prove a side-effect-free simulator exists. | Give dry-run evaluation a distinct endpoint, no incident or enforcement side effects, and show the complete decision trace. |
| Discovery | Implemented | Local/remote/web discovery manager at `C:src/mydlp/mydlp_discovery_manager.erl:73`; start/stop/pause at `:39`; local content evaluation at `C:src/mydlp/mydlp_discover_fs.erl:563`. | Keep authorized directory scope, progress and cancellation. Default to inventory/audit. |
| Remote storage discovery | Implemented mount-based connectors | SSHFS `C:src/mydlp/mydlp_document_trainer.erl:238`, FTPFS `:259`, NFS `:281`, Windows shares `:293`. | Rebuild connectors with dedicated identities, transport security, controlled scope and secret management. These are not modern SaaS API connectors. |
| Incident storage and file evidence | Implemented | `C:src/mydlp/mydlp_incident.erl:268` stores mail payload/requeue state; `:300` stores filename, MIME, size, hash, match details; `:317` stores content location. | Preserve separate metadata, match, content and action evidence. Minimize stored content and control access independently. |
| Incident search and basic analytics | Implemented | `U:mydlp-ui-dao/src/main/java/com/mydlp/ui/dao/IncidentLogDAOImpl.java:211` paginates filtered incidents; `:248` protocol counts, `:307` top users, `:339` actions, `:364` rules. | Build real database-backed analyst workflows and charts; distinguish observations from prevention claims. |
| Endpoint inventory and health | Implemented subset | `U:mydlp-ui-domain/src/main/java/com/mydlp/ui/domain/EndpointStatus.java:20` alias, `:26` last update/user; registration in `U:mydlp-ui-service/src/main/java/com/mydlp/ui/service/EndpointSyncServiceImpl.java:39`. | Store heartbeat, version, policy revision and truthful capability status; freshness is not proof of tamper resistance. |
| Alerts and SIEM | Implemented historical integrations | Email notifications at `C:src/mydlp/mydlp_incident.erl:174`; throttling at `:140`; syslog destinations at `C:src/mydlp/mydlp_logger_syslog.erl:85`; OSSIM files under `C:src/sysconf/ossim/`. | Use durable delivery/outbox and scoped, authenticated connectors. Configuration alone does not mean delivery succeeded. |
| Roles and administration | Implemented; legacy authentication | Roles at `U:mydlp-ui-domain/src/main/java/com/mydlp/ui/domain/AuthSecurityRole.java:13`; secured policy service at `U:mydlp-ui-remoting-blazeds/src/main/java/com/mydlp/ui/remoting/blazeds/RuleService.java:14`; login security in `U:mydlp-ui-webapp/src/main/webapp/WEB-INF/spring/application-security.xml:25`. | Use OIDC and server-enforced roles. Preserve analyst/admin separation while adding restricted evidence access. |
| Administrative audit | Implemented logging; integrity protection not evidenced | `U:mydlp-ui-service/src/main/java/com/mydlp/ui/service/AuditTrailServiceImpl.java:30` intercepts service calls; `:40` writes a debug log containing actor/method. | Replace with append-only canonical events, integrity chaining and external checkpoints; audit reads of protected evidence. |
| Incident screenshot/process timeline/evidence chain | Not evidenced as requested | File/match/payload evidence exists (`C:src/mydlp/mydlp_incident.erl:300`); screenshot rules prevent print-screen rather than capture it (`C:src/mydlp/mydlp_dynamic.erl:580`). No complete synchronized multimodal investigation chain was found. | Develop typed event evidence with event and receive timestamps, clock-offset metadata, integrity checks and narrow permissions. Optional screenshots need an explicit authorized adapter. |
| UEBA, anomaly scoring, AI summaries | Not evidenced | Existing analytics aggregate counts/top users/rules (`U:mydlp-ui-dao/src/main/java/com/mydlp/ui/dao/IncidentLogDAOImpl.java:248`), not learned baselines or explainable behavioral models. | Develop later with transparent features, baseline windows, feedback and redacted optional AI inputs. Label heuristic summaries accurately. |
| SaaS/cloud APIs and collaboration tools | Not evidenced as a general capability | Remote filesystem connectors and generic ICAP/API contracts are present; vendor cloud API collection/enforcement implementations were not identified. | Add connector-specific permissions, object scopes, event latency and remediation semantics. |

## Detection and policy semantics worth preserving

1. **Adapters submit structured content and context to one engine.** Detection should not have to know how SMTP, ICAP or an endpoint intercepted a transfer.
2. **Classification and enforcement are different steps.** A regex hit is evidence; a policy decides whether that evidence plus user/device/destination context warrants action.
3. **Rules have deterministic order.** MyDLP loads enabled rules by descending priority. The new engine must document tie-breaking, stop/continue behavior, allow exceptions and the effect of audit-only mode.
4. **Inspection should be staged.** Determine format, apply byte/depth/time limits, extract text, classify, evaluate policy, then return an explicit result. Unsupported/encrypted/oversized/error results need a configured fail behavior.
5. **Channel actions differ.** A decision response is not proof a transfer was blocked. Store requested action, capability, actual enforcement outcome and failure reason independently.
6. **Partial document matching is a distinct technique.** The historical normalized fingerprint approach shows useful architecture, but its phash2 hashes and MD5 exact matching are inappropriate evidence-integrity mechanisms.

The original source includes keyword proximity and threshold logic (`C:src/mydlp/mydlp_acl.erl:384`, `:419`, `:619`). This justifies retaining explainable match counts and context, not copying implementation or assuming its thresholds are validated for current data.

## Security and maintainability findings

These are observed design risks and modernization requirements, not verified exploit reports or a complete vulnerability assessment.

| Finding | Exact evidence | Consequence and replacement |
|---|---|---|
| Historical dependency baseline | `C:debian/control:5`, `:11`: OpenJDK 6, MySQL 5.5, Tomcat 6, old Jetty/Thrift; `C:src/backend/pom.xml:83`, `:109`, `:119`: Tika 1.3, Thrift 0.7.0, Logback 1.0.0 | Do not install the historical dependency set. Use supported pinned dependencies, SBOM and dependency auditing; parsing untrusted documents deserves isolation. No claim is made that this review resolved every CVE. |
| Obsolete frontend architecture | `U:pom.xml:42`: Flex 4.5.1 and Flexmojos; `:46`: Spring 3.0.6; `:48`: Hibernate 3.6.8 | Replace UI/remoting wholesale with a modern browser frontend and documented HTTP API. |
| Plain listeners and optional TLS without peer verification | `C:src/mydlp/mydlp.app.in:95`, `:98`, `:103`; `C:src/mydlp/mydlp_acceptor.erl:97` sets verify_none | New deployment requires TLS at trust boundaries and authenticated agents/connectors. An encrypted socket alone does not authenticate a device. |
| Legacy cryptographic envelopes | `C:src/mydlp/mydlp_api.erl:3527` Blowfish ECB; `:3542` AES-CBC, with size/IV/data serialization at `:3552` | Replace custom crypto with authenticated encryption, versioned keys and managed rotation. The shown envelope does not contain an authentication tag; no broader cryptographic guarantee is inferred. |
| Legacy password hashing | `U:mydlp-ui-webapp/src/main/webapp/WEB-INF/spring/application-security.xml:45` uses SHA encoder | Prefer enterprise OIDC. Local emergency authentication, if provided, needs a modern password KDF and independent controls. |
| Endpoint/API paths bypass the general web security filter | `U:mydlp-ui-webapp/src/main/webapp/WEB-INF/spring/application-security.xml:19` through `:24` | Those paths use separate application mechanisms and require their own review; the filter bypass alone does not prove they are unauthenticated. New API should authenticate and authorize every route explicitly. |
| Discovery block deletes a source file | `C:src/mydlp/mydlp_discover_fs.erl:576` | Do not inherit this behavior. Detection does not authorize destruction. Prefer audit, controlled quarantine with recovery, or a true pre-transfer deny. |
| Download and installation scripts change system state | `C:src/endpoint/win/downloads_msi.sh:6` downloads an MSI over HTTP; `C:debian/mydlp.postinst:96` removes an existing root webapp | No legacy installer was run. Build the new project in its own folder; signed agent distribution and explicit deployment scripts are separate work. |
| Mutable debug audit logs | `U:mydlp-ui-service/src/main/java/com/mydlp/ui/service/AuditTrailServiceImpl.java:40`, `:124` | Use durable audit events and integrity verification. A database administrator who controls the chain and key can still rewrite history unless externally anchored. |
| Sensitive data duplication | `C:src/mydlp/mydlp_incident.erl:276`, `:317` archive payload/content | Evidence stores themselves become sensitive systems. Encrypt, redact previews, enforce retention and audit access. |
| Shared credentials in legacy operational tooling | `C:src/script/mydlp-revision-restore:43` constructs command-line DB password arguments; remote storage queries at `C:src/mydlp/mydlp_mysql.erl:646` read password columns | Use environment/file/secret-store delivery appropriate to the runtime, least-privilege service accounts and no command-line secret exposure. No actual local credentials were collected. |

No claim of malicious intent follows from old dependencies, administrative scripts or DLP interception functions. Conversely, this assessment does not certify that all bundled binaries or transitive dependencies are harmless. They are not needed in Azee-DLP and are not reused.

## Licensing and reuse decision

`C:LICENSE:1` and `C:COPYING:1` contain GPL version 3. Core file headers explicitly permit GPL version 3 or later, for example `C:src/mydlp/mydlp_matchers.erl:7`. The UI declares GPLv3 and the same later-version option in `U:pom.xml:9` through `:20`. Third-party bundled binaries, generated code, resource data and submodules require their own attribution/license provenance; the top-level GPL text is not a substitute for reviewing them.

For any distributed GPL-derived version, preserve required notices and provide corresponding source under the applicable GPL terms. The GNU project's [GPLv3 guide](https://www.gnu.org/licenses/quick-guide-gplv3.html) and [license FAQ](https://www.gnu.org/licenses/gpl-faq.en.html) explain source-delivery obligations. This is an engineering reuse assessment, not legal certification of a release or every included component.

**Chosen approach:** original Azee-DLP implementation using the observed architectural concepts, with GPL-3.0-or-later project licensing and clear MyDLP reference attribution. Do not copy MyDLP source snippets, regex catalogs, dictionaries, logos, UI assets, bundled executables, parser JARs or proprietary integration artifacts into runtime code merely because they appear in the repository. Direct reuse is possible only after a component-specific decision records provenance, notices, compatibility and maintenance ownership.

| Component | Decision | Reason |
|---|---|---|
| Protocol adapter / shared policy-engine architecture | Reimplement concept | Useful modular separation, independent of legacy frameworks. |
| Policy priority, channels, thresholds and evidence semantics | Modernize with original code | Good product model; need explicit current contracts and safe defaults. |
| Deterministic identifier checks | Independent implementation + synthetic tests | Straightforward algorithms; avoid unreviewed pattern/resource copying and validate false positives. |
| Exact and partial document matching | Independent modern implementation | Replace MD5/phash2 choices where integrity or collision resistance matters; distinguish exact records from exact files. |
| Java extraction backend | Replace | Historical parsers/process model; future parsers need sandboxing and limits. |
| Erlang/MySQL runtime and schemas | Replace for this product | FastAPI/PostgreSQL better fits the requested stack; preserve useful entity relationships rather than importing old SQL. |
| Flex/BlazeDS frontend | Replace | Does not meet modern browser usability, accessibility or maintainability needs. |
| Native agent binaries and MSI downloader | Do not reuse | Incomplete source/provenance in this snapshot; no validated modern interception coverage. |
| Seclore and bundled third-party binaries | Exclude | Not necessary for the MVP and require separate license/security review. |
| Source corpus and file hashes | Retain as investigation evidence only | Allows findings to be reproduced without running upstream software. |

## New-system requirements derived from the gaps

The MVP should provide real persistent policy, incident, endpoint and discovery data; deterministic content inspection; a versioned policy evaluator; a narrow but functional endpoint/managed-transfer path; typed evidence; and an authenticated dashboard. Keep the enforcement boundary visible in the UI and documentation. Agent enrollment must issue a device-specific credential, and a device credential must not grant analyst or administrator access.

A recommended data flow is: enrolled agent or authorized connector submits bounded content/context; the server extracts/classifies; the policy engine records its version and reasons; an integration performs the permitted action; the server stores actual outcome plus redacted metadata; workers deliver notifications and refresh aggregates; analysts investigate evidence under a separately audited access check. Event occurrence time and server receipt time are different fields. Client clock skew and untrusted endpoint claims must remain visible rather than silently normalized away.

Keep policy definitions/revisions, endpoints/credentials, events/incidents, findings, evidence objects, audit records, discovery jobs/results and integration deliveries as separate entities. This supports retention and authorization without giving every dashboard reader the underlying sensitive document. Store hashes of evidence bytes; use authenticated encryption for protected payloads and external integrity checkpoints for stronger tamper evidence. Do not store live credentials or complete sensitive matches in ordinary logs.

Later phases must add production native hooks, offline policy enforcement, safe recovery/quarantine, code signing and managed upgrades; connector-specific ICAP/email/cloud support; bounded document/OCR workers; record-level exact-data matching; behavioral baselines and explainable risk; and optional, redacted AI assistance. Each capability requires a tested coverage matrix. A polished screen or a saved connector configuration is not evidence that its enforcement/integration exists.

### Acceptance criteria for the implementation team

- A real enrolled endpoint can generate an incident from an authorized watched file; absence of a finding produces no fabricated incident.
- A managed transfer that matches a block rule does not write destination bytes; audit permits it while recording the actual outcome. A watcher alone never claims pre-transfer prevention.
- Policy priority, exceptions, simulation, revision activation and rollback have deterministic tests.
- Disabled rules do not enforce; unsupported formats and failures have explicit outcomes.
- An endpoint credential cannot list incidents, change policies, read evidence or access another endpoint's identity.
- Evidence parts retain their own kind, timestamps, hashes and access trail; raw sensitive text is not exposed by ordinary list APIs.
- Dashboard totals, filters, drilldowns and charts derive from stored API data. Demonstration records, if seeded, are labeled and removable.
- Network/cloud/clipboard/printing/screenshot capabilities that have no tested adapter remain marked unsupported or planned.
- Deployments do not execute MyDLP install scripts or install the historical agent binaries.

## Remaining unknowns

The Tika-XPS submodule contents, historical external MSI contents and complete native endpoint source were outside this source snapshot review. Binary libraries/assets were inventoried but not reverse engineered. No current MyDLP runtime compatibility, parser accuracy, exploitability, throughput, endpoint tamper resistance or commercial-edition feature parity was tested. The source scan did not establish modern SaaS connectors, AI classification, UEBA, a complete incident screenshot pipeline or universal application coverage. Those gaps should be treated as engineering work, not inferred capabilities.

