# Cross-vendor technical feature comparison

Accessed 2026-11-01. This is an evidence review, not a product certification, procurement quote or performance ranking. **Documented** means an official guide/KB describes the behavior. **Unverified** means these sources do not establish it; it never means absent. Rolling documentation is not a promise about an older agent. Exact commercial entitlements remain Unverified unless explicitly identified below. No vendor binaries were installed or executed.

## Executive engineering conclusions

1. Endpoint interception, local classification, cloud classification and offline fallback are different capabilities. A blanket “offline DLP” checkbox obscures these differences.
2. Mature agents combine privileged services with channel-specific drivers, hooks, plugins or browser integrations; a file watcher is not an equivalent enforcement point.
3. Tamper protection raises the barrier but does not establish resistance to an unrestricted administrator. Agent silence and blocked/failed drivers must produce actionable health incidents.
4. Distribution must measure the applied version and detector-index readiness. A heartbeat or successful download is insufficient.
5. Classifier availability changes with channel, OS, connectivity and file size. Model those dimensions explicitly in the console.
6. Existing Azee deterministic detection, EDM, IDM, revisions and encrypted evidence should be retained; add trustworthy enforcement and operations around them.

## Capability matrix

Each source ID below has an exact official URL in the register. “U” = Unverified in this evidence set. Public marketing was not used to fill technical gaps.

| Product / deployment boundary | Native enforcement evidence | Offline behavior | Tamper / distribution | Classification / investigation | Version and licensing boundary |
|---|---|---|---|---|---|
| Trellix Endpoint; separate Prevent/Monitor/Discover | Windows browser API integration; clipboard application hooks/context; Prevent via SMTP/ICAP [T3,T4,T5 in Trellix report] | U in reviewed Trellix sources | U for precise tamper guarantees; centrally managed ePO | Enhanced EDM, registered docs; cases/reviewers/granular evidence permissions | Per-channel OS parity U; bundles/entitlements U |
| Microsoft Purview Endpoint DLP | Supported endpoint activities include removable media, print, clipboard, network shares; feature table distinguishes OS [MS1,MS3] | Windows existing classified files retain existing policy; JIT can hold new files until online classification. Documented offline behavior not supported on macOS [MS1] | Policy sync health distinguishes Updated/Not updated/Not available [MS2]; exact anti-tamper guarantee U | Advanced EDM/trainable/entity/credential classification uses cloud content scanning; bandwidth cap can remove advanced classifier availability [MS3]. Activity Explorer receives events after reconnection [MS1] | Rolling guides; OS/build feature conditions. Exact tenant licenses U; do not transfer generic M365 entitlement |
| Symantec DLP Endpoint Prevent / Discover | Official component guide identifies system/root detection and driver/kext, user-context hooks/plugins/extensions [SY2] | Prevent enforces offline and encrypts queued incidents; Discover continues scans [SY1] | Files/process/registry tamper controls [SY3]; unrestricted-admin resistance not guaranteed [SY4]. Policy matrix mismatch may leave retired policies active [SY5] | Windows Discover quarantine/FlexResponse; Mac remediation is incident logging in cited KB [SY1]. Detailed classifier breadth U here | SY5 explicitly DLP 15.x; other KB build scope unspecified. Separate module entitlements U |
| Forcepoint Data Security Cloud DLP / separately versioned F1E | Cloud guide describes Windows/macOS agent and local policy application [FP1]; F1E release notes document browser extension/Outlook channels [FP2] | Local endpoint policy does not require active network [FP1] | Exact anti-tamper and package-signing semantics U | Cloud policy/incident management [FP1]; exact per-classifier local/cloud split U | Do not merge Cloud guide with all F1E editions. FP2 v26.09 fixes; exact licenses U |
| Digital Guardian | U: public official support portal identifies Endpoint DLP but retrieved content does not establish mechanism [DG1,DG2] | U | U | U for version-specific classification/investigation contracts | Manuals require further portal navigation/access; request selected-build docs. Marketing is insufficient |
| Netwrix Endpoint Protector | Windows minifilter setting; application print interception and DPI settings [NW1] | Full offline classification U; offline activation and temporary-access concepts do not prove it | Tamper Mode Windows/macOS/Linux full feature set requires 2605 hotfix 1; policy refresh interval configurable [NW1]. Managed upgrade jobs [NW2] | OCR and CAP rule settings [NW1]; lifecycle/scan features require separate scoped validation | 2605/2608 distinctions; CAP/eDiscovery offline activation depends on licensed modules [NW3] |
| Safetica On-Prem / Platform | Official advisory confirms process monitoring driver and privileged service; not proof of every DLP channel [SA1]. Policy guide provides classification/action/shadow-copy workflow [SA3] | On-Prem clients continue during server updates [SA2]; all offline channel/classifier guarantees U | Driver version must be tracked independently from application version [SA1]; precise tamper contract U | Data policy classifications/actions/shadow-copy guide [SA3]; investigation SLA/permissions U | On-Prem vs Platform differ; SA1 specifies fixed driver 11.34.5.0+. Exact licenses U |
| Netskope Endpoint DLP | Device/content policies; Windows print driver dependency; R130 browser application control [NS1] | Explicit allow/block fallback for offline, oversize and system error [NS1]; not evidence of full local content classification | Client configuration enables Endpoint DLP [NS2]; full tamper threat model U | Cloud content inspection; file-origin/device/user context. Some all-profile evaluation features controlled-GA [NS1] | R130+ browser requirement; platform/feature limits and controlled-GA qualifications; entitlements U |
| Palo Alto Enterprise / Endpoint DLP | Prisma Agent detects peripheral file transfers, requests cloud verdict and executes action [PA1] | Rest scans run locally and queue incidents offline; offline transfer behavior U [PA1] | Push policy starts local scans; exact anti-tamper guarantee U | Local rest engine regex/OCR; cloud ML/EDM/IDM/trainable classifiers unavailable for rest scans in cited guide; centralized incidents/Data Asset Explorer [PA1] | Endpoint DLP license, Prisma Agent, Prisma Access 5.1+; coaching ADEM 6.0.21+ [PA2]. Rest rule limit documented [PA3] |
| Zscaler Endpoint DLP / ZIA | Client Connector applies endpoint rules for print, removable storage, shares/personal cloud channels [ZS1] | Retrieved legacy-UI guide explicitly states policy enforcement/logging after disconnection [ZS1]; confirm current agent/version | Automatic cloud policy retrieval [ZS1]; tamper specifics U | Predefined/custom engines; incident/overview reports [ZS2] | ZS1 is explicitly legacy UI, not current build guarantee. Endpoint DLP and Endpoint Context are separately licensed concepts [ZS3] |
| ManageEngine Endpoint DLP Plus; adjacent Endpoint Central DLP | Endpoint Central mechanism guide establishes Windows agent DLP [ME2]; do not infer all Endpoint DLP Plus OS support from generic installer choices | U | Plus automatic agent updates on refresh/connect; distribution-server dependencies [ME1,ME3]. Tamper specifics U | Endpoint Central guide documents policy conflict behavior [ME2]; full Plus classifier/investigation contract U | Distinct products; generic macOS/Linux installer parameters are not DLP support proof. Exact licenses/builds U |

## Source register and bounded technical observations

### Microsoft

- MS1 [Learn about Endpoint DLP](https://learn.microsoft.com/en-us/purview/endpoint-dlp-learn-about): rolling service guide, Windows/macOS feature matrix and offline/JIT boundary. Existing classification/offline enforcement must not be described as newly performing every classifier offline. The page describes central evaluation and cached enforcement; those are distinct stages.
- MS2 [Troubleshoot policy sync](https://learn.microsoft.com/en-us/purview/dlp-edlp-tshoot-sync): applied policy/configuration health can lag; online connectivity required to update. Design Azee health with timestamps and desired/applied versions.
- MS3 [Endpoint settings](https://learn.microsoft.com/purview/dlp-configure-endpoint-settings?tabs=purview): advanced scanning sends content to cloud, with bandwidth/file limits. This is a privacy and feature-availability tradeoff, not simply higher accuracy.

### Symantec

- SY1 [Endpoint Prevent versus Discover, KB256122](https://knowledge.broadcom.com/external/article/256122/understanding-the-difference-between-dlp.html): offline enforcement/logging and OS-specific discovery remediation. Build not pinned by retrieved text.
- SY2 [Minimum component security contexts, KB205539](https://knowledge.broadcom.com/external/article/205539/minimum-security-context-permissions-for.html): privilege boundaries for core agent versus user-facing integrations.
- SY3 [Tamper configuration, KB160420](https://knowledge.broadcom.com/external/article/160420): selectable filesystem/process/registry protections; default all enabled.
- SY4 [Service stopping and tamper limits, KB256069](https://knowledge.broadcom.com/external/article/256069/can-dlp-tamper-protection-protect-the-ed.html): watchdog protection is not absolute; non-reporting agents require investigation.
- SY5 [Stale policy execution matrix, KB191542](https://knowledge.broadcom.com/external/article/191542/agent-continues-to-generate-incidents-fo.html): DLP 15.x troubleshooting, updated January 2026. This is historical/version-scoped evidence for why full resynchronization and applied-version verification matter, not an allegation about every current release.

### Forcepoint

- FP1 [Data Security Cloud DLP introduction](https://help.forcepoint.com/datasecurity/en-us/onlinehelp/guid-f9e8c6c7-00f4-4238-8c49-2fe7c7e0b79f.html): cloud-managed Windows/macOS endpoints with local policy enforcement. High-level technical guide; does not establish exact kernel design or all classifiers.
- FP2 [F1E v26 resolved issues](https://help.forcepoint.com/F1E/en-us/v26/ep_release_notes/7F272842-E89A-4202-8CA9-2E8ED83B4581.html): v26.09 reports fixes involving browser paste, print timing, service startup and Outlook. These resolved defects demonstrate compatibility test dimensions; do not present them as current unresolved vulnerabilities.

### Digital Guardian

- DG1 [Fortra support](https://www.fortra.com/support) and DG2 [Support portal](https://support.fortra.com/) route to Digital Guardian manuals/product areas. No version-specific engineering guide was retrieved in this review. Press releases and product claims were deliberately excluded from technical parity conclusions. Required next evidence: supported OS/build matrix, driver/service architecture, offline classifier matrix, tamper threat model, signed policy/update protocol and incident RBAC guide. Access limitation is not product absence.

### Netwrix

- NW1 [Global settings](https://docs.netwrix.com/docs/endpointprotector/admin/dc_module/globalsettings): minifilter, tamper, refresh, OCR and DPI options. TLS bypass controls exist; they must not be treated as a safe default recommendation. Documentation includes version-specific conditions and channel exclusions.
- NW2 [System configuration](https://docs.netwrix.com/docs/endpointprotector/admin/systemconfiguration/overview): upgrade-job pause/retry/status and deferred uninstall while offline.
- NW3 [Migration FAQ](https://docs.netwrix.com/docs/endpointprotector/install/migrationprocedure/faq): 2608 air-gapped activation requires support-provided activation material, including relevant licensed modules. Offline installation is not synonymous with offline content inspection.

### Safetica

- SA1 [CVE-2025-70795 vendor advisory](https://support.safetica.com/en/knowledge-base/cve-2025-70795-processmonitordriver-vulnerability-byovd): July 28, 2026; driver 11.34.5.0+ fixes the vulnerable interface. The vendor states blocked old drivers can disable protection. Proposed Azee lesson: minimize kernel IOCTL surface, fuzz privilege boundaries, inventory actual loaded driver version and detect blocklist/load failures. This is a disclosed/fixed version-specific issue, not a blanket claim about current Safetica security.
- SA2 [On-Prem updating](https://support.safetica.com/en/knowledge-base/safetica-update): March 4, 2026; server/client updates are distinct and clients continue during server outage.
- SA3 [Create data policies](https://support.safetica.com/en/knowledge-base/create-data-policies): classifications, actions and shadow-copy configuration. Evidence collection must have role controls and retention; do not copy expansive surveillance defaults.

### Netskope

- NS1 [Endpoint device/content policies](https://docs.netskope.com/en/epdlpcontrol): cloud inspection and explicit failure fallback, print dependencies, R130 browser controls. Large-file sampling may inspect only a prefix; label partial coverage instead of presenting it as a full clean scan.
- NS2 [Client configuration](https://docs.netskope.com/en/netskope-client-configuration): Endpoint DLP enablement per default/custom configuration. This is distribution configuration evidence, not proof of signed package internals.

### Palo Alto Networks

- PA1 [How Endpoint DLP works](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/endpoint-dlp/how-does-endpoint-dlp-work): cloud transfer verdict versus local rest scan, OS/file/channel qualifications and incident delivery.
- PA2 [Endpoint DLP](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/endpoint-dlp): explicit license and platform prerequisites.
- PA3 [Create endpoint rule](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/endpoint-dlp/create-an-endpoint-dlp-policy-rule): separate peripheral/content/rest rule types; one rest policy per tenant in retrieved guide. Do not transfer this restriction to all other products or future versions.

### Zscaler

- ZS1 [Endpoint DLP, legacy UI](https://help.zscaler.com/legacy-zia/about-endpoint-dlp): offline enforcement/logging, cloud retrieval and ordered rules. Explicit legacy scope is retained.
- ZS2 [Endpoint report](https://help.zscaler.com/zia/about-endpoint-dlp-report): time-windowed overview and incident analysis. Azee should compute actual comparable-window deltas, never hardcode them.
- ZS3 [DLP/Endpoint resources](https://help.zscaler.com/zia/about-endpoint-dlp-resources): differentiates Endpoint DLP and Endpoint Context entitlements. Exact commercial plan/package remains Unverified.

### ManageEngine

- ME1 [Plus agent installation](https://www.manageengine.com/endpoint-dlp/help/device-onboarding/agent-installation.html): August 21, 2025; centralized agent deployment and automatic refresh/connect upgrades. Listed generic OS arguments explicitly depend on product support.
- ME2 [Endpoint Central DLP mechanism](https://www.manageengine.com/products/desktop-central/help/endpoint-dlp/dlp-how-it-works.html): July 24, 2026; Windows matrix, agent processes and block-vs-trusted conflict behavior. Treat as adjacent-product evidence, not automatic proof for Plus.
- ME3 [Plus incompatible agent troubleshooting](https://www.manageengine.com/endpoint-dlp/knowledge-base/agent-version-incompatible.html): central/distribution-server replication and binary integrity failures affect updates. Avoid importing blanket antivirus exclusions into Azee architecture.

## Recommendations derived from this benchmark

| Incremental Azee improvement | Existing source to retain/change later | Acceptance gate | Priority |
|---|---|---|---|
| Channel-specific enforcement adapters | Retain `agent/src/azee_agent/core.py::controlled_copy`; add separate native/browser adapters | Block before destination visibility in supported matrix; show unsupported channels as unavailable | P1 |
| Signed offline policy bundle and local evaluator | `core.py::heartbeat` currently caches informational policy; `backend/azee/detection.py::evaluate` is authoritative | Tampered/stale bundle rejected; deterministic online/offline corpus agreement; explicit unavailable classifier behavior | P1 |
| Applied-policy/index acknowledgment | `main.py::agent_policies`, heartbeat; EDM/IDM revisions | No applied acknowledgment before referenced indices validate; full-resync recovery test | P1 |
| Tamper-resistant deployment with maintenance recovery | Existing installer/enrollment; new privileged service/updater | Unauthorized stop/update rejected within stated threat model; safe authorized repair; silence alerts | P1 |
| Truthful health and metrics | `services.py::overview` and endpoint health | Empty dataset never reports invented coverage/deltas; driver/parser/policy failures visible | P0 |
| Privacy-preserving local classification | Existing bounded EDM/IDM/OCR | Document per-channel classifier availability and content egress; no raw cloud upload without explicit configured policy | P1 |
| Interception compatibility laboratory | Existing backend/agent tests plus isolated VM acceptance | Test app/browser/OS/build, printing output, encrypted/oversized files, offline/reboot and endpoint upgrade | P1 |
| Case and evidence workflow | `main.py::incident_detail`, `incident_update`, evidence checks | Ownership, case linkage, least-privilege evidence access, retention/hold and auditable export | P1 |

## Comparison cautions and evidence debt

No count of green cells is a useful ranking: the selected official evidence is uneven. Digital Guardian and several tamper/offline areas require vendor-access documentation. Obtain exact-build guides and license schedules before procurement or public competitive claims. Require a matched corpus and channel test plan before numerical accuracy/performance comparison. Existing Trellix matrix facts remain unchanged; additional competitors provide engineering patterns, not a reason to claim unsupported Trellix absence or rewrite stable Azee components.
