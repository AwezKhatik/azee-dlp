# Trellix DLP capability analysis

Research date: 2026-11-01. Evidence describes public documentation, not a tested deployment or entitlement quote. The supplied landing page contains no usable capability detail; linked/search-discovered official documentation below supplies the evidence. Documentation publication dates in September/October 2026 do not necessarily identify a software version. Do not combine on-premises, SaaS, old EDM, and Enhanced EDM into one universal feature claim.

## Source register

- T1 [Endpoint Complete datasheet](https://www.trellix.com/assets/data-sheets/trellix-data-loss-prevention-endpoint-complete-datasheet.pdf): Windows/macOS endpoint discovery, monitoring/blocking, device controls, user coaching and API integration; version unspecified.
- T2 [Endpoint datasheet](https://www.trellix.com/assets/docs/data-sheets/trellix-data-loss-prevention-dlp-datasheet-endpoint.pdf): dictionaries, patterns, validators, registered documents, tagging, AIP integration, email/web/removable media/clipboard/printing/screen capture channels; feature/OS parity not established.
- T3 [Browser API integration](https://docs.trellix.com/data-and-email/docs/securing-data-transfer-web-browsers-dlp-endpoint-windows-browser-api): Windows browser connectors and limitations, October 2026.
- T4 [Copy-paste controls](https://docs.trellix.com/data-and-email/docs/controlling-copy-paste): Windows/macOS, application source/destination, end-user filters, exceptions and justification.
- T5 [Prevent datasheet](https://www.trellix.com/assets/data-sheets/trellix-datasheet-dlp-prevent.pdf): SMTP via MTA, web protocols via ICAP proxy. Historical throughput claim is not a current sizing guarantee.
- T6 [Default ports](https://docs.trellix.com/data-and-email/docs/default-trellix-dlp-ports): distinct Prevent/Monitor transport dependencies, LDAP, syslog and ICAPS.
- T7 [Discover supported platforms KB90598](https://support.trellix.com/s/article/KB90598?language=en_US): August 2026 update; release table includes 11.11.0, while repository support tables explicitly label 11.10.x/11.7.x.
- T8 [EDM](https://docs.trellix.com/data-and-email/docs/exact-data-matching): SaaS legacy record matching and packaging limitations.
- T9 [Enhanced EDM](https://docs.trellix.com/data-and-email/docs/protecting-user-records-using-exact-data-matching-enhanced): normalization/hashing and multilingual support.
- T10 [Enhanced EDM workflow](https://docs.trellix.com/data-and-email/docs/exact-data-matching-enhanced-workflow-3): required columns, proximity, exclusions and distribution.
- T11 [EDM normalization](https://docs.trellix.com/data-and-email/docs/tokenization-and-normalization-of-data-with-exact-data-matching): ICU/NFKC, tokenization and limits.
- T12 [Protection Workspace](https://docs.trellix.com/data-and-email/docs/using-protection-workspace): separate incident and evidence permissions.
- T13 [Incident detail](https://docs.trellix.com/data-and-email/docs/view-incident-details-3): reviewer, severity, resolution, evidence, justification and triggering rules; collaboration fields depend on Skyhigh.
- T14 [Case assignment](https://docs.trellix.com/data-and-email/docs/assign-incidents-to-a-case-2): on-premises incident grouping.
- T15 [Incident API permissions](https://docs.trellix.com/data-and-email/docs/permission-sets-needed-to-execute-the-incident-api-calls): explicitly enabled REST API and distinct evidence/detail/update rights.
- T16 [Managing incidents](https://docs.trellix.com/data-and-email/docs/managing-incidents-within-protection-workspace): filters, reports, reviewer assignment and export; Skyhigh incidents displayed but edited in Skyhigh.
- T17 [Privacy datasheet](https://www.trellix.com/assets/trust/privacy/data-loss-prevention_privacy-data-sheet.pdf): 2024 version 1.0; deployment-specific personal data handling and encrypted evidence/customer S3.
- T18 [Portfolio datasheet](https://www.trellix.com/assets/data-sheets/trellix-data-loss-prevention-data-sheet.pdf): distinct product family, management and SIEM/SOAR integration positioning.
- T19 [Endpoint requirements](https://docs.trellix.com/data-and-email/docs/system-requirements-trellix-dlp-endpoint): ePO on-premises prerequisites; consult exact target build before rollout.
- M1 [MyDLP](https://mydlp.com/): product marketing describes network/use/rest coverage. This is not proof those implementations are present in Azee-DLP or the archived open-source edition.

## A. Discovery and classification

Documented: endpoint local discovery (T1); remote file/database discovery using the separately deployed Discover product (T7); patterns, dictionaries, validators, registered-document classification and labels (T2). Structured and unstructured detection are supported across these mechanisms. File-property matching granularity and supported metadata fields remain Unverified in the sources reviewed.

EDM matches related fields in a record instead of treating unrelated individual tokens as sufficient (T8). Enhanced EDM adds mandatory columns, word proximity and excluded column combinations (T10). Old EDM documentation has language/row restrictions that must not be transferred to Enhanced EDM; the latter documents ICU/NFKC normalization and multilingual tokenization (T9/T11). This supplies a functional design reference, not evidence of accuracy on the user's data. Registration and fingerprint distribution must finish before dependent policies are effective. Benchmark precision, recall, parser coverage and latency independently; no numerical accuracy guarantee was established.

## B. Endpoint controls

| Channel/control | Evidence and boundary |
|---|---|
| Removable storage/device control | T1/T2; content-aware controls and device control are distinct mechanisms |
| File duplication/transfers | T1; coverage depends on supported interception paths |
| Clipboard | T4; source/destination application filters and user exceptions; Office-to-Office copying is allowed by default unless configured otherwise |
| Printing | T1/T3; browser/print path configuration matters |
| Screen capture | T2 documents control; supported apps, OS and bypass coverage Unverified |
| Browser upload | T3 Windows browser API integration; Chrome/Edge/Firefox/Island selection and baseline policies required |
| Email attachments | T2 endpoint email coverage; supported email client/build matrix Unverified |
| Application rules | T4 source/destination applications; not universal process attestation |
| Offline enforcement | Unverified in reviewed sources; do not infer from endpoint installation |
| Health and tamper resistance | Detailed guarantees Unverified; obtain operational-event and uninstall-protection guides for chosen build |
| Windows/macOS | T1; per-channel parity Unverified |
| Linux endpoint | Unverified; Windows/macOS statements do not establish Linux support |

T3 explicitly excludes manually typed text from Browser API inspection, excludes HTTP downloads, and notes clipboard still relies on hooks. Island clipboard incidents omit destination URLs. These are meaningful commercial-product limits: require an explicit channel/application/build support matrix in our product too.

## C. Network, email and cloud

Prevent integrates with an MTA for SMTP and an ICAP-compliant proxy for supported web/transfer protocols (T5/T6). Monitor is a separate observation product; it must not be described as inline blocking. HTTPS visibility depends on plaintext delivery by a configured proxy or endpoint integration; ICAPS protects the proxy-to-scanner connection and does not itself decrypt arbitrary user TLS. Proxy-vendor protocol support determines FTP/IM coverage (T5).

Discover repository tables include Box, CIFS, NFS, SharePoint and database products, with version-specific qualifications (T7). This does not establish native Microsoft 365/Google Workspace breadth or every SaaS API connector. Skyhigh incident visibility is an integration, and edits may require Skyhigh's own console (T16). Exact bundles, licenses, current cloud connector coverage and commercial pricing remain Unverified; procurement must confirm each component. Endpoint, Prevent, Monitor and Discover should be costed separately until a quote proves bundling.

## D. Policy management

Central policy/client configuration and rule deployment are documented through ePO (T3/T19). Templates and common compliance rules are documented (T1/T5). Application/user context, exceptions and block/justification controls are documented (T4). Device controls are documented (T1). Exact group synchronization semantics, rule conflict order, quarantine behavior per channel, simulation, approval gates and policy version rollback are Unverified in this research set. These are valid proposed requirements for Azee, not claims that Trellix universally provides them.

## E. Investigation and operations

T13 documents evidence, classifications, rule context, justification, editable severity/status/resolution and reviewer assignment. T14 documents cases. T16 documents reporting and exports. Separate privileges for evidence/match strings and incident API operations are documented in T12/T15. These capabilities support separation of duties; they do not establish a specific immutable audit implementation. False-positive-specific state, exception approval lifecycle, automated numerical risk scoring and SOAR playbook semantics remain Unverified. Portfolio integration positioning (T18) is not evidence of a tested connector contract.

## F. Enterprise administration

Central on-premises/SaaS management is documented (T1/T18/T19); granular permissions are documented (T12/T15). Privacy guidance covers personal data and encrypted evidence in a particular SaaS arrangement (T17), not all installations. HA topology, failover/RPO/RTO, maximum supported agents, multi-tenant isolation, SAML/OIDC specifics, signed updater behavior, retention defaults and external audit anchoring remain Unverified. Request release-specific deployment guides and test plans before making procurement or parity claims.

## Research conclusions

The best-supported Trellix advantages are broader endpoint interception, network integrations, remote repository scanning and mature incident workflow. Azee already implements meaningful deterministic classification, EDM, IDM, policy revisioning and privacy controls; rebuilding those from scratch would be wasteful. Treat operational coverage and deployment evidence as the next major investment. Avoid claims of feature parity from shared labels such as EDM, cloud or block.

## Cross-vendor extension

See [Cross-vendor technical comparison](CROSS_VENDOR_FEATURE_COMPARISON.md) for official-guide evidence across ten additional vendors. Access date: 2026-11-01. These sources strengthen the case for measured channel coverage, applied-policy acknowledgments and explicit offline classifier limits. They do not resolve Trellix-specific unknowns or establish feature absence. Treat Trellix datasheet entries above as vendor claims, while technical guide/KB entries establish narrower documented behavior; neither is an independently tested result.
