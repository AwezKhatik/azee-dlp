# OCR Level 3 implementation

## Existing architecture and scope

The managed Windows agent extracts OCR text locally when its configured runtime is ready. The managed gateway and Classification file simulation use the server runtime. The shared bounded document worker extracts native text and sends relevant images or rendered pages through a manifest-checked, persistent PaddleOCR model. Its output feeds the existing classification and policy evaluator. EDM still requires exact normalized values from the same indexed record. OCR adds no digit substitution, fuzzy EDM, or offline index.

The existing worker supports CPU execution, document orientation detection, confidence filtering and conservative separation of unrelated text regions. The existing client limits input to 16 MiB, defaults to a 120-second request deadline and stops workers that exceed its approximately 1.5 GiB memory threshold. The document worker bounds decoded pixels, page and frame counts, and extracted output. Existing model health checks, Windows deployment verification and service recovery mechanisms remain in use.

The prior Phase 1 backend baseline recorded 577 passes and 20 skips in the local regression log. That baseline included more suites than backend-only runs. The frontend baseline recorded 82 passing tests and a successful production build.

## Changes

| Location | Change |
| --- | --- |
| ocr/documents.py and ocr/tests/test_documents.py | Count failures independently from the capped list. Preserve failed-slide and unit coverage, and report omitted diagnostics. |
| ocr/worker.py and ocr/client/azee_ocr/ | Report whether OCR ran and the installed engine version. Distinguish timeouts, runtime unavailability, memory limits and other bounded worker failures. |
| backend/azee/detection.py, main.py and schemas.py | Carry safe diagnostic codes and optional OCR metadata into file simulation and managed upload without changing failure policy or classifier semantics. |
| agent/src/azee_agent/core.py | Preserve allowlisted OCR failure reasons in endpoint events. |
| frontend/src/ClassificationValidation.tsx and extraction.ts | Show inspection status, OCR attempt and version, inspected and skipped counts, and understandable failure reasons. Existing findings remain masked. |
| backend/tests/test_classification_redesign.py and test_ocr_level3_enforcement.py | Exercise diagnostics and real managed transfers. |
| scripts/benchmark_ocr_level3.py | Measure OCR accuracy and classification on synthetic fixtures. |

No database migration is needed. Older workers may omit the optional version and OCR-attempt fields. Failure codes and metadata exclude recognized text and exception details.

## Accuracy and release scope

See OCR_ACCURACY_BENCHMARK.md for the paired baseline and preprocessing results. The tested variants did not improve accuracy, so global OCR preprocessing defaults were kept. The benchmark validates English synthetic fixtures. It does not establish production accuracy, reading order in complex tables, multilingual coverage or unwarping performance. Accessible Office text and images are inspected, with unsupported parts explicitly reported. A PPTX fixture found the target image text and remained partial.

See OCR_ENFORCEMENT_TEST_MATRIX.md for actual managed-path evidence. The current source runtime ran on Windows with an authenticated local server. A rebuilt distributable, a clean second Windows PC, and deployment over LAN HTTPS remain unverified. Release-wide Level 3 remains pending those deployment checks and broader representative validation.
## Final verification

| Suite | Result |
| --- | --- |
| Backend, including opt-in real OCR Windows enforcement | 368 passed |
| Windows agent | 187 passed, 1 skipped because the host disallows unprivileged symbolic link creation |
| OCR worker, client, extraction, readiness and package tests | 44 passed using the reviewed OCR Python runtime |
| Frontend | 83 passed and TypeScript/Vite production build passed |
| Synthetic accuracy benchmark | All six gates passed. The expanded 19-fixture run found 16 of 16 positives with zero false positives across two negatives. |

The actual Windows loopback test also submitted a screenshot through Classification → Test & Validate and verified OCR-attempt metadata, engine version and inspected-image count. This simulation evidence is separate from the filesystem and gateway enforcement assertions.

## Capability audit

P0 is a release gate, P1 targets detection or reliability, and P2 is an evaluation item. Expected benefits are qualitative unless a measurement is shown.

| Capability | Current implementation | Source code location | Test evidence | Current limitation | Recommended improvement | Priority | Expected benefit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Engine and models | Python 3.11, PaddleOCR 3.7.0, PaddlePaddle 3.3.0, PaddleX 3.7.2, Pillow 13.0.0, PDFium bindings 5.14.0 and filetype 1.2.0. English PP-OCRv5 mobile detector and recognizer plus PP-LCNet document orientation. Optional separately provisioned profiles and GPU configuration. | ocr/requirements-cpu.txt, ocr/worker.py, ocr/model-hashes.json | Configured English CPU worker and model readiness exercised. | Other profiles and GPU performance unmeasured. | Measure target languages before qualifying additional profiles. | P2 | Quantified language coverage. |
| Runtime efficiency and alternatives | Persistent lazy worker, per-document repeated-image cache, native text extraction and bounded single-request concurrency. PaddleOCR is the sole engine. | ocr/worker.py, ocr/documents.py, ocr/client/azee_ocr/__init__.py | Synthetic cold and warm timings below. | PDF image extraction and page rendering can both run. Alternative engines unbenchmarked. | Compare pinned RapidOCR first if deployment size or CPU is a constraint. Compare Tesseract for clean scans and docTR for layout-heavy material only against the same holdout. | P2 | Potential footprint or layout gains, currently unquantified. |
| Images and frames | Signature-routed PNG, JPEG, BMP, WebP, GIF and TIFF. Bounded frame iteration and source attribution. | ocr/documents.py, ocr/client/azee_ocr/file_identification.py | Later TIFF and GIF frame findings and image format tests. | Frame/pixel limits and unsupported variants can produce partial scans. | Add production-like high-frame-count and animated WebP samples. | P1 | Better confidence in frame coverage under load. |
| PDF | Native text, rasterized scanned pages, mixed pages and embedded images with duplicate text reduction. | ocr/documents.py | Scanned PDF and later mixed page benchmark. Synthetic parser tests cover limits and duplicates. | PDF forms, attachments and encrypted files have coverage restrictions. Rendering can be expensive. | Benchmark dense mixed PDFs and document conservative skip criteria. | P1 | Lower repeated inference cost without skipping visible content. |
| Office | Native DOCX/PPTX text and supported embedded media, with slide, part or object attribution. | ocr/documents.py | Embedded DOCX/PPTX benchmark and Office parser regression tests. | PPTX fixture remains partial. OLE, linked assets and unsupported parts cannot be treated as complete. | Expand safe fixture coverage before adding format handlers. | P1 | Better visibility into Office coverage gaps. |
| Rotation and degraded scans | EXIF correction and Paddle document orientation. Current model handled tested rotation, blur, contrast and resolution cases. | ocr/worker.py, ocr/documents.py | Paired preprocessing did not improve recognition. | Deskew, unwarping and line orientation are unqualified. | Retain defaults and build a skew/noise holdout before testing changes. | P2 | Avoid unnecessary CPU cost and preprocessing regressions. |
| Structured identifiers | Recognized text reaches existing validators, custom RE2 and exact keyed same-record EDM. | backend/azee/detection.py, backend/azee/edm.py, backend/tests/test_ocr_level3_enforcement.py | Payment-card checksum controls and account/customer combinations passed, including a cross-record negative. | No separate measured SSN accuracy and no guarantee that correctly formatted text is a genuine identifier. | Add varied synthetic SSNs, ambiguous glyphs and near-neighbor account records. | P1 | Better false-positive and false-negative estimates. |
| Reading order and tables | Region joins based on bounding boxes, with separators across sources and unreadable lines. | ocr/worker.py, ocr/documents.py | Scanned table cell recognized exactly. Mixed-confidence fence regression. | Heuristic order. Table row reconstruction and cross-column associations remain unverified. | Use a multi-row, multi-column holdout with competing same-record and cross-record examples. | P1 | Validate context and record integrity on layouts that can mix fields. |
| Classifier integration | Same engine for OCR, built-ins, regex, dictionary terms, context, EDM and text IDM. | backend/azee/detection.py, backend/azee/edm.py, backend/azee/idm.py | Real managed-path test covers regex, EDM and whole-term dictionary. Payment card benchmark covers built-in validation. | Real OCR-to-IDM and layout-dependent contextual policy accuracy are unmeasured. | Add end-to-end IDM and contextual positives and negatives. | P1 | Verify each classifier against the OCR boundaries it consumes. |
| Confidence and incomplete scans | Keeps accepted lines on mixed-confidence images, discards uncertain text and reports partial status. Completeness still controls policy. | ocr/worker.py, ocr/documents.py, frontend/src/ClassificationValidation.tsx | Regression checks preserved text, fence, confidence, reason and unscanned frame count. | Model scores are not calibrated probabilities of identifier correctness. Text the model never detects can be missed. | Measure precision and recall across capture quality before adjusting the threshold. | P1 | Preserve usable evidence without increasing trust in uncertain characters. |
| Windows endpoint, server and offline | Agent can extract locally. Gateway and simulation use server OCR. Managed copy needs an authoritative server decision. | agent/src/azee_agent/core.py, backend/azee/main.py | Local Windows authenticated transfer tests. | Disconnected endpoint can extract, but managed copy denies without a server decision. No offline EDM. | Repeat reconnect and fail-closed checks over LAN HTTPS. | P0 | Validate deployment behavior during outages. |
| Packaging | Agent-plus-OCR download includes runtime and models, manifest and readiness launcher. Existing ZIP contains older worker code. | backend/azee/installer.py, agent/windows_bundle/Start-Azee-DLP.ps1, ocr/package_runtime.py, ocr/verify_deployment.py | ZIP manifest version 2026.10.25 and contents inspected. Historical relocation on this Windows host. | New source is not packaged. Clean endpoint install, signed release provenance and LAN HTTPS remain unverified. | Rebuild and sign the deliverable, then execute the clean-PC checklist. | P0 | Deploy the reviewed worker and verify trust and reproducibility. |
| CPU, RAM, latency and disk | CPU default 4 configured threads, 1.5 GiB worker-tree memory guard. Existing ZIP 271.73 MiB compressed and about 728.24 MiB expanded including archive extras. | ocr/client/azee_ocr/__init__.py, ocr/worker.py, docs/OCR-DEPLOYMENT.md | Historical relocation measured 633.8 MiB peak worker-tree memory. Current benchmark measures per-file latency. | Current CPU utilization, memory percentiles and concurrent throughput unmeasured. | Profile representative batches and multiple endpoints before setting fleet sizing. | P1 | Capacity estimates and workload limits based on measured cost. |
| Managed enforcement | Copy checks before destination staging. Gateway denies prohibited retention. | agent/src/azee_agent/core.py, backend/azee/main.py, backend/tests/test_ocr_level3_enforcement.py | Real OCR on Windows loopback. Destination absent on block and HTTP 403 without retained object. | No external forwarding or unmanaged Windows interception exercised. | Repeat with rebuilt artifacts on an independent Windows endpoint. | P0 | Verified deployment enforcement for supported channels. |
| Privacy and isolation | In-memory local worker IPC, redirected worker logs, masked findings and hashed model checks. Agent event text can pass to the trusted server and enter an encrypted ACL-restricted local spool. | ocr/worker.py, ocr/client/azee_ocr/report.py, agent/src/azee_agent/core.py, backend/azee/detection.py | Enforcement masks synthetic values. Test-file diagnostics omit raw exception text. | Worker isolation and Python networking guard are not an OS sandbox. Host administrators can access local secrets and process memory. | Qualify runtime under least privilege and test egress restrictions and spool ACLs in deployment. | P0 | Reduce exposure from parser failure or local compromise. |
| Malformed, oversized and unsupported | Input, decoded pixel, archive, page, frame, text, time and memory limits. Explicit failed or partial status and policy handling. | ocr/documents.py, ocr/client/azee_ocr/__init__.py, backend/azee/detection.py | Timeout, malformed input, corrupt PDF and fail-closed managed tests. | Bound checks are not a proof of parser safety against novel inputs. | Maintain adversarial fixtures and review parser advisories. | P1 | Reduced resource exhaustion and silent inspection gaps. |
| Measured accuracy | Synthetic target error, detection recall, false-positive rate, coverage, latency and enforcement recorded separately. | scripts/benchmark_ocr_level3.py, docs/OCR_ACCURACY_BENCHMARK.md | 19 fixtures, two negative controls, measured again after confidence change. | Small synthetic sample. No representative customer or benign enterprise holdout. | Build an approved de-identified holdout and report per-format and per-detector results. | P0 | Defensible release accuracy and false-positive estimates. |

Alternative engine documentation reviewed: [RapidOCR](https://github.com/RapidAI/RapidOCR), [Tesseract](https://github.com/tesseract-ocr/tesseract), and [docTR](https://github.com/mindee/doctr). No comparable local measurement justifies adding an engine.

## Confidence enhancement and final audit verification

The previous worker discarded an entire image if any recognized line fell below its confidence threshold. The current worker retains accepted lines, omits uncertain text and marks the affected source incomplete. A form-feed separator prevents context and same-record EDM from joining text across the unreadable line. PDF duplicate removal preserves that separator. Frames and images with uncertain regions no longer count as fully inspected. The threshold and fail-closed defaults stay the same. No alternative runtime or model was installed.

Files changed in this audit are ocr/worker.py, ocr/documents.py, ocr/tests/test_worker.py and this report. OCR unit and regression tests passed 46 cases. This includes mixed-confidence evidence retention, unscanned counts and preservation of region fences across PDF deduplication.

The earlier full backend, agent and frontend totals above are historical. This audit reran the focused classification and Windows managed enforcement suite against the changed source. Release-wide Level 3 still requires a rebuilt and trusted package, clean endpoint verification over LAN HTTPS and an approved representative holdout. The Windows evidence in this report is from the available development host. There was no independent physical endpoint test.

The focused suite passed all eight tests, including the opt-in Windows loopback test with the actual model. Four prohibited operations were prevented and six allowed operations completed across managed copy and gateway retention. File simulation was verified separately.

The final synthetic benchmark passed all six gates. Before and after the confidence change, both runs detected 16 of 16 positives, produced zero false positives on two negatives and exactly recognized 18 of 18 annotated lines. Both runs reported the unsupported PPTX part and corrupt PDF as incomplete, with zero runtime failures. Median extraction was 0.810 seconds before and 0.732 seconds after. Cold extraction was 8.651 and 8.615 seconds respectively. These single-run timings do not establish a performance improvement. The final machine-readable results are in .local/ocr-capability-audit-final.json.

## Release verification continuation

The rebuilt dashboard archive uses PaddleOCR 3.7.0 and packaged Python 3.11.
It contains the current confidence and PDF boundary fixes. The archive is
253,423,289 bytes and the verified runtime manifest covers 14,108 files.
The backend loader accepted the default path with the published SHA-256 pin.
Build instructions and both hashes are in OCR-DEPLOYMENT.md.

The existing classification engine, inspection limits, masking, health
checks, and managed transfer paths were reused. The 22-test packaged-runtime
suite passed on the Windows development host. It exercised actual local
managed copies and gateway retention, plus installer route regressions. OCR
matched the registered IDM passage after scanning and after rotating and
reflowing its layout. Short and unrelated passages were allowed. A corrupt
image was blocked as incomplete. Same-record EDM matched upright rows.
Wrong-digit, cross-record and split-number cases were allowed. The
rotated-row case can require a fail-closed block because OCR is incomplete.

The expanded 55-file synthetic benchmark detected 29 of 32 positives and
raised zero false positives on 22 negatives. It exposed a DOCX recognition
miss that blocked as incomplete and two separate-column EDM table misses
that completed inspection and were allowed. Table association remains a
release gap. The benchmark did not justify relaxed proximity, fuzzy
matching or automatic digit substitution.

### Files added or updated for this continuation

| Area | Paths |
| --- | --- |
| Release build and verification | scripts/package-endpoint-ocr.py, scripts/verify-endpoint-ocr-release.py, agent/windows_bundle/Start-Azee-DLP.cmd, agent/windows_bundle/Setup-Azee-DLP.cmd |
| Endpoint lab checks | scripts/Test-OcrEndpointDeployment.ps1 |
| Benchmark and detector integration | scripts/benchmark_ocr_level3.py, backend/tests/test_ocr_idm_structured.py, backend/tests/test_ocr_level3_enforcement.py |
| Dashboard diagnostics | frontend/src/App.tsx, frontend/src/ClassificationValidation.tsx, frontend/src/extraction.ts, frontend/src/extraction.test.ts |
| Documentation | docs/OCR_LEVEL3_IMPLEMENTATION.md, docs/OCR_ACCURACY_BENCHMARK.md, docs/OCR_ENFORCEMENT_TEST_MATRIX.md, docs/OCR-DEPLOYMENT.md |
| Local release artifact | outputs/azee-dlp-endpoint-ocr/Azee-DLP-Endpoint-OCR.zip and its SHA-256 sidecar, outputs/azee-dlp-endpoint-ocr/validation.json |

Release-wide maturity remains **Level 2**. Independent clean Windows and
LAN HTTPS verification are **NOT VERIFIED**. The lab script records
current policy synchronization and tests file or retained-object outcomes
against an approved enrolled endpoint. Sustained-load qualification and
reliable separate-column EDM recognition remain open.


The isolated Windows bootstrap and packaged restart checks passed. The
packaged worker reported PaddleOCR 3.7.0, recognized the synthetic readiness
image on two fresh worker starts, rejected missing models, and passed a
deterministic mixed-confidence check with injected model results. The
launcher and verifier resolve Windows PowerShell's built-in modules when
started from PowerShell 7.

| Latest regression verification | Result |
| --- | --- |
| Full backend and agent with packaged OCR opt-in | 557 passed, 1 skipped for the host's symlink privilege |
| Additional real scanned PDF gateway test | 1 passed, with actual denial and benign byte-for-byte retention |
| OCR worker, parser, package and readiness tests | 46 passed |
| Frontend | 84 passed and the production build passed |

The initial structured test assumed all rotated rows would be complete.
The observed incomplete case blocked correctly. The regression now checks
the expected fail-closed outcome without treating the blocked operation
as a successful EDM recognition. The expanded corpus records the
separate-column misses explicitly.

A packaged workload test also verified the concurrent-request rejection,
oversized input limit, timeout and successful recovery on the development
host. The local smoke test does not qualify sustained endpoint performance.
