# Document and image OCR

Azee-DLP decomposes supported files locally, combines native text and EasyOCR output, and sends that content to the existing classification and policy engine. No second dictionary or classifier is used. This integration does not intercept every browser upload or email attachment: enforcement applies to the managed gateway and agent controlled-copy operations; file watching and discovery are observational.

## Coverage

| Format | Inspection |
| --- | --- |
| PNG, JPEG/JPG, BMP, WebP | Image OCR with orientation correction |
| TIFF/TIF, GIF, animated WebP | Every frame, subject to explicit resource limits |
| PDF | Native text, embedded images and rendered scanned/mixed pages, including annotations; page references retained |
| DOCX | Body, tables, headers, footers, accessible XML text and embedded images, including pictures in tables |
| PPTX | Presentation slide order, text, tables, recursive groups, notes and embedded images; slide/object references retained |

OCR runs even when a document also has native text. Same-page native/OCR duplicates are reduced; repeated values on separate pages remain separate. Nearby lines and adjacent native paragraphs retain useful classification context, while page, slide, frame and part boundaries prevent unrelated context crossing.

Encrypted/corrupt files, unsupported objects or package parts, external linked content, exhausted limits and recognition failures produce explicit partial or failed results. External links are never fetched. Office rendering, macros, OLE objects and dynamic fields are not a complete supported rendering path. Binary printer-settings parts in otherwise ordinary PPTX files also currently produce partial coverage; recognized slide/notes/image findings are retained. Inspect the reported coverage limitations rather than assuming every visible Office element was rendered.

## Installation and configuration

Install the shared `ocr/client` package in the server and source-agent environments. The Windows connector includes this lightweight client, but each endpoint still needs its own separately provisioned local OCR runtime and models. `scripts/setup-ocr.ps1 -RuntimePath PATH` validates existing Python 3.11 assets and writes `.local/ocr.json` and `%LOCALAPPDATA%/Azee-DLP/ocr.json`; it downloads nothing. Preserve the referenced runtime directory.

The reviewed runtime uses EasyOCR 1.7.2, PyTorch 2.9.1 CPU, torchvision 0.24.1, Pillow 13.0.0 and pypdfium2 5.14.0. The worker verifies the CRAFT detector and English generation 2 recognizer against pinned local SHA-256 hashes. See [offline deployment](OCR-DEPLOYMENT.md#easyocr-engine-migration).

Restart the server after provisioning. Classification → Settings → **EasyOCR** enables/disables server OCR and configures incomplete-inspection handling. Endpoint settings remain independent. Disabling OCR does not silently allow image content. Native-only documents can still be extracted without loading the OCR model. `scripts/start-ocr.ps1` performs a local smoke inspection.

| Setting | Default / meaning |
| --- | --- |
| AZEE_OCR_ENABLED | false; enable local runtime |
| AZEE_OCR_PYTHON / WORKER / MODELS | Absolute reviewed runtime, worker and model paths |
| AZEE_OCR_TIMEOUT_SECONDS | 120 seconds; maximum 600 including startup |
| AZEE_OCR_MAX_PAGES / MAX_FRAMES | 200 each; maximum 1000 |
| AZEE_OCR_MAX_PIXELS | 12 million per image |
| AZEE_OCR_MAX_TOTAL_PIXELS | 120 million per request |
| AZEE_OCR_MAX_FILE_BYTES | 16 MiB worker ceiling; gateway may impose a smaller upload limit |
| AZEE_OCR_CPU_THREADS | Controlled inference threads |
| AZEE_OCR_DEVICE | cpu |
| AZEE_OCR_PROFILE | english |

All settings use the `AZEE_OCR_` prefix. Environment values override JSON configuration. Raising a page limit alone does not raise time or cumulative pixel limits.

Additional language profiles live at `MODELS/profiles/NAME.json`, with keys `detection_name`, `detection_dir`, `recognition_name`, `recognition_dir`. `NAME-hashes.json` must cover all selected model files and the orientation model, using the existing hash-manifest format. Provision assets manually after review. GPU and additional languages are configurable but have not been accuracy/performance validated here.

## Decisions and dashboard

Results distinguish **scanned with findings**, **scanned with no findings**, **partial**, and **failed**. Reports include inspected/total pages, frames and images, failure codes, sources, confidence and bounding boxes. Incidents and discovery use the existing dashboard, with masked values, classification/rule identifiers and applied policy decisions. Raw OCR segments are transient and excluded from persisted extraction metadata. The existing encrypted agent retry spool may retain extracted event text until delivery.

Incomplete inspection blocks by default, with risk floors of 75 for partial and 100 for failed. An administrator can allow a risk-limited warning exception; a participating gateway transfer still requires explicit acknowledgment and records an audit event. Existing matched block/warn policies cannot be bypassed through this exception. Controlled copies use the existing warning acknowledgment and write the exact inspected snapshot bytes. Watchers cannot block transfers already performed outside the controlled path.

## Safeguards and limitations

Signature/extension checks, bounded ZIP/XML parsing, decoded-pixel limits, page/frame limits, deadlines and response/text limits protect decomposition. One shared initialized OCR worker is reused per client process; concurrent overload is rejected. Timeouts/crashes terminate it and a later request starts fresh. A sampled RSS watchdog terminates excessive memory use; this is not an OS hard memory limit or adversarial sandbox. Worker environment values are allowlisted, model hashes are checked, temporary cache files are cleaned up and normal model networking is blocked. Production deployment should add operating-system network/process restrictions.

Recognition confidence does not prove that all text was found. Handwriting, occlusion, complex layout, tiny text and unsupported languages can be missed. Low-confidence recognition and unsupported structures are reported conservatively. Bounds are coordinates of the relevant extracted/rendered image, not necessarily the original document coordinate system. Large documents exceeding configured budgets are partial rather than silently clean.

For troubleshooting, first inspect status and failure codes, then confirm runtime paths, package versions, model hashes and budgets. Do not resolve incomplete scans by disabling failure handling. No raw sensitive sample is needed in logs.

Validation evidence and reproducible synthetic fixtures are in `investigations/paddleocr/universal-document-extraction/`. Synthetic results are engineering checks, not production recall certification.

