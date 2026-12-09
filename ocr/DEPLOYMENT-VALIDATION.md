# Offline OCR package validation — 2026-10-25

Package directory: `.local/releases/ocr-2026.10.25`.
Reviewed footprint: 14,067 files, 760,666,054 bytes (about 725.4 MiB), before manifest.
Python 3.11.9 base interpreter, reviewed PaddleOCR 3.7.0 / PaddlePaddle CPU 3.3.0 / PaddleX 3.7.2, local English models, Pillow and PDFium are copied; virtualenv launchers are not used in the artifact. Models and all packaged files have SHA-256 checksums. Folder is uncompressed and no signed installer is claimed.

Actual packaged Python initialized all three local models and recognized the synthetic readiness string successfully. Explicit backend check of reviewed source runtime passed in 9.6 seconds. No raw OCR text is returned or audited by the readiness endpoint.

Real deployment verification used `ocr/verify_deployment.py` against existing synthetic `investigations/paddleocr/universal-document-extraction/integration/` fixtures. All ten positive documents retained the synthetic payment-card candidate:

| Fixture | Result | Seconds |
|---|---|---:|
| PNG (cold start) | inspected | 19.515 |
| JPEG | inspected | 1.346 |
| BMP | inspected | 1.335 |
| WebP | inspected | 1.489 |
| Scanned PDF | inspected, 1/1 pages | 4.179 |
| Mixed PDF, sensitive page 3 | inspected, 3/3 pages | 4.302 |
| DOCX embedded images | inspected, 2/2 images | 1.355 |
| PPTX embedded image | partial, explicit unsupported Office part | 1.237 |
| GIF, sensitive later frame | inspected, 2/2 frames | 1.907 |
| TIFF, sensitive later frame | inspected, 2/2 frames | 2.014 |
| Corrupted PDF | failed, content_unscannable | 0.032 |

This verifies the packaged interpreter after relocation to a different directory on the current Windows host. It does not establish clean-machine compatibility, recognition accuracy on arbitrary customer documents, GPU performance or multilingual accuracy. Detection/policy regression remains separately covered by the existing integration suites. No new interception channel is added.

Focused checks: six readiness backend/API tests passed; 35 OCR-runtime tests passed before adding three package integrity tests, which also passed. Combined readiness/client/package/hash/version tests: 23 passed. Tests reject missing paths, bad hashes, escaping model paths, wrong package version, corrupt responses, timeouts, package tampering and unexpected files. Runtime warnings concern PDF/image resource tests and ccache availability, not a requirement to download ccache.

Operational limits: model self-test is explicit rather than run on every render; timeout and sampled 1.5GiB worker memory limit apply. No OS hard sandbox or trusted-code signing is provided. Distribute manifest hashes separately through a trusted channel and perform actual target-host acceptance before rollout.
