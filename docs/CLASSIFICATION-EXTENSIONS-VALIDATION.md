# Validation — 2026-11-04

This records the implemented extension batch, not acceptance of every enterprise
capability in the requested roadmap.

| Check | Observed result |
|---|---|
| Combined agent/backend/OCR suite | 553 passed, 20 skipped; no failures |
| Final focused labels/catalog/buffer tests, including newly added real filesystem test | 13 passed |
| Actual installed OCR runtime: document decomposition | 16 passed |
| Actual installed OCR runtime: worker image/region safeguards | 5 passed |
| Dashboard unit tests | 64 passed |
| Dashboard TypeScript/Vite production build | Passed |
| Windows agent and device service packaging | Both builds passed |
| Packaged agent command smoke tests | labels --help and inspect-buffer --help passed |
| Enrollment bundle | 8 entries; ZIP CRC valid; service digest validated; generated PowerShell parsed without executing |
| Live local dashboard | Classification → Labels & tagging loaded after authenticated reload; catalog empty state, form and metadata inspection controls present |
| Local dashboard / LAN gateway startup | Both application startup logs report success |

The native filesystem test writes and reads encrypted classification metadata on
a synthetic temporary authorized file on this Windows machine, checks that its
main bytes stay unchanged, and cleans up with the temporary directory. This does
not validate another user's endpoint deployment.

The combined server environment skips image tests requiring the OCR runtime's
Pillow/numpy. Those document and image-worker tests were separately executed in
the installed OCR Python runtime. One remaining environment-dependent skipped
check is not a claim of universal platform support.

Existing warnings: FastAPI/Starlette TestClient deprecation and a short HMAC key in
a synthetic JWT test fixture. The worker pixel-limit test deliberately triggers
a Pillow decompression-bomb warning before rejecting the oversized image.

OCR decomposition uses a deterministic recognizer, so these results do not
measure new OCR recall, false-positive rate, memory or throughput. No new
production semantic model was trained, no customer dataset was exported to an
endpoint, and no vendor credentials or machine device restrictions were changed.

Detailed local logs:

- `.local/classification-expansion-tests-final.log`
- `.local/classification-ocr-runtime-tests.log`
- `.local/classification-extension-build.log`
- `.local/classification-bundle-validation.log`
- `.local/classification-server-error.log`
- `.local/classification-lan-error.log`
- `.local/classification-labels-verified.png`

The new agent is `.local/releases/Azee-DLP-Agent.exe`; the enrollment route adds
its normal expiring token to authorized dashboard downloads. Existing endpoint
installations must be updated to obtain these CLI and routing additions. No
existing enrollment credentials were reset by this work.

Remaining scope and installation commands are documented in
[Classification extensions](CLASSIFICATION-EXTENSIONS.md).
