# Local EasyOCR document worker

This worker shares the existing local EasyOCR models across requests and uses pypdfium2, Pillow and bounded OOXML decomposition for document inspection. The lightweight `azee-ocr` client is installed into server and agent environments; heavy inference dependencies remain in a separate reviewed Python 3.11 runtime.

See [configuration, formats, security boundaries and troubleshooting](../docs/OCR.md). The public client contract is `extract_document(data, filename, ocr_enabled=True)`. Its transient report contains normalized text, segments with offsets/source/confidence/bounding boxes, coverage counts and explicit failures. `report_for_event` strips recognized segment text before persistence. Legacy `extract_image` raises on incomplete inspection.

Tests: run `python -m pytest ocr/tests` from the project root using a runtime with the required test dependencies. Recognition benchmarks require the provisioned local models; mocked tests alone do not verify OCR accuracy. No Tesseract or cloud OCR is introduced.

## Offline Windows deployment package

`scripts/package-ocr-runtime.ps1 -RuntimePath PATH` snapshots the reviewed Python 3.11 interpreter, standard library, OCR dependencies, worker and model files into a new versioned directory. It copies the base interpreter instead of a machine-bound virtualenv launcher. No endpoint enrollment, application database, user configuration or input files are included. Every file is covered by SHA-256 in `manifest.json`; preserve the manifest hash through a trusted distribution channel. Checksums alone do not authenticate a malicious replacement manifest. Review the output footprint and included dependency licenses before distribution; the folder is deliberately uncompressed for inspectability.

Verify a relocated folder with the trusted application's Python: `python scripts/verify-ocr-package.py PACKAGE`. Then use `scripts/setup-ocr.ps1 -RuntimePath PACKAGE`; integrity and runtime/model checks run before saving configuration. The existing local toggle and resource settings are preserved. Paths in configuration are specific to the installation; do not move the folder afterward without rerunning setup. No dependency downloads occur.

Settings offers an explicit administrator **Check OCR readiness** operation. It runs an isolated model-initialization and synthetic-recognition self-test, with timeout and sampled memory watchdog, returns status only and audits the result code. Missing files, bad model hashes, mismatched versions and failures cannot report ready. It does not change policy or OCR enablement. Readiness is separate from complete coverage of any submitted document. A check can temporarily consume roughly one worker's CPU/memory alongside active inspections.

This is an offline Windows x64 deployment artifact, not a signed installer or service sandbox. Local relocation tests do not prove operation on every Windows host; perform a clean-machine acceptance run, verify VC runtime/OS compatibility and restrict filesystem/network/process permissions before broad rollout.
