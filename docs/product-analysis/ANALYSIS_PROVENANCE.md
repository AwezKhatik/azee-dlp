# Analysis provenance

Snapshot date: 2026-11-01. Application is untracked under parent toolkit revision `b0b485abff802b79d238dd24a9fa4abd0713d3ee`; parent revision does not identify application contents.

The authoritative content snapshot is [SOURCE_SHA256_MANIFEST.jsonl](SOURCE_SHA256_MANIFEST.jsonl), **122 files**, manifest SHA-256 **dec76808b5fcbb174109ae87b017549ad1d1325a2c3b4b290cf0e3f8a1d376ef**. Each line is compact key-sorted JSON with path, byte count and SHA-256; lines sorted by relative path, UTF-8 with LF and final newline. Rehash individual files before relying on line references after source changes.

Scope: backend, agent, OCR, frontend and scripts files with extensions py/toml/json/txt/ts/tsx/css/html/yaml/yml/ps1/cmd/sh/sql plus root Dockerfile and compose.yaml. Excludes directory components `.venv`, `node_modules`, `dist`, `outputs`, `__pycache__`, `.pytest_cache`, `.local`, `build`; excludes document-results.json and synthetic-results.json. Docs, environment files, runtime credentials/state, outputs, dependencies, binary releases and historical MyDLP evidence are not fingerprinted. This is a deterministic source selection, not a hash of every workspace byte.

[VALIDATION_ENVIRONMENT.json](VALIDATION_ENVIRONMENT.json) records Python/platform and selected installed dependency versions (not secrets/environment variables). Python 3.13.9, Windows 11, pytest 9.1.1, FastAPI 0.146.0, Starlette 1.9.0, SQLAlchemy 2.0.55. Installed versions are evidence, not assertions that every pinned lockfile was satisfied.

## Commands and results

From project root with `PYTHONPATH=backend;agent/src;ocr/client`, existing `.venv/Scripts/python.exe`:

1. `-m pytest backend/tests agent/tests ocr/tests -q -p no:cacheprovider`: **409 passed, 2 failed, 20 skipped**, 95.00s. OCR health failures detailed in defect register.
2. `-m pytest backend/tests/test_ocr_health.py -q -p no:cacheprovider`: **11 passed**, 2.19s.
3. Combined suite repeated with process-local `AZEE_OCR_STARTUP_CHECK=false`; result appended below.

Synthetic probes imported source against in-memory SQLite only: empty overview; one Corporate Confidential incident; requested block/observed event; reported blocked event. No persistent production database accessed. Thread probe held OCR module lock then released it; confirmed blocked startup and resumed probe. Tests use temporary fixtures and test servers. No production changes, package installations or native interception were authorized/performed. Test commands may create transient test bytecode/temp artifacts; analysis output files are intentional writes.

## Follow-up validation

Combined suite with **process-local** `AZEE_OCR_STARTUP_CHECK=false`: **411 passed, 20 skipped, 2 warnings in 111.70s**. The two explicit startup tests still opt in via monkeypatch. This removes automatic host-configured startup work; it does not establish that the default full-suite run is reliable or that installed OCR models are ready. The original two failures remain a test-isolation release gate. See [verified defect register](VERIFIED_P0_DEFECT_REGISTER.md) for reproduced metrics, lock contention and enforcement attribution, and [provenance](ANALYSIS_PROVENANCE.md) for source SHA-256 snapshot and environment.

A subsequent default-configuration combined rerun was requested and executed; see final result below. Synthetic lock contention remains mechanism evidence and does not alone identify the original lock holder.


### Default-configuration reproduction completed

Repeated original combined command with `AZEE_OCR_STARTUP_CHECK` absent: **409 passed, 2 failed, 20 skipped, 2 warnings in 106.59s**. Same failures reproduced: `backend/tests/test_ocr_health.py:44 test_admin_endpoint_audits_code_only` receives409 instead of200; `:63 test_startup_check_is_nonblocking_once_and_caches` probe entry wait returnsFalse after1s. Thus these are repeatable in this host/default suite, while startup-disabled control passes411. The observed409 establishes that module lock was held. A candidate earlier starter is `backend/tests/test_agent_gateway.py:10` entering application lifespan; exact holding thread was not instrumented, so that causal attribution remains unverified. No default source fix was made. Rehashed all122 manifest entries after execution: **0 changed**.
