# Azee-DLP

An open-source data loss prevention platform for sensitive-data discovery,
policy evaluation, incident investigation and protected transfer workflows.

**Status: experimental developer preview.** Detection and managed enforcement
are implemented. Universal endpoint interception and large-fleet capacity are
not verified. Do not deploy it as your sole data-loss control.

## Capabilities

| Area | Implemented coverage |
|---|---|
| Detection | Personal data and secret patterns, payment-card validation, keywords, custom RE2 patterns and context rules |
| Data matching | Structured CSV exact-data matching and registered-document passage matching, within documented limits |
| Document inspection | Native text extraction and optional local OCR for supported documents and images |
| Policies | Priorities, conditions, exceptions, audit/enforce modes, testing, versions and rollback |
| Investigations | Incidents, encrypted evidence, analyst notes, audit history and reporting |
| Endpoints | Explicit-folder discovery/observation, enrollment, heartbeat, policy sync and controlled-copy blocking |
| Device control | Optional Windows USB/WPD write restrictions through a separate administrator-installed service |
| Protected workflows | Managed upload forwarding, MIME mail filtering, explicit text clipboard and print commands |
| Cloud discovery | Read-only selected-folder Microsoft 365 scanning; tenant setup and validation required |

Protection depends on the inspection point. A protected-copy command does not
intercept Windows Explorer copies. The upload form does not intercept other
websites. Mail filtering requires an MTA integration. Clipboard/print commands
do not control other applications. See [channel coverage](docs/CHANNEL-ADAPTERS.md).

## Quick start on Windows

Requirements: Python 3.11+, Node.js 22.12+ or 24, npm and PowerShell.
From the project root:

```powershell
.\scripts\setup.ps1
.\scripts\start.ps1
```

Open **http://127.0.0.1:8765**. The default local setup uses SQLite and listens
on loopback. Username is `admin`; first startup generates its password in
`.local/admin-password.txt` unless explicitly configured. Keep that file private.

Setup installs dependencies and builds the dashboard. It does not start endpoint
monitoring or install the device-control service. Configure monitoring roots
explicitly when enrolling an authorized test endpoint.

Optional deployment settings are documented in [.env.example](.env.example).
Never commit a populated `.env` file. Docker/PostgreSQL and trusted HTTPS setup
are described in [Deployment](docs/DEPLOYMENT.md); container/fleet validation
must be performed in your own staging environment.

## Architecture

- React/TypeScript dashboard with a FastAPI management and inspection API.
- SQLAlchemy persistence: SQLite for local development; PostgreSQL for deployment.
- Python Windows connector for explicitly scoped observation and managed actions.
- Separate optional Windows service for fixed device-wide USB/WPD restrictions.
- Local document/OCR inspection, deterministic policy decisions and encrypted evidence.

See [Architecture](docs/ARCHITECTURE.md) and [System design](docs/SYSTEM-DESIGN.md).

## Development

```powershell
$env:PYTHONPATH = "$PWD\backend;$PWD\agent\src;$PWD\ocr\client"
.\.venv\Scripts\python.exe -m pytest backend\tests agent\tests -q
Push-Location frontend
npm test
npm run build
Pop-Location
```

Tests that exercise Windows permissions, OCR runtimes, packaged executables or
external systems require the corresponding prerequisites. The GitHub workflow
checks source hygiene, a portable contract-test subset and the frontend; it is
not evidence of production or fleet readiness.

The last recorded channel-extension validation had 53 focused tests and 84
frontend tests passing. The broader backend/agent run had 581 passed, 23 failed
and 5 skipped. These are historical results, not a claim of a currently green
full suite. Details and open release gates are in
[Channel adapters](docs/CHANNEL-ADAPTERS.md).

## Documentation

- [Endpoint setup](docs/WINDOWS-AGENT.md) and [device controls](docs/DEVICE-CONTROL.md)
- [Channel adapters and limitations](docs/CHANNEL-ADAPTERS.md)
- [Exact data matching](docs/EDM.md) and [document matching](docs/IDM.md)
- [OCR setup](docs/OCR.md)
- [Deployment](docs/DEPLOYMENT.md)
- [Security policy](SECURITY.md) and [contributing](CONTRIBUTING.md)
- [Publication checklist](docs/GITHUB-PUBLICATION.md)

## License and provenance

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE), [NOTICE](NOTICE) and
[third-party notices](LICENSES/). Dependencies retain their own licenses.
Historical architecture research and its scope are documented in
[the reference assessment](docs/MYDLP-ANALYSIS.md). No affiliation or endorsement
by referenced projects is implied.

