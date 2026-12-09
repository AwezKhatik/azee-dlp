# Contributing

Keep contributions focused, reproducible and honest about enforcement coverage.
Use the setup steps in [README](README.md), then create a branch for your change.

## Requirements

- Submit only code, documentation and assets you are entitled to contribute.
- Preserve copyright and license notices; document third-party source or assets.
- Contributions to this project are made under its GPL-3.0-or-later license.
- Do not commit `.env`, credentials, databases, personal paths, incident exports,
  generated binaries, personalized enrollment packages, virtual environments or
  dependency directories.
- Use synthetic fixtures. Do not run monitoring against unapproved folders or
  connect tests to production accounts.
- Do not describe detection, simulation or post-event observation as prevention.

## Checks

```powershell
$env:PYTHONPATH = "$PWD\backend;$PWD\agent\src;$PWD\ocr\client"
.\.venv\Scripts\python.exe -m pytest backend\tests agent\tests -q
Push-Location frontend
npm test
npm run build
Pop-Location
.\.venv\Scripts\python.exe scripts\prepare_github.py --check
```

Native Windows, OCR runtime and integration tests need their documented prerequisites.
Report failures and skips in the pull request; do not remove tests to obtain a green
result. The GitHub workflow covers a named portable subset and the frontend. It does
not replace the full endpoint, OCR, tenant or fleet release gates.

## Pull requests

Explain the problem, changed behavior, tests performed and remaining limitations.
For enforcement changes include both an allowed path and a blocked path, outage
behavior, incomplete inspection, and bypass considerations. Never claim a capability
is verified solely because its mock-based unit tests pass.
