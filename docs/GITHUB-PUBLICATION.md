# GitHub publication checklist

## Intended release

Publish this as an **experimental developer preview**, not a production-ready
enterprise DLP release. Source publication does not certify Windows enforcement,
Microsoft 365 integration or 20,000–50,000 endpoint capacity.

The root README describes implemented behavior and limitations. `SECURITY.md`,
`CONTRIBUTING.md`, a pull-request template and GitHub Actions checks are included.
The Actions workflow is newly prepared; a successful GitHub run is not yet claimed.

## Source preparation

```powershell
.\.venv\Scripts\python.exe scripts\prepare_github.py --check
.\.venv\Scripts\python.exe scripts\prepare_github.py --name azee-dlp-public-source
```

The second command creates a source-only directory, ZIP and SHA-256 manifest in
`outputs/`. Existing snapshots are never overwritten. Only allowlisted source,
documentation, tests, configuration examples and notices are copied.

Excluded: `.env`, `.local`, databases, encrypted evidence, credentials, private
keys, personalized installers, executables, archives, virtual environments,
`node_modules`, build output, logs, caches and local agent instructions. The
parent workspace's Git metadata and unrelated tools are not copied.

The pattern scan detects several known credential formats and complete PEM
private keys. It cannot prove that every possible secret has been found. Run
your preferred dedicated secret scanner and enable GitHub secret scanning/push
protection where available before publishing. The existing test fixtures include
deliberately invalid private-key header strings; those are not complete keys.

## License and provenance

`LICENSE`, `NOTICE` and `LICENSES/` are preserved. Do not strip authorship or
third-party notices, make an unsupported claim of independent authorship, or
change licensing merely to obscure origin. Historical reference research is
retained in `docs/MYDLP-ANALYSIS.md`.

The original project notice describes the runtime as an original implementation.
That notice is a project statement, not an independent legal opinion or proof
that no code was ever reused. Source comparison against available reference
trees can identify exact text matches but cannot establish independent creation.

Do not publish the parent workspace or reference repositories as this project.
Do not copy their `.git` histories into a standalone Azee-DLP repository.

## Validation and release gates

- Run the source-hygiene check and export tests.
- Run frontend tests and build.
- Run the complete backend/agent suite in a provisioned environment; report
  failures/skips rather than hiding them.
- Validate Windows service, physical-device control, packaged connector and OCR
  separately on a clean test endpoint.
- Configure and validate the Microsoft 365 connector with scoped tenant access.
- Run fleet staging before making capacity claims.

The last full-suite record remains 581 passed, 23 failed, 5 skipped; see
`docs/CHANNEL-ADAPTERS.md`. The CI portable subset intentionally does not pretend
to replace the full suite. No installers, models or runtime data are included
in the initial source snapshot.

## Repository setup before pushing

Choose the GitHub owner, repository name and visibility. Initialize Git only in
the prepared source directory, inspect staged files, then commit and push to the
selected repository. Do not run `git add .` from the parent workspace.

After publication, enable private vulnerability reporting, branch protections,
review requirements and supported secret-scanning features. No GitHub repository
has been created or pushed by this preparation step.
