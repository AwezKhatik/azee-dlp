# Redesign validation — 2026-11-04

## Automated results

- Combined backend, agent and OCR suite: **558 passed, 20 skipped**, no failures.
- Final focused redesign tests: **5 passed**, including the subsequently added
  simulation-only Unicode sample-offset regression.
- Frontend: **80 passed** across 16 files.
- TypeScript and Vite production build: passed.
- No lint command is defined in frontend/package.json; no separate lint result is claimed.

The backend regressions cover creation authorization, duplicate and stale-revision
rejection, normalized names, built-in metadata immutability, custom UUID persistence,
linked-policy versions, preservation of existing references, restart persistence,
disabled-category creation rejection, analyst file simulation, destination context,
malformed context rejection, failed-binary incomplete/block handling, and absence
of retained Event/Incident/UploadObject records. Audit entries contain status only.

Simulation-only offsets were tested against normalized Unicode source text with
nearby exclusions, plus a check that ordinary operational results do not emit them.
The frontend rendering test checks code-point offsets, merged overlaps and invalid
offset rejection. Existing matching, policy, agent and extraction tests remain in
the combined suite. OCR runtime-only skips retain their previously documented
environment requirements; this redesign does not claim a new OCR accuracy benchmark.

## Live UI observations

Authenticated localhost checks observed:

- Six navigation sections and genuine catalog counts (88 shared definitions and
  eight category dictionaries in this deployment before custom data creation).
- Endpoint reports exclude the demo record and explicitly show revoked/offline state.
- Dictionary creation draft, entry input, duplicate removal, test options and one
  qualifying synthetic keyword simulation; the draft was not saved to live data.
- Classifier wizard positive and negative examples both passed; Continue was disabled
  before validation. Review displayed the configuration and Save action. The draft
  was canceled; stable creation/policy propagation were exercised in isolated tests.
- Unified ad-hoc pattern simulation returned one masked finding, matching checks,
  completeness, decision and a highlighted synthetic PROJ-123 sample.
- EDM and document registration, label configuration and OCR settings use their
  original components/APIs. Empty data remains empty; no mock records were inserted.

Overview and Dictionary Manager were checked at 1440, 1280, 1024, 768 and 375 pixels.
Test & Validate initially exposed overflow at 768/375; its grid minimum sizing and
table wrapper were corrected. Rechecks showed no page overflow at those widths,
with horizontal table/tab scrolling confined to their containers. Viewport overrides
are temporary and restored after validation.

## Review and limits

Independent review found and verified fixes for disabled dictionaries remaining
available for new imports, and whitespace defeating duplicate-name checks. No
critical RBAC, content-retention or linked-classifier reference defect was found
in the inspected paths. This does not certify every possible document/application.

Existing warnings remain: synthetic JWT short-key fixture and Starlette TestClient
deprecation. Configuration health is not substituted for a completed OCR readiness
check. Vendor label authenticity, offline EDM, semantic enforcement models and
universal native interception remain outside this redesign.

Local combined test log: `.local/classification-redesign-tests.log`.
