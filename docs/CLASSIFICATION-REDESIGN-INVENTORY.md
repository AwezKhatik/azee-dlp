# Classification redesign: source inventory and behavior contract

Inspection date: 2026-11-04. This is the pre-redesign source inventory. Observations
below are source-backed; a screen loading does not establish endpoint coverage.
No runtime customer data or credentials were collected for this inventory.

## Product and architecture

**Observed:** `docs/ARCHITECTURE.md` identifies Azee-DLP as an original
GPL-3.0-or-later implementation informed by MyDLP architecture, not a
binary-compatible fork. The redesign must not imply inherited vendor features.
`docs/MYDLP-ANALYSIS.md` documents the separately pinned MyDLP source assessment.

The React/TypeScript dashboard uses the same-origin FastAPI API. SQLAlchemy stores
versioned policy, EDM and protected-document entities plus general `Config`
records. Authentication has administrator, analyst and viewer roles. The endpoint
agent monitors authorized roots and submits authenticated content/events; managed
copy and the upload gateway enforce decisions on their supported paths. Filesystem
watching and discovery are observations, not general transfer interception.

Evidence: `frontend/src/App.tsx`, `frontend/src/api.ts`,
`backend/azee/main.py`, `backend/azee/db.py`, `backend/azee/services.py`,
`backend/azee/detection.py`, `agent/src/azee_agent/core.py`.

## Existing versus proposed navigation

| Existing destination | New section | Retained behavior |
|---|---|---|
| Capabilities | Overview | Coverage inventory plus actual configuration/health data |
| Rules & dictionaries / shared library | Sensitive Data Types | Built-in detector catalog, shared definitions, context and validators |
| Pattern & dictionary tools | Sensitive Data Types / Test & Validate | Existing pattern tools and server-based tests |
| Exact data matching | Protected Data → Exact Data Matching | CSV import, schema, revisions, metadata and policy links |
| Document fingerprints | Protected Data → Document Fingerprinting | Registration, whole-file/text references, exclusions |
| Labels & tagging | Labels & Tagging | Catalog, mappings, metadata inspection, endpoint commands |
| Test classification | Test & Validate | Existing policy simulation; distinguish it from endpoint enforcement |
| Image & document OCR | Settings | Server switch, readiness, incomplete-scan policy and warning override risk |
| ML evaluation | Settings → Experimental | Existing local evaluation only; never imply deployment |
| Fingerprint retention | Settings, with contextual link from Protected Data | Existing preview/apply safeguards |

Legacy page aliases must resolve into the new sections, not create duplicate
management screens. Evidence: `frontend/src/classificationHub.ts` and
`ClassificationHub` in `frontend/src/App.tsx`.

## Components and mechanisms to reuse

| Area | Existing source | Observed capability and boundary |
|---|---|---|
| Shared library | `ClassificationLibrary`, `RegexDictionaries` in App; `classificationLibrary.ts`; `classification_library.py` and its `managed_library` | Curated stable categories/definition IDs; administrator edits; source-linked policy updates |
| Detection | `detection.py`, `patterns.py`, `schemas.py` | RE2 custom patterns; keywords; contexts, direction/exclusions; minimum qualifying matches; Luhn/SSN/IPv4 validators |
| EDM | `EDMDatasets`, `EDMPolicyRules`; `edm.py`, `edm_datasets.py`; `EDMDataset`/revision models | Keyed HMAC values, record-aware field combinations and bounded proximity; central matching, no offline endpoint index |
| Document fingerprints | `ProtectedDocuments`; `protected_documents.py`, `idm.py`, `idm_controls.py`; protected-document/revision models | Whole-file SHA-256 and keyed Winnowing extracted-text passages; boilerplate and reference-retention controls; no semantic paraphrase/CAD geometry engine |
| OCR | `ClassificationOCR`; `ocr_health.py`; `ocr/documents.py`, `ocr/worker.py`, `ocr/client/azee_ocr` | PaddleOCR extraction and bounded supported images/PDF/Office/multipage content; failures and partial coverage explicit; server readiness does not prove another endpoint is ready |
| ML | `MLEvaluation`; `ml_evaluation.py` | Local multinomial Naive Bayes comparison, nonpersistent evaluation output, no production enforcement model |
| Labels | `ClassificationLabels.tsx`; `labeling.py`, `label_metadata.py`; agent `file_labels.py` | Versioned label mappings, unverified embedded claims, opt-in content-bound ADS/xattrs and explicit/manual inheritance; no authenticated MIP SDK or arbitrary save hooks |
| Testing | `DetectionTesting`, PolicyEditor test tab; `/policies/test` | Same existing policy preparation, datasets, fingerprints and engine; simulation does not generate an actual endpoint transfer |
| Coverage | `endpoint_health.py`; agent `core.py`, `file_identification.py` | Reported endpoint capabilities and health, content-first supported routing; no universal process/I/O hook or trustworthy original-process attribution |

## Exact library and dictionary constraints before this redesign

**Observed:** GET `/api/classification-library` returns `version`,
`library_revision`, `categories`; each category has stable `id`, name,
description, keywords and definitions. Definitions include source revision and
linked-policy count. Existing mutation APIs are PUT existing definition and
category IDs; unknown IDs are rejected. There is no create/delete classifier or
standalone dictionary API and no dedicated library test endpoint in this snapshot.

Definition edits use an optimistic global library revision and propagate
`source_definition_id` references into new policy versions. A stale write returns
409, and the UI must preserve the draft and explain refresh/retry. Category keyword
edits change future imports; old policy keyword copies intentionally stay unchanged.

`ClassificationDefinition` supports name (80), description (2000), RE2 pattern
(256), context terms/exclusions (20 each, 80 characters each), distance 0–1000,
any/all context, before/after/both direction, validator none/luhn/ssn/ipv4 and
minimum matches 1–100. The category keyword endpoint supports up to 100 nonblank
entries of 256 characters. It does not store standalone dictionary name,
description, enabled state, case sensitivity, entry types, or matching configuration.

Policy keywords support case-insensitive substring or whole-term matching and
nearby exclusions; regex definitions support context combinations. A Dictionary
Manager cannot safely pretend all these are saved dictionary-level settings.
Either add a tested backward-compatible schema/API or explain which test settings
belong to policy use. Bulk paste/export/search can be implemented in the frontend
without a second matching engine; testing must call server policy simulation.

**Inference:** The classifier wizard can reuse pattern definitions with a small
additive create contract. EDM, document, label and keyword resources are already
reusable but do not share a generic classifier entity; preserve their own IDs and
engines instead of silently creating policies as classifiers. New combinations
would require an explicit versioned classifier abstraction and compatibility tests.

## Live Overview data contracts and permission requirements

All paths below have `/api` prefix. Standard list responses use `{items,total}`.
UI must distinguish zero from unavailable/error/loading; do not convert request
errors into zero counts or claim a detector is active merely because it exists.

| Endpoint | Access | Usable shape and interpretation |
|---|---|---|
| GET `/detectors` | Authenticated | `{items: DETECTORS}`; built-in detector catalog, not active policy usage |
| GET `/classification-library` | Authenticated | Categories and definitions, library revision and linked-policy counts; enumerate actual configuration |
| GET `/policies` | Authenticated | `{items,total}`; enabled policies and conditions/custom-pattern references can identify configured usage |
| GET `/edm-datasets` | Authenticated | `{items,total}`; metadata, enabled state, version, protected-field metadata; never expose source values/hash index |
| GET `/protected-documents` | Authenticated | `{items,total}`; registered-reference metadata and fingerprint coverage; original document content not a dashboard metric |
| GET `/classification-labels` | Administrator | `{items,total}`; label catalog; show restricted access for other roles, not zero labels |
| GET `/ocr/status` | Authenticated | `enabled,configured,status,engine,formats,inspection_failure_mode,inspection_failure_max_risk`; configuration only |
| GET `/ocr/health-check` | Administrator | Latest result with `ready,code,state` as available; no forced expensive readiness test on each render |
| POST `/ocr/health-check` | Administrator | Start existing bounded self-test on explicit action; display running/error outcomes |
| GET `/endpoints` | Authenticated | `{items,total}`; `id,name,status,last_seen,capabilities,policy_version,is_demo`; separate sample endpoints and reported/online counts |
| GET `/endpoints/{id}/health` | Authenticated | `endpoint_id,overall,checks,evaluated_at,attribution:'endpoint-reported'`; checks include agent, OCR, service, policy sync, last inspection |
| GET `/audit?limit=200` | Administrator | `{items,total}` with `created_at,actor,action,resource,hash`; filter classification-related actions and label the bounded recent window |
| GET `/idm-controls` | Authenticated | Version and exclusion metadata; preserve existing authorizations on mutations/retention |
| GET `/health` | Public health contract | Server health only; never imply all endpoints/classifiers are operational |

Recent changes should derive from audit actions such as `classification.*`,
`classification_label.*`, `edm_dataset.*`, `protected_document.*`, `ocr.*` and
IDM control events. A bounded audit response is not exhaustive history.
`services.endpoint_view` defines online as heartbeat age under 180 seconds;
`endpoint_health.py` describes OCR as configured/reported, never certified coverage.

## Behavior and acceptance criteria for the builder

- Six main navigation buttons; horizontally scrollable rather than wrapped into
  ambiguous rows on small screens. Preserve visible focus and clear current item.
- Overview values identify what is counted (catalog versus configured in enabled
  policies), expose API failures and avoid hardcoded health percentages.
- Sensitive Data Types provides category/search/method views without duplicating
  rules. Built-in IDs, definition IDs and policy references stay stable.
- Dictionary workflow validates blank/oversized/duplicate entries, retains failed
  drafts, previews genuine engine results and saves through an authorized API.
  Unsupported options are explanatory text, not enabled fake controls.
- Wizard validates each step, tests positive and negative content with existing
  server evaluation, reviews inspection limitations and uses reusable resource IDs.
- Protected Data keeps EDM and fingerprint controls distinct, preserving CSV/file
  upload behavior, versions, optimistic locks and retention/exclusion safeguards.
- Labels show mappings as claims, never authenticated vendor evidence. Local tags
  and inheritance commands explain opt-in roots and content invalidation.
- Test & Validate states simulation versus enforcement, shows redacted findings,
  detection checks and inspection completeness. File/OCR testing must not claim a
  text-only simulation inspected an uploaded image.
- Settings separates runtime/incomplete-inspection controls from detection
  definitions; ML remains Experimental / Evaluation Only.
- Administrator-only catalog/audit mutations and analyst simulation/evidence
  boundaries remain enforced by the backend, not merely hidden in the UI.
- Regression checks cover source-linked policy version updates, stale revisions,
  unauthorized writes, saved data compatibility and legacy navigation aliases.

## Unknowns requiring runtime validation

This read-only source inventory does not establish actual endpoint OCR readiness,
recognition recall, unseen ML accuracy, another machine's filesystem-tag support,
or real-world transfer prevention. Those require their existing controlled tests
and physical deployment validation. No independent vendor-interface research is
required to reorganize these source-backed behaviors.
