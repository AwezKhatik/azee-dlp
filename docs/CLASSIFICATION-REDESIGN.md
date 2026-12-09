# Enterprise Classification workspace redesign

## Architecture and navigation

The existing React/TypeScript dashboard and FastAPI/SQLAlchemy application remain
in place. Classification definitions use the existing `classification_library`
Config record; policies keep stable `source_definition_id` references and materialized
pattern snapshots. EDM and registered documents retain their own versioned models.
All matching still uses the existing detection engine, RE2 patterns, dictionaries,
validators, record-aware EDM, Winnowing IDM and PaddleOCR extraction.

The source inventory is [Classification redesign inventory](CLASSIFICATION-REDESIGN-INVENTORY.md).
The project describes itself as an original implementation informed by MyDLP,
rather than a binary-compatible MyDLP fork.

| Previous top-level destination | Implemented destination |
|---|---|
| Capabilities | Overview: live inventory/health plus expandable coverage inventory |
| Rules & dictionaries | Sensitive Data Types: Built-in Detectors, Custom Classifiers, Dictionaries, Patterns & Validators, Context Conditions |
| Exact data matching | Protected Data → Exact Data Matching |
| Document fingerprints | Protected Data → Document Fingerprinting |
| Labels & tagging | Labels & tagging |
| Test classification | Test & Validate |
| Image & document OCR | Settings → OCR & incomplete scans |
| ML evaluation | Settings → ML evaluation · Experimental |

Legacy internal destinations resolve to the corresponding new section and tool.
Navigation scrolls horizontally on narrow screens instead of wrapping awkwardly.
The sidebar, theme, authentication and role checks remain shared application code.

## Components

| Component | Treatment |
|---|---|
| `ClassificationHub` in App.tsx | Modified: six sections, nested method navigation, shared wizard and catalog refresh |
| `ClassificationLibrary` | Modified: built-in detector list plus reusable definitions, custom/category/validator/search filters, timestamps and linked-policy counts |
| `ClassificationOverview.tsx` | New: actual library, EDM, document, label, endpoint, OCR and audit API data |
| `DictionaryManager.tsx`, `dictionaryManagerModel.ts` | New guided manager over the extended existing library, with no separate matching engine |
| `ClassifierWizard.tsx` | New five-step reusable-definition creation using existing RE2 conditions and simulation |
| `ClassificationValidation.tsx` | New unified simulation workspace, replacing the retired standalone DetectionTesting UI |
| `SampleHighlights.tsx` | New: renders qualifying offsets supplied by the existing server matcher; no client regex engine |
| `EDMDatasets`, `ProtectedDocuments`, `IDMControls`, `ClassificationLabels`, `ClassificationOCR`, `OCRHealth`, `MLEvaluation` | Reused; moved into the relevant sections |
| `RegexDictionaries`, PolicyEditor and policy simulation | Preserved; advanced policy tools remain accessible under Patterns & Validators |

## Dictionary workflow

Create a custom dictionary with a name, description, grouping category and enabled
state. Add/remove literal entries, bulk paste or import bounded UTF-8 text. Search
entries, remove duplicates and export entries. The live summary reports unique
entry count, duplicates, limits and saved state.

Matching tests use the existing case-insensitive literal engine, whole-term/exact
literal-phrase or substring mode and nearby exclusions. The manager performs one
server simulation and shows qualifying counts, exclusion outcome, masked findings,
decision and highlighted qualifying positions in the supplied sample.

Case-sensitive matching, per-entry detector types and persisted dictionary-specific
context/threshold settings are not offered as functioning controls. Matching options
in this screen are test options; reusable classifier conditions are configured and
retested in the wizard. Existing built-in dictionary names/descriptions are read-only;
their keywords remain editable. Disabled dictionaries are excluded from new imports.

“Use in classifier” copies entries from the saved dictionary to a new wizard draft.
Only entries are copied. Dictionaries are snapshots when used this way: editing the
dictionary later does not silently replace existing classifier/policy terms.

## Classifier creation and policy separation

The wizard implements Define → Detection method → Conditions → Test → Review & Save.
It saves an independent shared definition, not a policy. Supported creation methods
are RE2 patterns and literal dictionary snapshots compiled into the same bounded
RE2 engine. Validators, minimum qualifying counts, proximity/direction, required
context combinations and exclusions use existing engine contracts.

Positive and negative server simulations must both pass for the current draft
before saving. Edits invalidate earlier results. Saved custom definitions receive
stable UUIDs, source revisions and timestamps. Later definition edits update linked
policies with new policy versions using the original propagation mechanism.

EDM, document fingerprints and labels link to their existing management workflows.
Their supported combinations remain configured in Policies. No new generic combined
classifier object or unsupported method is fabricated. Literal dictionary snapshots
share the existing 256-character pattern budget; large dictionaries may not fit and
must use supported policy keywords or a smaller classifier.

## Overview and testing

Overview shows configured sensitive definitions, custom definitions, dictionaries,
EDM datasets, protected documents and labels from genuine APIs. Configuration counts
are not presented as active endpoint enforcement. Labels/audit history require admin
access. Production endpoint records exclude demo endpoints; heartbeat and capabilities
are explicitly reports, not protection attestation. OCR configuration is distinguished
from an executed model readiness check. Request failures are Error, not zero inventory.

Test & Validate supports saved policy drafts, shared definitions, dictionaries,
ad-hoc regex/context/validators, built-in detectors, EDM field combinations and
document fingerprints. Text or a supported document/image can be submitted. File
tests reuse native extraction/OCR, metadata inspection, policy hydration and evaluation.
Simulation context includes channel, destination, user, groups, application and endpoint.

Results show masked findings, qualifying checks, source locations where available,
completeness, coverage/errors, expected-outcome validation and simulated decision.
Text highlights use server-confirmed source code-point offsets; operational event
evaluation does not emit those sample offsets. File uploads are transient: no Event,
Incident or UploadObject is created. Only a minimal status audit record is written.
Legacy write-only exact-value policies cannot be reconstructed as public drafts and
are explicitly rejected by the new tester; structured EDM remains supported.

## API and storage changes

Additive endpoints:

- `POST /api/classification-library/categories`: administrator creates a custom
  dictionary/category, with optimistic library revision, UUID and bounded metadata.
- `POST /api/classification-library/definitions`: administrator creates a reusable
  definition in an enabled category using the existing validated definition schema.
- `POST /api/classification/test-file`: analyst/admin multipart simulation with
  file, policy JSON, channel and context JSON; no operational content retention.

Existing category PUT accepts optional custom metadata; built-in metadata is immutable.
Existing definition PUT can edit newly created IDs and keeps linked-policy propagation.
Names are trimmed and duplicates rejected. Creation budgets are 100 custom dictionaries
and 200 custom classifiers. Existing entry/pattern/input limits remain enforced.
The text simulation response adds bounded qualifying sample offsets; ordinary operational
responses remain unchanged. Findings continue to mask matching values.

No SQL table or schema migration, dependency or second classifier engine was added.
New definitions/categories live in additive maps in the existing Config JSON record.
Existing built-in IDs, overrides, categories, keyword copies and policy references are
preserved. Older code ignores the extra maps; new custom objects require this version
for management. Back up runtime state before any application downgrade.

## Validation and remaining limits

Regression validation and responsive observations are recorded in
[Classification redesign validation](CLASSIFICATION-REDESIGN-VALIDATION.md).

This redesign does not implement offline EDM, production semantic ML, universal
process/I/O attribution, authenticated vendor labels or broad endpoint interception.
OCR has bounded extraction coverage; endpoint runtime health must be checked on the
actual device. Local tags remain opt-in, content-bound and unverified. Discovery is
observation, while prevention depends on supported managed paths. Capability states
remain accurate: Operational, Partially Supported, Experimental, Unavailable or Error.
