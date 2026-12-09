# Classification workflow

Classification opens on a paginated catalog with name, category, method, type,
availability, policy count and modification date. Search and category or framework
filters narrow the catalog. Details disclose patterns, conditions and coverage.
Data Library groups dictionaries, EDM, fingerprints and labels by resource type.
Test & Validate runs classification or policy simulations. Settings holds OCR,
incomplete scan controls, fingerprint tuning, diagnostics and experimental ML.

The four steps are define, configure detection, test examples, and review and
save. The workflow can use built-in detectors, existing patterns, literal terms
copied from dictionaries, EDM field combinations, protected documents and label
claims. OCR remains an extraction capability. The wizard sends both examples to
the same server evaluator used by Policies and requires a complete matching
positive and complete nonmatching negative before it enables save.

## Policy assignment

Use in DLP Policy opens a disabled audit draft with the classification conditions
preselected. The administrator reviews policy scope and action before saving.
New reusable classifications use reviewed snapshots with a source ID and
revision. This preserves the meaning of ANY or ALL across the entire snapshot.
Profile edits and enable/disable affect future assignments. Previously assigned
policies retain their copied conditions. EDM and fingerprint references retain
their existing resource revision and lifecycle behavior. Legacy shared patterns
continue to use the existing linked-definition versioning.

The new profile endpoints use the existing Config table, optimistic revisions,
RBAC, audit records and detection schemas. No schema migration is required.
Profile saves validate references with the existing library, EDM, label and
fingerprint validation. Policy scope and enforcement are separated from the
saved detection definition.

## Coverage

| Capability | Availability |
|---|---|
| Endpoint local classification decisions | Unavailable. The agent performs extraction and reads supported tags. |
| Server evaluation | Supported for configured inspection paths and available detection resources. |
| Offline detection | Unavailable. Observations can queue for later submission. |
| Real-time enforcement | Partial. Managed copy and managed upload can enforce server decisions. Folder watching and discovery report observations. |

Label claims are unverified metadata and cannot grant allow exceptions.
The catalog's compliance associations are organizational metadata. Matching a
configured identifier or term cannot establish compliance.

Existing detector IDs, regex expressions, category IDs, policy references and
match behavior were retained. Presentation categories and repaired Unicode text
are display changes. The existing catalog provides US and India identifier,
payment, healthcare, credentials, HR and infrastructure candidates. Individual
examples and false-positive guidance remain uneven across the shipped catalog.

The assignment model does not propagate later profile changes to already assigned
policies. A future linked composite design would need a grouped evaluator,
versioned references and resource lifecycle semantics. Shared dictionaries remain
literal term collections and are copied into a classification when selected.

## Implementation and verification

- `App.tsx` wires the four destinations, resource draft pause/resume, and
  policy handoff. `ClassificationCatalog.tsx` owns the compact catalog and
  coverage summary. `ClassificationWorkflow.tsx` owns the guided creation flow.
- `DictionaryManager.tsx` uses one form with optional entry tools and matching
  options. `ClassificationValidation.tsx` accepts a preselected catalog entry.
- `main.py` and `schemas.py` add versioned profile storage and policy source
  metadata. `classification_library.py` repairs display encoding. The existing
  detection engine evaluates the saved conditions.
- The relevant backend regression suite passed 151 tests. Three additional
  integration cases covered an SSN detector, registered document fingerprint,
  and CSV-backed EDM through profile creation, positive and negative simulation,
  policy assignment and enrolled-agent server evaluation.
- The frontend passed 80 tests and the production build. Live checks verified
  the four-section landing page, Employee ID template with required context,
  both expected test outcomes, built-in SSN preselection in the policy editor,
  and a highlighted dictionary test. Live drafts were discarded. Persistence
  and stale revisions were exercised in isolated backend tests.
