# Central Classification workspace

Classification is the single navigation destination for classification tools.
The current six-section design is documented in
[Enterprise Classification redesign](CLASSIFICATION-REDESIGN.md): Overview,
Sensitive Data Types, Protected Data, Labels & tagging, Test & Validate and Settings.
The following capabilities are grouped within those sections:

- Capabilities: content inspection, context/file attributes and persistent labels,
  with implemented/partial/evaluation-only/not-implemented states and information
  disclosures explaining actual coverage.
- Rules & dictionaries: the shared classification library, category dictionaries,
  pattern validators/context and existing dictionary tools.
- Exact data matching: existing structured EDM dataset management.
- Document fingerprints: existing protected-document registration and IDM controls.
- Image & document OCR: existing server OCR switch, failure policy and health check.
- ML evaluation: the existing evaluation-only experiment, with no enforcement model.
- Test classification: the existing policy simulation tool.
- Labels & tagging: versioned embedded-label mappings, metadata inspection and
  instructions for opt-in endpoint persistent labels and explicit inheritance.

Existing components and API contracts are reused. Library linkage, dataset and
document versioning, registration/import, permissions, policy simulation and OCR
settings retain their current behavior. Policies remain the place to select
classifications, scope policies and choose enforcement. Discovery and endpoint
health remain operational views, not duplicate classification configuration.

Former sidebar destinations are removed from primary navigation. Internal legacy
destinations still resolve to the relevant Classification tab so existing quick
jump and internal navigation continue working. Sensor Health and Settings retain
relevant read-only information; editable OCR classification controls live here.

Capabilities describe code support, not the health of a deployed endpoint. EDM
and IDM match on the server; offline endpoint indices are not implemented. OCR
retains bounded document coverage and incomplete-scan reporting. ML is evaluation
only. Explicit supplied-buffer inspection, local content-bound labels and managed
inheritance are available with limited coverage. Arbitrary memory/I/O interception,
authenticated external lineage, full vendor SDK integration and system-wide save
prompts are not implemented. See [Classification extensions](CLASSIFICATION-EXTENSIONS.md)
for exact coverage, commands and prerequisites. No general transfer blocking is claimed.
