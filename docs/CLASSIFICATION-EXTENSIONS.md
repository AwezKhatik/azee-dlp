# Classification extensions

Configuration stays in **Classification**, including the **Labels & tagging** tab.
This extension does not turn every capability into a production endpoint sensor.
The capability cards describe the coverage of each implementation.

## Content-first routing

The API, agent and document worker identify supported images and PDFs from bytes,
validate DOCX/PPTX packages, and recognize printable UTF-8 text independently of
the filename. Renamed supported files are routed to their existing extractor.
An unsupported binary, malformed container or resource-limit violation is not a
clean scan. Limits include 16 MiB input, 3,000 ZIP entries, 128 MiB expanded Office
content and bounded XML metadata. Existing OCR limits still apply after routing.
This is not universal CAD, encrypted archive or binary-format interpretation.

The signature library is [h2non/filetype.py](https://github.com/h2non/filetype.py),
pinned to 1.2.0 under MIT. The reviewed wheel SHA-256 is
`7ce71b6880181241cf7ac8697a2f1eb6a8bd9b429f7ad6d27b8db9ba5f1c2d25`.
Its source and license were inspected before installation. Attribution is in
NOTICE and LICENSES/filetype-MIT.txt. The container and application integration
are project code; existing document extraction and classification are reused.

## Embedded label catalog

Administrators create a name, level, external Microsoft label UUIDs and/or literal
property mappings in **Classification → Labels & tagging**. Catalog edits have
optimistic revision checks, immutable history and audit records. Linked policies
receive new versions when their mappings change. Label IDs and classification
levels are additional detection conditions in the existing policy editor.

The inspector reads standard MSIP custom-property claims from accessible Office
packages and PDF metadata, plus configured literal property matches. It uses an
isolated bounded subprocess; uploaded document bytes are not stored by this
inspection endpoint. Inspection errors and unsupported structures are explicit.
UTF-16 metadata XML, unsupported labelinfo.xml structures and encrypted PDFs do
not become successful clean inspections. Metadata parsing supports accessible
Office metadata, including XLSX; this does not add XLSX content extraction.

**These are unverified metadata claims.** Neither a custom property nor an endpoint
tag proves that a trusted enterprise labeling authority applied it. Conditions can
add restrictive decisions; label-based allow exceptions are rejected. A Public
claim never bypasses existing content detectors. Failed/stale label inspection
under relevant label policies enters the existing incomplete-inspection path.

This is not an authenticated Microsoft MIP SDK integration, protected-document
decryption, vendor label writing, or universal Titus/Boldon James support. A full
MIP integration needs tenant application configuration, authentication and an
approved policy for protected content; the upstream
[MIP sample](https://github.com/Azure-Samples/MipSDK-File-Dotnet-Quickstart)
does not supply those organization-specific settings.

## Endpoint persistent labels

Use the newly built agent. Commands operate on existing files under its configured
authorized roots. No system-wide save interception is installed.

```cmd
Azee-DLP-Agent.exe labels enable
Azee-DLP-Agent.exe labels set --file "C:\ApprovedFolder\sample.txt" --level confidential
Azee-DLP-Agent.exe labels show --file "C:\ApprovedFolder\sample.txt"
Azee-DLP-Agent.exe labels prompt --file "C:\ApprovedFolder\sample.txt"
Azee-DLP-Agent.exe labels inherit --file "C:\ApprovedFolder\combined.txt" --source "C:\ApprovedFolder\sample.txt"
Azee-DLP-Agent.exe labels disable
```

For a catalog condition, supply `--label-id` with the UUID shown in the catalog
editor. IDs are canonical UUIDs; levels are public/internal/confidential/restricted.

Tags use the existing agent encryption key and bind to file SHA-256. Windows
stores an NTFS alternate data stream; supported Unix filesystems use a user xattr.
The main file bytes are unchanged. Unsupported filesystems return an explicit
error. Tags become stale when content changes and invalid with a foreign key or
tampered payload. Keep the agent key protected; local tags are not independently
authenticated enterprise labels and cannot be treated as trusted exemptions.

When enabled, a successfully delivered complete observation can write a local
automatic level derived from its findings. Queued or incomplete observations do
not do so. Automatic/inherited writes preserve a higher valid existing level.
Explicit inheritance and authorized managed copies record parent content hashes.
Both source and destination must be authorized for inheritance. This does not
track arbitrary application edits, print-to-PDF, archives or external service
provenance. Ordinary copies may strip metadata; rescan destination content.

## Explicit buffer integration

An integrating application can submit an explicitly supplied UTF-8 text buffer
through stdin to the same authenticated server policy engine:

```cmd
type synthetic-test.txt | Azee-DLP-Agent.exe inspect-buffer --authorize-content-upload --source-name sample.txt
```

Input is bounded to 1 MiB; NUL-containing/binary input is rejected. Content is sent
to the configured DLP server, not an outside service. This evaluation does not
persist a security event. Exit 0 means allow/audit, exit 2 block/warn, and exit 1
means an error. The integrating caller must stop on error and enforce decisions.
This is not process memory scraping, a kernel I/O filter or universal prevention.

## Remaining implementation prerequisites

- Offline EDM needs a separately designed per-dataset key/index distribution,
  rotation and revocation protocol. Existing centrally keyed values cannot simply
  be exported under a new endpoint key without reimporting source data.
- Production semantic ML needs labeled representative training and held-out data,
  measured false positives, approved models and deployment limits. The existing
  evaluation tool remains evaluation-only. Installing
  [Presidio](https://github.com/microsoft/presidio) or
  [spaCy](https://github.com/explosion/spaCy) alone does not establish accuracy.
- Reliable originating-process, clipboard, arbitrary I/O and save-time enforcement
  need native OS/application adapters and physical endpoint validation.
- SharePoint/Git/CRM provenance needs explicitly authorized connector scope and
  organization-specific origin identities. Local parent hashes do not establish it.

Tests exercise synthetic tags, stale/tampered claims, highest-level inheritance,
metadata subprocess failures, restrictive label policies, content precedence,
renamed-file routing and the buffer authorization boundary. OCR decomposition
tests use a deterministic recognizer; they are not a new PaddleOCR accuracy
benchmark or proof of deployment on another Windows PC.
