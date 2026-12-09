# Validation record

Date: 18 October 2026. Host: Windows, Python 3.13.9, Node.js 24. Testing used generated fixtures, temporary databases and explicit local directories. No user documents were scanned, no system-wide interception was installed and no external webhook notifications were sent.

## Automated checks

- Backend: 20 tests pass. Covers authentication/roles, signed OIDC claims, enrollment and revocation, policy matching/exceptions/history/rollback, regex and total-work limits, upload enforcement and retention, evidence privacy and integrity, exact matching, DOCX extraction gaps, correlation risk explanations, CSV output and request bounds.
- Endpoint agent: 27 tests pass, one skipped because this Windows account lacks the symlink creation privilege needed for that specific fixture. Real HTTP integration starts FastAPI on a temporary loopback port and checks enrollment, discovery, policy synchronization, controlled transfers, replay deduplication and revocation. A native filesystem notification test observes a generated file. Separate agent tests cover document images/forms/alternate chunks, run adjacency, private state, destination races, failed ACL cleanup, encrypted retry and offline denial.
- Frontend: 12 tests pass; TypeScript production build succeeds. Tests cover request authentication, expired-session cleanup, no ambient cookies, validation-error privacy and exact-value update semantics.
- `pip check`: no incompatible installed requirements after agent/backend dependency alignment. Patched cryptography 50.0.2 is locked and used by the final encryption/agent tests. Pinned Python runtime/test dependency audit reports no known vulnerabilities. Frontend dependency audit reports zero known vulnerabilities. These are time-specific advisory checks, not malware or penetration-test certification.
- Windows `setup.ps1 -SkipFrontend` completed, including protected state-folder ACLs and agent editable installation. Frontend installation/build was completed separately. Compose configuration validates; PostgreSQL DDL generation succeeds. Docker image startup, PostgreSQL runtime/concurrency, production TLS proxy and deployment/load tests were not executed because Docker Desktop's Linux engine was unavailable.

The FastAPI TestClient currently emits a Starlette deprecation warning about the future httpx2 transport; the tests pass with the pinned httpx transport.

## Browser checks

Opened the built UI through the real loopback API, using a separate QA database under ignored `.local/browser-qa`. Verified local sign-in, empty-state overview, explicitly labeled sample scenario, all eight management sections, incident details, decrypted integrity-verified policy evidence and a matching/blocking policy simulation. No browser console errors were observed. Desktop dark mode and initial light/narrow layout were visually inspected; a 390px viewport overflow check found no document-level horizontal overflow. This is a smoke check, not exhaustive cross-browser accessibility/responsive testing.

The original QA run captured a dashboard preview with clearly labeled synthetic records. Generated screenshots are omitted from the source-only publication snapshot. The QA server and browser were stopped after that test; this historical record does not describe the current runtime state.

## Residual limits

Read [SECURITY-REVIEW.md](SECURITY-REVIEW.md), [DEPLOYMENT.md](DEPLOYMENT.md) and [ROADMAP.md](ROADMAP.md). Production readiness still requires parser isolation, native enforcement/tamper protection, migration and recovery rehearsals, independent security review, shared rate limiting, externally anchored audit and load testing. The implemented controlled-copy/gateway checks do not prove prevention by arbitrary applications, USB, clipboard, printing, email or cloud services.
