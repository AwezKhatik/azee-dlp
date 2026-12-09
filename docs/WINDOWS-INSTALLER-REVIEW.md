# Windows endpoint connector review

Review date: 2026-10-18. Independent source review of the personalized executable download, enrollment overlay, visible launcher, and browser download helper. This is a targeted review, not a malware-free certification or a claim of production deployment readiness.

## Observed controls

- Creating and downloading the executable requires administrator authentication. The browser submits the enrollment token in a POST body, keeps it in component memory, and downloads a temporary blob. The response uses `Cache-Control: no-store`; temporary blob URLs are revoked.
- The server stores the enrollment-token hash. Downloads do not consume the token; an atomic conditional database update consumes it during enrollment. Expired or consumed tokens cannot enroll again. Audit records do not include the raw credential.
- The overlay is bounded to 8 KiB, data-only JSON with explicit fields, a version, a length footer, and a marker. The reader rejects duplicate fields, malformed JSON, invalid credential syntax, invalid expiry, unsupported versions, and unsafe server schemes. The diagnostics command excludes the token.
- The launcher displays the destination server and authorized folders. Consent begins unchecked, at least one explicitly selected folder is required, and the network enrollment call occurs only after the user confirms authorization. Existing configurations for a different server are rejected. The foreground watcher is visible and stops with its console; the feature adds no service, startup task, camera, microphone, or screenshot capture.
- Agent API traffic verifies HTTPS certificates and refuses redirects. HTTP is permitted only for loopback development. Local protected configuration and encrypted retry storage reuse the existing agent's permissions and scope checks.
- The configured executable template is server-local. Requests append data rather than invoking a compiler or accepting an executable upload. The template check rejects already-personalized artifacts.

## Findings and status

1. **Issuer/reader validation mismatch — fixed in source and regression coverage.** At the initial review, the download input accepted blank and control-character names that the launcher rejected; the enrollment name length also differed. The revised issuer rejects control characters, normalizes blank/default names to `Authorized endpoint`, and accepts the same 180-character boundary. The download tests now pass the complete API response through the actual bundle reader, including blank and boundary-length names. The coordinator reports both updated installer tests passed; the reviewer independently inspected these changes. An HTTP 200 download alone is no longer the interoperability check.
2. **Configured public server address ignored — source fix observed.** The initial form always used the browser origin, even when `agent_server_url` was configured. The revised form applies the configured address without overwriting user edits. This matters when the dashboard is accessed through localhost while endpoints use a reachable HTTPS address.
3. **Existing endpoint label — fixed in source.** When an account already has a same-server configuration, the launcher resumes that stored endpoint but initially displayed the new package's endpoint name. The revised wizard displays `Enrolled endpoint ID` from the existing configuration, avoiding the implication that a second endpoint was enrolled.

## Validation performed by the reviewer

Executed `python -m pytest agent/tests/test_bundle.py backend/tests/test_platform.py -q` with the project's environment and backend/agent source paths: **50 passed**. Tests use temporary state, generated file fixtures, and local test clients. Two warnings concerned the existing Starlette/httpx transition and a deliberately short key in a negative JWT fixture. No deployed enrollment token was read or consumed, no real user folder was monitored, and no deployment server was stopped by this review.

Source-derived conclusions about the launcher do not establish a completed GUI interaction. The mocked `sys.frozen` unit test does not prove that a real PyInstaller bootloader accepts the appended overlay. A real built EXE `--bundle-check` run and a visible wizard/cancel check must be recorded by the coordinator before delivery; an isolated real-server enrollment round trip is the strongest check of the complete onboarding boundary.

## Explicit limitations

The embedded token is a readable bearer credential, as requested; it is neither encrypted nor device-bound. Anyone possessing an unconsumed package may enroll first, so the UI correctly treats the file as private. The file remains readable after use, but server-side single-use enforcement invalidates the enrollment credential. Existing enrolled agents use their own revocable device credentials.

The package and overlay are not Authenticode-signed. The footer validates structure, not authenticity; anyone able to replace the executable or edit its overlay can alter the displayed target. Deliver through the trusted authenticated dashboard and verify the server shown in the consent window. A signed enterprise distribution workflow requires a reviewed signing design for the final personalized artifact. The base-template `MZ` check is a format sanity check, not a code-integrity or malware scan.

Loopback URLs connect only to the computer running the executable. Connecting another computer requires a reachable HTTPS deployment; embedding a token does not make a local-only development server remotely reachable. The executable provides authorized folder observation, not OS-wide interception or a persistent protected Windows service.
