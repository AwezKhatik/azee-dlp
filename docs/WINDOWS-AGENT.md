# Portable Windows endpoint enrollment

The dashboard's Windows download is a portable executable with a single-use,
expiring enrollment credential embedded in a bounded data overlay. The executable
includes Python and the required runtime libraries; the endpoint does not need a
separate Python installation. Build on Windows for the endpoint architecture.

## Build

After the normal project setup, run `scripts\build-agent.ps1` from PowerShell.
The script creates a separate `.local\build-venv`, installs pinned build and agent
dependencies, and writes the credential-free executable to
`.local\releases\Azee-DLP-Agent.exe`. The adjacent SHA-256 file describes this base
executable. Every personalized download has a different hash because it includes
a different credential. The base executable alone cannot enroll a device.

The build is currently unsigned. Production distribution needs a trusted code
signing and artifact verification process; this development build does not claim
publisher verification. The build log and PyInstaller warning report are under
`.local`. No system service, startup task, registry persistence, or administrator
privilege is required by this launcher.

Do not assume a signature on the base EXE authenticates appended enrollment data.
A production design must authenticate the final package (or use a signed
bootstrapper with a separately authenticated configuration) and verify that design
with the organization's software distribution controls.

## Endpoint operation

1. An administrator requests a Windows download from the Endpoints page and
   supplies the server address that the target computer can reach.
2. Transfer the executable only to the authorized person/device. Treat it as a
   password until the credential expires or is consumed. The credential is
   embedded, not encrypted or hidden from the recipient.
3. Open the executable. Review the displayed server and choose existing folders
   that you are authorized to monitor. Confirm the monitoring consent checkbox.
4. Select **Connect and start monitoring**. Enrollment exchanges the one-time
   credential for a revocable device credential. Monitoring then runs visibly in
   the console. Press **Ctrl+C** to stop it.

The agent stores its private state in `%USERPROFILE%\.azee-dlp`, protected with
Windows account ACLs. It refuses to overwrite an existing enrollment. Opening the
same download again shows the enrolled folder scope and requires explicit
**Start monitoring** consent. This resume operation works after the original
enrollment credential expires; an existing device credential remains subject to
server-side revocation. A download pointing at a different server cannot silently
replace the existing enrollment. Only one launcher runs per Windows account.

The development address `http://127.0.0.1:8765` works only when the dashboard server
and agent run on the same computer. A different endpoint needs a reachable HTTPS
server address and a certificate trusted by that endpoint. The launcher verifies
TLS certificates, refuses redirects and does not disable certificate validation.

Folder monitoring observes supported file changes after they occur and sends
extracted content transiently to the server for policy evaluation. It does not
block arbitrary USB copies, browser uploads, clipboard operations, or printing.
No screenshots, microphone, or camera data are collected. The existing CLI's
controlled-copy path is the separate supported preventive transfer mechanism.

## Package format and diagnostics

Each download appends at most 8192 bytes of UTF-8 JSON, a four-byte unsigned
big-endian JSON byte length, and the eight-byte marker `AZEEBND1` to the base EXE.
Only these JSON fields are accepted: `version` (integer 1), `token`, `server_url`,
`expires_at` (UTC), and `name`. Names and URLs are bounded and control characters
are rejected. The launcher never executes payload text. The backend remains the
authority for token expiration, one-time use, endpoint creation and revocation.

Run a personalized executable with `--bundle-check` to validate its package
without network access, enrollment, or monitoring. Successful output includes
only the server address, endpoint name, expiry and format version. It never
prints the credential. An expired package fails this diagnostic even when an
already-enrolled account can still resume its independently revocable connection.

Packaging integrity is not authenticated by the overlay itself. Distribute
packages only through the authenticated management application over trusted
transport. A maliciously replaced executable can do anything the user permits;
the embedded token is not a substitute for software signing or secure delivery.
