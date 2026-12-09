# Channel adapters: implementation and deployment boundaries

These additions extend protected workflows. They do **not** add a signed filesystem
driver, universal browser/webmail interception, or system-wide clipboard/print hooks.
No cloud scan, mail delivery, clipboard write, printer job or machine-wide service
change runs just because the dashboard starts.

## Current paths

| Feature | Implemented path | Remaining deployment/coverage gate |
|---|---|---|
| Browser upload | Integrations → Protected upload; server inspects the exact bytes, then forwards only to a configured HTTPS target | Other websites and direct connections bypass this form; an organization must route its upload workflow through it |
| Email | MIME pre-delivery filter; all envelope recipients and supported parts evaluated before any original bytes reach stdout | MTA wrapper must honor exit status; not an installed SMTP relay or Outlook/webmail interceptor |
| Clipboard | Explicit managed text command, inspection before `Set-Clipboard` | Other applications' clipboard operations are unaffected |
| Printing | Explicit UTF-8 text command, inspection before `Out-Printer` | Arbitrary application print jobs, PDFs and printer-driver interception are not covered |
| Microsoft 365 | Read-only Graph scan under a selected SharePoint/OneDrive for Business folder; discovery reports | Tenant credential, selected resource permissions, allowlisted download host and live tenant test required; no quarantine/sharing changes |
| USB/WPD | Existing Windows device-wide write restrictions | Physical-device/second-PC tests; not per-file content-aware interception |
| Service protection | Installer restricts service control to administrators/System and configures restart recovery | Applies after reinstall/update; unsigned; local administrators retain control; per-user watcher is not tamper resistant |
| Fleet staging | Mixed synthetic event/evaluation load, policy refresh and acceptance thresholds | Not a 20,000–50,000 endpoint capacity certification; OCR, physical transfers and sustained PostgreSQL/TLS tests remain |

## Protected browser upload

Set deployment configuration before restarting the backend, for example:

```powershell
$env:AZEE_MANAGED_UPLOAD_TARGETS = '{"Approved archive":"https://uploads.example.org/receive"}'
.\scripts\start.ps1
```

The example hostname is a placeholder. Leave the mapping empty to disable forwarding.
Only administrators configure URLs; API users select a target name. The receiver
must accept raw `application/octet-stream` POST bytes and may use the URL-encoded
`X-Azee-Filename` header. This is not a universal third-party cloud upload protocol.
Backend pins a validated public IP, verifies TLS against the configured hostname,
does not follow redirects, and does not forward browser credentials or responses.
Authentication to a private upstream is not implemented in this first adapter.

Analyst/admin dashboard sessions can use Integrations → Protected upload. The
endpoints are `GET /api/gateway/targets` and authenticated multipart
`POST /api/gateway/forward/{target}`. Warnings and incomplete scans do not forward.
The existing `/api/gateway/upload` remains a retention sink and never forwards.
An upstream timeout returns an **unconfirmed** result: check the destination before
retrying because the receiver may already have accepted the bytes. No auto retry.

## Email pre-delivery integration

Source entry point:

```text
python -m azee_agent.mail_filter --config <enrolled-agent.json> --recipient <actual-envelope-recipient> --authorize-content-upload
```

Repeat `--recipient` for every SMTP envelope recipient, including Bcc. Do not derive
the envelope only from message headers. Feed the original RFC 5322 bytes on stdin.
The portable connector accepts the same arguments after the `mail-filter` command.

| Exit | stdout | Required MTA behavior |
|---|---|---|
| 0 | Exact original message bytes | Pass the buffered output to the next delivery stage |
| 69 | Empty | Reject/hold according to mail policy; do not deliver original message |
| 75 or any other nonzero exit | Empty in inspection failures | Defer and alert; never fail open |

The MTA wrapper must buffer the filter output and check its exit status **before**
delivery. A plain shell pipeline into a mail sender is not sufficient. This filter
does not listen on a network port or send mail. No real messages were sent in tests.

Policy scope is `managed_transfer`, application `azee-mail-filter`, operation
`mail_filter`; destination is the actual envelope recipient. Existing managed
transfer policies therefore apply. Events preserve server decision receipts, so a
later policy update does not rewrite the transfer-time decision. Allowed inspections
are recorded as observations, not proof of downstream mail delivery.

Limits: 16 MiB raw/decoded message budget, 64 MIME parts, depth 10, 100 recipients,
1 MiB text per part. Malformed MIME, encrypted mail, unreadable attachments and
incomplete extraction defer delivery. Plain/HTML text and decoded HTML entities are
inspected; arbitrary CSS/browser rendering and encoded active HTML are not a complete
rendering guarantee. S/MIME/PGP encrypted messages require upstream decryption; no keys
are collected. OCR readiness remains required for document/image attachments.

## Managed clipboard and printing

```text
python -m azee_agent.managed_actions --config <enrolled-agent.json> clipboard --authorize-content-upload
python -m azee_agent.managed_actions --config <enrolled-agent.json> print --printer <installed-printer-name> --authorize-content-upload
```

Supply authorized UTF-8 text on stdin, up to 1 MiB. Portable command: `managed-text`.
No clipboard content is read, and no background clipboard monitor is installed.
Inspection happens before either Windows command. Warn, block, missing/invalid
decision and incomplete inspection prevent release. The approved snapshot is used
directly, with no source-file reread. Applications are `azee-clipboard-adapter` and
`azee-print-adapter` on `managed_transfer`. A successful print command means Windows
accepted the operation, not proof that paper physically printed. A command timeout
can leave an uncertain outcome and must not trigger blind retries.

## Microsoft 365 selected-folder scanning

Use a dedicated enrolled scanner identity and a short-lived Graph access token
provisioned for the approved tenant/resources. Pass it as `AZEE_GRAPH_TOKEN`, never
as a command-line argument or committed file. This connector does not implement an
interactive OAuth consent flow or token refresh. Use organization-managed credential
provisioning; access must be limited to the selected site wherever possible.

```text
python -m azee_agent.cloud_scan --config <enrolled-scanner.json> --drive-id <drive-id> --folder-id <item-id> --download-host <tenant>.sharepoint.com --max-items 1000 --authorize-content-upload
```

Portable command: `m365-scan`. Repeat `--download-host` for exact approved tenant
SharePoint hosts if needed; no wildcard hosts. Personal OneDrive download domains
are not supported by this initial connector. Graph pagination stays on the selected
folder's children endpoint. Shared shortcuts are counted as unsupported, never
followed into other drives. Download URLs never receive the Graph bearer token.
Redirects are rejected, HTTPS verification stays enabled, and environment proxies
are disabled. 429/network errors stop the run; schedule a later retry rather than
flooding Graph. Content is not written to plaintext temporary files. Queued reports
use the existing encrypted agent spool.

Exit 0 means the bounded scan completed and reports were submitted. Exit 2 means
some content was unsupported, changed size, failed extraction, queued, or exceeded
the item limit. Exit 1 means a configuration/transport failure. This scans snapshots;
it does not prove that files remain unchanged after inspection. Reports identify
`m365://<drive>/<item>` and application `azee-m365-scanner` under `discovery`.

Microsoft reference: https://learn.microsoft.com/en-us/graph/api/driveitem-get-content?view=graph-rest-1.0

## Service update

The connector installer sets the existing device-control service DACL before starting
it: System/admin full control; standard users query/interrogate only. Recovery restarts
after 5, 15 and 60 seconds, reset after one day. This does not protect against a local
administrator or replace signed binaries. No service or registry settings were changed
on this development host. Reinstall using the normal administrator-approved installer
and validate standard-user stop/configure denial and crash recovery on a test endpoint.

Microsoft reference: https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights

## Fleet gate

The existing staging probe now supports:

```text
python scripts/benchmark_endpoint_sync.py https://staging.example.org protected-tokens.json --policy-version 1 --rate 667 --rounds 10 --concurrency 128 --mixed-every 10 --refresh-stale --max-p95-ms 1000
```

Use only dedicated staging tokens/data. `--mixed-every` creates synthetic findings
and event records. Latency includes generator scheduling delay and queue waiting.
Dropped work, request errors, unresolved/racing policy versions, missing completed
cycles or excessive p95 fail the acceptance result. The load generator acknowledges
policy state in memory and does not simulate durable encrypted endpoint cache writes.
Do not equate this throughput with managed file transfers or OCR processing.

## Remaining implementation gates

Universal Windows file-copy prevention needs a content-aware filesystem enforcement
component with a signed-driver release process, exact-byte/rename handling, offline
policy behavior, and clean-machine stability tests. Universal browser/webmail blocking
needs a managed browser/proxy integration with explicit supported applications and
bypass tests. System-wide clipboard/printing need native interception and per-session
coverage tests. Those components have not been implemented by these adapters.

The Microsoft 365 adapter still needs tenant validation. The email filter needs an
MTA integration and real transport test. Service hardening needs elevation and a second
Windows endpoint. Fleet certification requires PostgreSQL staging over trusted HTTPS,
20,000 unique simulated identities, rollout/reconnects, mixed events, transfer and OCR
traffic, host/database metrics, and a sustained soak. None of those results is implied
by local unit tests or a successful executable build.

Rollback: keep old connector artifacts before promotion. These changes add no database
migration. Clear `AZEE_MANAGED_UPLOAD_TARGETS` and restart to disable forwarding. Remove
MTA/managed command invocation and scanner scheduling to disable their adapters. Use
the existing documented service uninstall/reinstall workflow for service changes.

## Validation record

The focused adapter/package run passed **53 tests**. The frontend production build
passed, and its existing **84 tests** passed. New source
adapters were exercised against the real backend in isolated test databases. The
packaged mail filter was exercised over real loopback HTTP with synthetic allow,
block and revoked-credential cases. stdout was exact original bytes on allow and
empty on denial/unavailability. No message was sent to any recipient.

Full backend/agent regression at this checkpoint: **581 passed, 23 failed, 5 skipped**.
Failures include sandbox-denied Windows hard links and PowerShell bootstrap scripts,
disabled OCR/extraction expectations, and an OCR installer fixture/package mismatch.
This is not a clean release gate. Failures were not hidden or converted to passes.
See `.local/channel-regression.log` for full results and
`.local/channel-focused-tests.log` for focused adapter/package validation.

Candidate: `.local/channel-release/Azee-DLP-Agent.exe` with adjacent SHA-256 file.
The candidate was built using the existing PyInstaller 6.22.3 environment, without
downloading new dependencies. It includes `mail-filter`, `managed-text`, `m365-scan`
and the service installer hardening. It is unsigned and has not been promoted over
the existing dashboard download. The backend/dashboard are running locally with
upload destinations disabled by default. Windows service changes, clipboard writes,
real print jobs and tenant scanning have not been executed on this host.
