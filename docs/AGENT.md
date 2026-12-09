# Azee-DLP endpoint agent

The Python agent is functional for explicitly configured folders. It uses watchdog's native operating-system file notifications, including ReadDirectoryChangesW on Windows. **Folder watching and discovery observe files; only the agent's controlled-copy command can block a transfer.** This is not a Windows minifilter, tamper-resistant service, browser extension, USB interceptor, clipboard monitor, print controller or general HTTPS interceptor. An ordinary copy outside this command is not blocked.

## Install and enroll

Run these commands from the Azee-DLP project directory with Python 3.11 or later:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .\agent
```

Create an expiring single-use enrollment token in the dashboard Endpoints page. Choose a dedicated test directory to start; enrollment does not start monitoring. The token is prompted without echo and is never printed or accepted as a command-line argument.

```powershell
.\.venv\Scripts\azee-agent.exe enroll --server http://127.0.0.1:8765 --root C:\DLP-Test --authorize-monitoring
.\.venv\Scripts\azee-agent.exe heartbeat
.\.venv\Scripts\azee-agent.exe discover
.\.venv\Scripts\azee-agent.exe watch
```

Use HTTPS for remote servers. TLS certificate verification cannot be disabled. `--root` may be repeated. `--max-file-mib` can lower the default maximum of 16 MiB. Root directories must exist and cannot use symbolic links or Windows reparse points. The private state directory is always excluded from inspection, even when nested within a configured root. Keep this directory outside scanned roots to avoid unnecessary notifications. Stop the visible monitoring console with Ctrl+C. No service or scheduled task is installed.

The default configuration is `~/.azee-dlp/agent.json`. To use a separate configuration, place `--config <path>` before the command. Use a dedicated directory: enrollment restricts that directory's permissions. The agent applies owner-only Unix permissions or Windows ACLs to its state; enrollment fails if it cannot apply them. Device credentials and the encryption key are not printed. Revoke the endpoint in the dashboard to invalidate its credential.

## Controlled transfer

```powershell
.\.venv\Scripts\azee-agent.exe controlled-copy C:\DLP-Test\financial.txt D:\ApprovedDestination\financial.txt
```

The destination parent must already exist, and an existing destination is never overwritten. A server policy decision is required before any content is written. Block decisions deny the copy; warn decisions deny it until the operator explicitly adds `--acknowledge-warning`. Allow and audit decisions permit it. Offline decisions, unsupported formats, malformed responses and extraction failures deny the operation. Exit status is 0 for success, 2 for policy denial or unacknowledged warning, and 1 for operational failure.

The agent reads the source once, inspects and hashes those bytes, evaluates policy remotely, then writes those exact bytes to a private temporary file. An atomic exclusive hard link publishes the destination, preventing an overwrite race. Filesystems without hard-link support fail safely; removable FAT/exFAT destinations require a future platform adapter and are not currently supported. Temporary files are removed after completion. ACLs on copied files are private to the executing account; corporate ACL propagation is an additional deployment requirement.

Source file identity and metadata are checked around reads. All existing source/destination ancestors reject symlinks and reparse points. This user-space tool is not a protection boundary against a malicious same-account process replacing ancestor directories during execution; signed native service and handle-relative platform adapters are required for that stronger threat model. Local administrators can stop or alter the agent. No hardware or kernel attestation is claimed.

## Inspection, reporting and privacy

UTF-8 text and common text-based source formats, PDF text, and DOCX body/table/header/footer/note text are supported. Limits are 16 MiB original file, 1 MiB extracted UTF-8 text, 100 PDF pages, and 20 MiB expanded DOCX archive with at most 1,000 entries. Adjacent Word formatting runs are joined within paragraphs so split cards or credentials remain detectable. Encrypted PDFs, PDF attachments or AcroForms, PDF pages with any images (even when text is also present), image-only/empty PDF pages, DOCX media or embedded objects, binary text, unsupported formats and oversize documents are denied in controlled copy. There is no OCR. PDF extraction currently runs in process: malicious document parser resource isolation is a production hardening requirement.

Folder observation/discovery reports skipped files rather than pretending they were classified. Console discovery output includes the number of uninspectable/skipped files. Watch bursts are coalesced over two seconds; its 10,000-event in-memory notification queue can drop observations during overload, with a visible warning. Re-run discovery to reconcile. Deletion events and historical contents before startup cannot be reconstructed. The process ID/application in evidence identifies the agent, **not the unknown application that caused an observed filesystem change**.

Events include UTC occurrence time, file metadata, SHA-256, agent identity, destination and enforcement result. File text is sent over the authenticated API for transient server-side policy evaluation. The server is responsible for redacting stored evidence and exposing clock skew. No screenshots, camera, microphone, clipboard contents or background screen recording are collected.

The event is encrypted with Fernet (authenticated encryption) and written to a durable spool before transmission. Retries retain the same `client_event_id`; the server deduplicates them. The key is stored separately from spool files in the protected configuration. This protects spool contents at rest against possession of the spool alone; it does not protect against compromise of the agent account or configuration. Restrict and encrypt the host disk. Successful submissions delete the corresponding spool object. A copy may succeed while reporting is queued; the command exposes that state. The spool can grow during a long outage and currently requires operational disk monitoring. Run `azee-agent flush` to retry, or leave `watch` running for heartbeat/policy sync and retry every 30 seconds. File content is never written as plaintext in the spool or logs.

## Focused checks

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s agent/tests -v
```

Tests use generated files and a local HTTP stub: allow/block/warn, offline deny, encrypted retry, event ID stability, source changes after evaluation, destination races, root escape, symlinks when permitted by the OS, unsupported/oversize files, private-state exclusion, policy synchronization and document extraction. DOCX alternate-content chunks, drawing/picture/object nodes and unsupported non-XML package parts are denied; regression tests include hidden HTML content. Native watchdog is also exercised against a generated fixture folder. Integration tests start the real FastAPI/uvicorn backend on an ephemeral loopback port using a temporary SQLite database and state directory, then verify enrollment, single-use tokens, heartbeat, discovery, controlled copies, lost-ack replay deduplication and credential revocation over HTTP. They require the backend dependencies installed as well. The server shuts down at test completion; no deployment state or real user folders are accessed.
