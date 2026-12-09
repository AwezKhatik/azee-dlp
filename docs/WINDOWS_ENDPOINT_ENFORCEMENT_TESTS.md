# Windows endpoint enforcement gates

Use a dedicated approved Windows test PC, a disposable NTFS folder and
synthetic records. The source-agent loopback test performs real writes and
HTTP requests on the current Windows machine. It verifies source behavior and
does not establish installation on another PC.

| Check | How to verify on the second PC |
|---|---|
| Clean installation | Use a freshly personalized package from Endpoints. Select only the disposable folder. Record package hash, Windows build, agent version and installation outcome. |
| LAN authentication | Connect to the configured HTTPS listener using the expected address and bundled CA. Verify enrollment and a heartbeat. Verify that an unrelated CA or mismatched server name fails without falling back to HTTP. |
| Policy synchronization | Save an EDM-linked test policy and refresh its dataset. Confirm a later heartbeat reports the new cache version. Compare endpoint health and the actual transfer decision's dataset revision. |
| Managed copy | Invoke the packaged agent's controlled-copy command. Confirm exit 2 and absent destination for a protected pair. Confirm exit 0 and identical bytes for benign and cross-record files. |
| Managed gateway | Use the gateway upload API with the same fixtures and retention enabled. Confirm HTTP 403 and no retained object for the protected pair. Confirm accepted benign bytes are retrievable. |
| Unavailable server | In the lab only, disconnect the endpoint. A managed copy must fail with no destination. Reconnect and verify queued reporting and policy sync. |
| Revocation | Revoke only the test enrollment. Confirm authentication is rejected and a previously permitted managed copy has no destination. |
| Service recovery | Where the optional device-control service is in scope, check SCM startup, stop/start and recovery on the lab PC. Check its own reports separately from the file agent. |
| Incident evidence | Compare policy and dataset revisions, endpoint, channel, decision, actual transfer outcome, inspection completeness and timestamp. Record errors separately. Inspect the evidence for absence of raw record values. |

The personalized package is an expiring credential-bearing artifact. Keep it
private and use a disposable enrollment. See [LAN setup](WINDOWS-AGENT-CONNECTIVITY.md)
and [EDM fixtures and evidence](EDM-WINDOWS-VERIFICATION.md).

For an approved lab server, point its dashboard process at the tested base
artifact before generating a personalized download. From the project directory,
set `$env:AZEE_WINDOWS_AGENT_PATH = (Resolve-Path .local/enterprise-p0-artifacts/Azee-DLP-Agent.exe).Path`
in the shell that starts the lab dashboard. Keep the earlier artifact available
for rollback. The base executable has no enrollment overlay.

After installing the Phase 1 build in the lab, use these console commands.
Omit `--config` to use the account's standard enrolled configuration.

```powershell
.\Azee-DLP-Connect.exe --config C:\DLP-EDM-Test\State\agent.json heartbeat
.\Azee-DLP-Connect.exe --config C:\DLP-EDM-Test\State\agent.json controlled-copy C:\DLP-EDM-Test\Source\same-record.txt C:\DLP-EDM-Test\Destination\same-record.txt
$LASTEXITCODE
Test-Path -LiteralPath C:\DLP-EDM-Test\Destination\same-record.txt
.\Azee-DLP-Connect.exe --config C:\DLP-EDM-Test\State\agent.json flush
```

Use a fresh destination for every attempt. The upload gateway enforces its
managed acceptance and retention boundary. It does not forward bytes to the
supplied destination URL. Endpoint folder watching observes file changes.

**Second Windows PC over LAN HTTPS: NOT VERIFIED.** A completed local test,
including a server-generated block decision, does not close this gate.

Local build results and verification logs are indexed in
[Implementation progress](IMPLEMENTATION_PROGRESS.md).
