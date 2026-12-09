# Windows EDM deployment verification

Use synthetic data, a dedicated Windows account or VM, and a test policy scoped
to the test endpoint and the intended channel. Record the server and agent build,
Windows version, filesystem, dataset revision, policy revision and timestamps.
Keep tokens, agent configuration and raw protected values out of screenshots and
test records.

## Prepare the test data

1. In **Classification → Data Library → EDM datasets**, import the following
   UTF-8 CSV. Select `customer_name` with the Name normalizer and `bank_account`
   with the Digits normalizer.

   ```csv
   customer_name,bank_account
   Alice Morgan,00123456789
   Bob Taylor,00987654321
   ```

2. Set `bank_account` as the primary field and require one supporting field,
   `customer_name`, within 100 characters. Save the classification and assign it
   to a test policy. Use audit mode for the first checks, then enforce a block in
   the isolated test scope. Use a separate gateway policy scoped to `upload_gateway`
   when checking that channel.
3. Save the following one-line inputs as UTF-8 text files. In a simulator, expect
   the first sample to match and the remaining samples to miss the EDM rule.

   | File | Contents | Expected EDM result |
   |---|---|---|
   | `same-record.txt` | `Alice Morgan account 00123456789` | Match |
   | `cross-record.txt` | `Bob Taylor account 00123456789` | No match |
   | `primary-only.txt` | `Account 00123456789` | No match |

## Separate automated and deployment evidence

Run the loopback integration check from the project directory. It starts an
isolated server on an ephemeral Windows loopback port, enrolls the source
agent, and exercises its HTTP client and filesystem writes against a temporary
database. It runs the actual refresh exporter as a subprocess. The deployment
checklist covers the separate machine, installed package, and network in use.

```powershell
$env:PYTHONPATH = "$PWD/backend;$PWD/agent/src;$PWD/ocr/client;$PWD/ocr"
$env:AZEE_OCR_STARTUP_CHECK = 'false'
.\.venv\Scripts\python.exe -m pytest backend/tests/test_edm_windows_transport.py backend/tests/test_edm_datasets.py -q
```

## Verify the Windows endpoint

1. **Packaged agent enrollment and monitoring.** Download a fresh enrollment
   package from **Endpoints**. Run `Azee-DLP-Connect.exe --bundle-check` to verify
   its enrollment bundle summary. Launch the connector without arguments and
   authorize only the dedicated source folder. Keep its visible console open.
   Confirm that the test endpoint reports online and that a synthetic file placed
   in that folder yields a watcher observation. To see a match, the policy must
   include the `file_watch` channel. Use the source CLI below or the
   [Phase 1 packaged commands](WINDOWS_ENDPOINT_ENFORCEMENT_TESTS.md).

2. **Isolated source CLI run.** Use the same build's installed `azee-agent.exe`,
   a separate test enrollment token and its own private config directory. Follow
   [agent installation](AGENT.md) if the source CLI is absent. Create the source
   and destination directories first on a local NTFS volume. Keep the config
   directory outside the authorized source tree. Use a reachable HTTPS address
   for a remote server, or the local loopback URL when the server runs on the
   same test machine. Enter the token at the hidden prompt.

   ```powershell
   $edmAgent = '.\.venv\Scripts\azee-agent.exe'
   $edmConfig = 'C:\DLP-EDM-Test\State\agent.json'
   $edmSource = 'C:\DLP-EDM-Test\Source'
   $edmDestination = 'C:\DLP-EDM-Test\Destination'
   & $edmAgent --config $edmConfig enroll --server https://dlp.example.org --root $edmSource --name 'EDM test endpoint' --authorize-monitoring
   & $edmAgent --config $edmConfig heartbeat
   & $edmAgent --config $edmConfig heartbeat
   & $edmAgent --config $edmConfig controlled-copy (Join-Path $edmSource 'same-record.txt') (Join-Path $edmDestination 'same-record.txt')
   $LASTEXITCODE
   Test-Path -LiteralPath (Join-Path $edmDestination 'same-record.txt')
   & $edmAgent --config $edmConfig controlled-copy (Join-Path $edmSource 'cross-record.txt') (Join-Path $edmDestination 'cross-record.txt')
   $LASTEXITCODE
   Get-FileHash -LiteralPath (Join-Path $edmSource 'cross-record.txt'), (Join-Path $edmDestination 'cross-record.txt')
   ```

3. **Check the decision and file effect together.** With the endpoint policy in
   enforce mode and scoped to `managed_transfer`, expect exit `2` and no
   destination file for the same-record sample. Expect exit `0`, a destination
   file and identical source/destination SHA-256 for the cross-record sample,
   assuming no other policy applies. Use fresh destination filenames per run
   because the agent refuses to overwrite an existing file. Inspect the matching
   masked EDM finding and channel in the dashboard. Folder watching and discovery
   report observations. The controlled-copy command enforces this file decision.

4. **Check policy synchronization and disconnection.** Run the scheduled
   exporter with a new synthetic record and confirm that its old sample was
   permitted before refresh. Verify the dataset revision and linked policy
   revision increment. The Phase 1 agent fetches, saves and acknowledges its
   cache in one heartbeat. A legacy build reports the fetched version on its
   next heartbeat. Check **Endpoints → Endpoint Health** or
   `GET /api/endpoints/{id}/health` for the policy synchronization status. Repeat
   the controlled-copy cases against the new dataset and confirm the finding's
   revision. In the isolated VM, test with the server unreachable and a fresh
   destination. Expect exit `1` and no destination write. The endpoint cache
   records policy metadata for synchronization. The live server performs EDM
   evaluation and keeps the private index.

5. **Inspect the incident timeline.** Record the policy ID and revision, dataset
   ID and version, actual enforcement result, and its attribution. Updated
   source agents carry a server-authenticated decision receipt, bound to the
   enrolled endpoint and the inspection, so delayed reporting preserves the
   version used at transfer time. Agent-reported enforcement is an endpoint
   claim. Compare it with the file check. Older agents report evidence evaluated
   on arrival. Verify that the incident and decrypted evidence omit raw record
   values, index hashes and the receipt.

## Verify the managed gateway

Use an analyst or administrator session and multipart form data. Send the same
synthetic files to the gateway under the test `upload_gateway` policy.

| Request | Expected result |
|---|---|
| `POST /api/gateway/inspect`, matching file | HTTP 200 and an observed event. The decision can report a block. The file is neither retained nor forwarded. |
| `POST /api/gateway/upload`, matching file | HTTP 403 with `enforcement: blocked`, `retained: false`, `forwarded: false`. |
| `POST /api/gateway/upload`, cross-record file with default `retain=false` | HTTP 200 with `enforcement: allowed`, `retained: false`, `forwarded: false`, assuming no other policy applies. |
| Same allowed upload with `retain=true` and evidence enabled | HTTP 200 with `retained: true`, `forwarded: false` and an `object_id`. Verify authorized retrieval through `GET /api/uploads/{object_id}` and check the downloaded bytes against the source hash. The server encrypts the retained object and sets its expiration using the configured retention days. |

The `destination` form field supplies policy context. An accepted upload stays
in the managed retention sink only when retention is requested and allowed.
Inspection and enforcement can both record an event or incident, independently of
whether the original upload bytes were retained. An analyst can use
`POST /api/classification/test-file` for simulation without creating those
operational records.

After recording results, revoke only the test enrollments, stop their visible
agent consoles, and remove the test policy and synthetic dataset in that order.
Use the test environment's retention controls for any retained uploads.

## Readiness result

On November 6, 2026, the source-agent integration passed on Windows
10.0.26300.0 using real loopback HTTP and temporary files. A same-record match
produced no copy destination and no retained upload object. Benign and
cross-record files copied and could be retrieved from the managed upload sink.
The exporter activated version 2, the linked policy kept its ID, and the
endpoint reported the new synchronization version. The newly imported record
then triggered blocking on both paths. Stopping the server caused the next
controlled copy to fail without a destination and left an encrypted report
queued. Incident and evidence responses contained masked EDM data and the
expected transfer version and outcome.

The broader backend and agent run passed 95 tests with one skip for
unprivileged symbolic-link creation. The frontend passed 81 tests and its
production build. Logs are in `.local/edm-windows-verification.log` and
`.local/edm-windows-final.log`. The decision receipt regression exercises
delayed reports across a dataset change, altered report metadata, receipt
use from a different endpoint, and duplicate event delivery.

This establishes readiness for a controlled deployment trial. Remaining
checks include a separate Windows PC with the rebuilt package, LAN HTTPS and
certificate trust, the actual endpoint account and destination filesystem,
and the production export schedule. Upload coverage is the managed retention
gateway. Ordinary browser, email and application transfers need their own
enforcement paths. EDM evaluation requires server connectivity.
