# OCR managed enforcement test matrix

Use synthetic data only. Run from the repository with the configured local PaddleOCR runtime and model.

```powershell
$env:PYTHONPATH = "$PWD/backend;$PWD/agent/src;$PWD/ocr/client;$PWD/ocr"
$env:AZEE_TEST_REAL_OCR = "1"
.\.venv\Scripts\python.exe -m pytest backend/tests/test_ocr_level3_enforcement.py -q
```

| Scenario | Evidence |
| --- | --- |
| Regex, EDM, and whole-term dictionary all match the screenshot | Real PaddleOCR and authenticated Windows loopback HTTP. The saved block policy matched, and all three masked findings carried OCR locations. |
| Prohibited managed copy | The controlled copy reported it did not copy. The destination file was absent. |
| Prohibited managed upload | The gateway returned HTTP 403 and did not retain the upload. This test used the retention path, without an external destination. |
| Exact same-record EDM | Combining a customer name and a different indexed customer's account allowed the synthetic file through both managed paths. |
| Missing regex or dictionary evidence | Both paths allowed each negative fixture. The actual destination and retained bytes matched the source. |
| Malformed PNG | Both paths reported incomplete inspection and blocked. No destination file or gateway object was created. |
| Ordinary browser uploads, email attachments, and unmanaged copies | Outside this test's supported channels. |
| Clean Windows deployment and second-PC LAN HTTPS | Not verified. |

## Clean-PC checklist

1. Rebuild the runtime and models package from the reviewed sources and verify its manifest, integrity and versions.
2. On a clean Windows PC, install through the current endpoint download and launch under the intended agent account. Verify the OCR readiness probe and agent startup, restart and recovery.
3. Enroll to the server over trusted LAN HTTPS. Verify certificate validation and the latest policy and runtime health.
4. Repeat the positive, negative, cross-record and corrupt scenarios from the endpoint. Verify actual destination absence or byte-identical presence. Review masked incident evidence and the transfer outcome.
5. Repeat with missing models, an exhausted deadline and a disconnected server. Check the configured incomplete-inspection and connectivity behavior.
6. Record Windows, package, engine and model versions and observed behavior before approving deployment.
## Recorded Windows run

All four expected prevention outcomes passed across managed copy and gateway
retention (a matching image and a corrupt image on each path). All six expected
allow outcomes passed (three negative images on each path). The test also
verified the OCR engine version and image count in file simulation.

## Independent Windows LAN verification

Status **NOT VERIFIED**. Run on the separate Windows PC after downloading and
installing the agent bundle over trusted HTTPS. Use the intended Windows
account. Keep the enrolled agent, its authorized test directory, and the lab
policies scoped to synthetic fixtures.

1. Verify the server certificate and bundle digest using the approved trust
   channel. Run Start-Azee-DLP and confirm model readiness and enrollment.
2. Configure synthetic EDM and identifier block policies for both managed
   channels. Prepare matching, benign, cross-record, corrupt and
   mixed-confidence fixtures. Confirm the incomplete-inspection policy is set
   to block for this run.
3. Put a JSON array of scenario objects beside the fixtures. Each object has
   id, channel (copy or upload), file (relative fixture path), expected (block
   or allow), complete (JSON boolean), and optionally detector. For example:

```json
[
  {"id":"edm-image","channel":"copy","file":"edm.png","expected":"block","complete":true,"detector":"edm"},
  {"id":"benign-image","channel":"copy","file":"benign.png","expected":"allow","complete":true},
  {"id":"sensitive-pdf","channel":"upload","file":"sensitive.pdf","expected":"block","complete":true,"detector":"payment_card"},
  {"id":"benign-pdf","channel":"upload","file":"benign.pdf","expected":"allow","complete":true},
  {"id":"corrupt-image","channel":"copy","file":"corrupt.png","expected":"block","complete":false}
]
```

4. Run the verification script in PowerShell 7:

```powershell
.\scripts\Test-OcrEndpointDeployment.ps1 -Server https://dlp.lab.example:8765 -AgentExecutable C:\Approved\Azee-DLP-Agent.exe -Cases C:\Approved\fixtures\cases.json
```

5. Isolate the lab endpoint from the server and run with -Offline and a
   separate copy scenario whose expected value is unavailable. Reconnect,
   rerun the online checks, and verify queued event delivery. Separately
   simulate unavailable OCR using an isolated test account and rerun a copy
   scenario expecting block with complete false.
6. Restart the agent under the intended account. Where the optional device
   service is installed, verify its service recovery separately. Confirm
   policy versions, incident evidence and actual transfer outcome in the
   dashboard. For mixed confidence, confirm reliable findings remain visible
   and nearby fields across the unreadable boundary do not qualify.
7. Record build and package hashes, Windows edition and version, model
   readiness, timestamps and the pass/fail output. Gateway checks cover
   retained objects. Use only synthetic originals and allow test objects to
   expire under the lab retention settings.

## Packaged worker enforcement run

The focused suite used the rebuilt runtime directory on the development
host. IDM blocked both managed paths for the qualifying scanned passage and
for a rotated, reflowed version. Short excerpts and unrelated documents
were allowed on both paths. Corrupt image extraction reported incomplete
and blocked both paths. Same-record EDM blocked the upright structured
sample. Wrong digits, misleading cross-record columns and split account
digits were allowed. The rotated structured test accepts a verified
fail-closed outcome when inspection is incomplete and otherwise requires
a same-record match. The accuracy benchmark separately records misses on
matching names and numbers placed in separate columns.

The packaged runtime also passed a separate raster PDF gateway test.
The sensitive PDF returned HTTP 403 with a page-one OCR finding and no
retained object. The benign PDF was downloaded from gateway retention and
matched the original bytes.
