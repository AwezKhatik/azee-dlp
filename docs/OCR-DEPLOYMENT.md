# Offline Windows OCR deployment

## Dashboard agent + OCR download

Endpoints → Enroll endpoint now requests a single `Azee-DLP-Windows-Agent-OCR.zip` containing the personalized connector, an included offline OCR runtime/model archive, and `Start-Azee-DLP.cmd` / `.ps1`. Extract all files into a permanent folder and run **Start-Azee-DLP.cmd** under the Windows account that will run the agent. The launcher verifies the supplied archives and connector, provisions/enables per-user OCR, runs a recognition self-test, then opens the existing consent-based enrollment/monitoring wizard. Do not launch the inner EXE first if OCR has not been set up.

The server uses `AZEE_WINDOWS_AGENT_OCR_PATH` (default `outputs/azee-dlp-endpoint-ocr/Azee-DLP-Endpoint-OCR.zip`) and optional `AZEE_WINDOWS_AGENT_OCR_SHA256`. Missing/invalid runtime packages reject combined downloads instead of silently delivering an agent without OCR. The existing EXE-only API remains compatible for separately managed deployments. Combined downloads are streamed with bounded memory and contain a single-use credential; they are not persisted by the server.

Keep the extracted package folder in place because the OCR configuration references its runtime paths. Existing valid agent enrollment is retained; a revoked enrollment requires the documented reset and a fresh token. The launcher does not authorize folders or start monitoring without the agent wizard's consent, add a service, change global certificate trust, or bypass PowerShell execution policy. `Start-Azee-DLP.ps1 -SetupOnly` runs setup without starting the agent, for administrator validation.

The standalone directory/runtime instructions below remain available for administrators maintaining OCR independently.

The CPU runtime is available as a versioned offline **directory bundle**, not a signed installer or a universal Windows deployment certification. It contains a standalone Python 3.11 interpreter, reviewed inference dependencies, English models and a worker snapshot. It does not contain enrollment tokens, application configuration, monitored files or OCR samples.

## Dashboard release candidate

The default dashboard OCR archive is now version **2026.11.06**. It contains
14,108 manifest files and uses PaddleOCR 3.7.0 on packaged Python 3.11. The
253,423,289-byte ZIP passed CRC verification, and the backend package loader
accepted it at the default path with the following SHA-256 pin.

- ZIP SHA-256 `090877aba6b335b30af353d576284b75c8eca511dd52a96a6637c8566bac0022`
- Runtime manifest SHA-256 `54479d9b731a710ed6234e7a63fe66f3eaf1f7c3cdb4970bd1b8cbe0fba739e2`

If the deployment config pins a digest, set AZEE_WINDOWS_AGENT_OCR_SHA256 to
the approved new value. Deployments using a custom path need the new ZIP at that
path. Preserve the trusted HTTPS and package distribution controls.

### Rebuild and verify

Start with the reviewed offline runtime directory containing venv and models.
Build a new versioned runtime directory and then stage and verify the ZIP. The
builder compares every packaged worker source against the current repository
and generates bootstrap pins from the exact installer and manifest bytes.
It publishes the ZIP after validating the staged archive.

```powershell
.\scripts\package-ocr-runtime.ps1 -RuntimePath C:\Approved\OCR-runtime -Version 2026.11.06
.\.venv\Scripts\python.exe scripts/package-endpoint-ocr.py .local/releases/ocr-2026.11.06 outputs/azee-dlp-endpoint-ocr/Azee-DLP-Endpoint-OCR.zip
.\.venv\Scripts\python.exe scripts/verify-endpoint-ocr-release.py .local/releases/ocr-2026.11.06 outputs/azee-dlp-endpoint-ocr/Azee-DLP-Endpoint-OCR.zip
```

The release verifier uses an isolated local profile. The separate Windows PC
checklist is in OCR_ENFORCEMENT_TEST_MATRIX.md.

## Historical relocated artifact

- Bundle: `.local/releases/ocr-2026.10.26-relocated/`
- Manifest package version: `2026.10.25` (relocated and verified on 26 October 2026).
- Contents: 14,067 listed files, 760,666,054 bytes, excluding the manifest.
- Installer/bootstrap: `.local/releases/Install-Azee-OCR.ps1`
- Manifest digest companion: `.local/releases/ocr-2026.10.26-relocated.manifest.sha256`

Manifest SHA-256:

```text
66f41e92793e445220e5e4a87e272124f70a3cc1197a79244c6972af0dd8f077
```

The manifest and installer must come from a trusted source. Checksums detect corruption and unexpected changes; an attacker replacing both a manifest and payload can generate new checksums. Pin the manifest digest and installer digest through a separately trusted distribution channel. This release has no Authenticode signature. Protect deployed files against modification using operating-system permissions. The runtime watchdog is not a security sandbox.

## Provision an agent-only endpoint

1. Copy the complete bundle directory and trusted bootstrap script to an ordinary directory on the authorized Windows endpoint. Preserve every listed file and relative path. Symbolic links, junctions, reparse points and unexpected files are rejected.
2. Verify the installer and manifest digests against the trusted distribution values before running them.
3. Run the trusted bootstrap script with PowerShell:

```powershell
.\Install-Azee-OCR.ps1 -RuntimePath 'C:\Approved\Azee-OCR' -UserOnly
```

The bootstrap uses native PowerShell to verify the full manifest before executing packaged Python. An agent-only host does not need the application virtual environment or a separate Python installation. Validation then checks the provisioned package/model versions before saving configuration. It downloads nothing and does not enroll an endpoint or authorize a monitoring root.

`-UserOnly` writes `%LOCALAPPDATA%/Azee-DLP/ocr.json` for the current account. Existing toggle and resource-limit preferences are preserved, including a previously disabled OCR setting. A service account needs its own explicitly configured paths and file access; another user's LocalAppData file is not automatically shared.

For this source development project, `scripts/setup-ocr.ps1 -RuntimePath PATH` also updates `.local/ocr.json`. If project configuration is absent, existing per-user preferences are preserved. Configuration is data only. Moving an installed bundle requires rerunning setup with its new path.

Restart the server or connector after provisioning. Server settings and endpoint configuration are independent. A runtime package does not add universal browser/email interception.

## Readiness and failure behavior

When server startup occurs with both local and persisted server OCR enabled, a background check initializes models and recognizes a generated health image in a bounded disposable process. It does not block HTTP startup or change policy enforcement. Disabled OCR skips the check. `AZEE_OCR_STARTUP_CHECK=false` explicitly skips automatic checks, useful for isolated regression runs; explicit administrator checks remain available.

Settings → **Image & document OCR** → **Check OCR readiness** reruns this check. Administrators can read the cached result using GET `/api/ocr/health-check` or run POST `/api/ocr/health-check`. Missing optional client, paths, models, version mismatch, timeout and recognition errors remain not-ready. Audit entries contain result codes, not recognized content.

Readiness establishes model initialization and one synthetic recognition result. It does not establish complete document coverage, arbitrary language accuracy or readiness of remote endpoints. Actual extraction still reports complete, partial or failed coverage; controlled inspection never turns a timeout/unscannable file into a clean result.

## Validation performed

The bundle was moved away from its build path, then its own interpreter ran the real 14-case OCR corpus. Python `sys.prefix` and `sys.base_prefix`, plus Pillow/PDFium/Paddle/PaddleOCR module origins, all resolved inside the relocated bundle. No source venv fallback was used.

14/14 synthetic cases passed, including 13 target-positive files and one negative control: PNG/JPEG/BMP/WebP, rotated and reduced-resolution images, later-frame TIFF/GIF/WebP, scanned/mixed late-page PDF and DOCX/PPTX embedded images. Warm median 0.974 seconds; total 64.644 seconds including startup; sampled worker-tree peak 633.8 MiB. This is a small engineering corpus, not production accuracy/capacity measurement.

Real corrupt PDF/image, cold-start timeout and missing-model checks failed safely. Full Python and native PowerShell manifest verification passed after relocation. Synthetic per-user setup preserved disabled/limit preferences and did not modify live project or user configuration.

Evidence is in `investigations/azee-dlp/reliability-and-accuracy/OCR-*.json` and `OCR-DELIVERY.md`. Only this Windows machine and the reviewed English CPU profile were exercised. Another Windows installation, GPU, multilingual models, signed enterprise rollout and broader documents still require validation. Existing Office/PDF coverage limitations remain documented in OCR.md.

On the development host the isolated per-user bootstrap, real recognition,
two fresh worker starts, missing-model rejection and packaged
mixed-confidence regression passed. The latter uses deterministic injected
recognition scores. The archive manifest and worker sources matched the
verified runtime. The test did not exercise service recovery on a second PC.

The backend streaming implementation embedded the rebuilt OCR-Runtime.zip
byte-for-byte in a generated dashboard download. The nested runtime digest
matched the published pin. The delivery check used local artifacts and a
synthetic unpersonalized stream.

## EasyOCR engine migration

The current source uses EasyOCR 1.7.2 and the English CPU profile. Earlier
PaddleOCR packages and verification results in this document are historical.
Use Python 3.11 and create a separate runtime containing venv and models.
Install torch 2.9.1 and torchvision 0.24.1 from the official PyTorch CPU
wheel index, then install ocr/requirements-cpu.txt in that same environment.

Provision the official EasyOCR CRAFT and English generation 2 model files
(craft_mlt_25k.pth and english_g2.pth) under models. The worker checks both files against the pinned SHA-256 hashes in
ocr/model-hashes.json. Runtime model downloads are disabled.

Configure the new runtime with scripts/setup-ocr.ps1 or build a relocatable
Windows package with scripts/package-ocr-runtime.ps1. Use the archive name
Azee-DLP-Endpoint-EasyOCR.zip when building with scripts/package-endpoint-ocr.py.
Set AZEE_WINDOWS_AGENT_OCR_PATH to the new archive if it lives outside the
default outputs directory. If the server pins a digest, update
AZEE_WINDOWS_AGENT_OCR_SHA256 to the new trusted SHA-256. Restart the server
and enroll or update endpoint packages. Use the readiness self-test before
approving rollout.

The English CPU migration passed local Windows model readiness, 46 OCR
regressions, 32 focused backend tests and 84 frontend tests. The focused
backend tests exercised actual local managed copy and scanned-PDF gateway
retention. The dashboard production build passed. The historical
PaddleOCR accuracy and independent endpoint readiness results do not
transfer to EasyOCR.

[EasyOCR API](https://www.jaided.ai/easyocr/documentation/) · [Official CRAFT model release](https://github.com/JaidedAI/EasyOCR/releases/tag/pre-v1.1.6) · [Official English model release](https://github.com/JaidedAI/EasyOCR/releases/tag/v1.3)

The local dashboard is configured to use the rebuilt EasyOCR connector
and archive under D:/Azee-DLP-EasyOCR/releases. The archive contains 17,080
manifest files and passed ZIP integrity and backend pin validation.

- Archive SHA-256 `63f9f81248be0a66e4aacf5b9d5f99b70e8c81a9d9f26435fdef49c721d34206`
- Manifest SHA-256 `d8cc5b7b0ee3849f0276e1c57ca39953d8e03919fb053738d3e4d6b38fb3eb23`

The Windows development host passed the rebuilt archive bootstrap,
packaged recognition and restart, missing-model rejection, and packaged
mixed-confidence verification. The dashboard stream contained the exact
pinned archive. Separate Windows endpoint deployment remains unverified.
