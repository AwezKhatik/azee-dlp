param([string]$Python = "")
$ErrorActionPreference = "Stop"
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
if (-not $Python) { $Python = Join-Path $projectRoot ".venv\Scripts\python.exe" }
if (-not (Test-Path -LiteralPath $Python)) { throw "Run scripts\setup.ps1 first, or provide -Python with a Python 3.11+ executable." }
$buildEnvironment = Join-Path $projectRoot ".local\build-venv"
$buildPython = Join-Path $buildEnvironment "Scripts\python.exe"
if (-not (Test-Path -LiteralPath $buildPython)) {
    & $Python -m venv $buildEnvironment
    if ($LASTEXITCODE -ne 0) { throw "Creating the isolated build environment failed." }
}
# Pin the packager and application dependencies independently of server packages.
& $buildPython -m pip install --only-binary=:all: "pyinstaller==6.22.3" "watchdog==6.0.0" "cryptography==50.0.2" "pypdf==6.21.1" "python-docx==1.2.0" "lxml==6.1.3" "filetype==1.2.0"
if ($LASTEXITCODE -ne 0) { throw "Build dependency installation failed." }
$releasePath = Join-Path $projectRoot ".local\releases"
$buildPath = Join-Path $projectRoot ".local\agent-build"
New-Item -ItemType Directory -Path $releasePath, $buildPath -Force | Out-Null

& $buildPython -m PyInstaller --noconfirm --clean --onefile --console --noupx --name "Azee-DLP-Device-Service" --distpath $releasePath --workpath (Join-Path $buildPath "service-work") --specpath $buildPath --paths (Join-Path $projectRoot "agent\src") (Join-Path $projectRoot "agent\service_entry.py")
if ($LASTEXITCODE -ne 0) { throw "Device-control service build failed." }
$serviceOutput = Join-Path $releasePath 'Azee-DLP-Device-Service.exe'
$serviceDigest = (Get-FileHash -LiteralPath $serviceOutput -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $releasePath 'Azee-DLP-Device-Service.sha256') -Value ($serviceDigest + '  Azee-DLP-Device-Service.exe') -Encoding ascii

& $buildPython -m PyInstaller --noconfirm --clean --onefile --console --noupx --copy-metadata filetype --name "Azee-DLP-Agent" --distpath $releasePath --workpath (Join-Path $buildPath "work") --specpath $buildPath --paths (Join-Path $projectRoot "agent\src") --paths (Join-Path $projectRoot "ocr\client") --hidden-import azee_ocr --collect-submodules watchdog.observers --hidden-import pypdf --hidden-import tkinter --hidden-import tkinter.filedialog --hidden-import tkinter.messagebox --hidden-import tkinter.ttk (Join-Path $projectRoot "agent\windows_entry.py")
if ($LASTEXITCODE -ne 0) { throw "Portable executable build failed." }
$outputFile = Join-Path $releasePath "Azee-DLP-Agent.exe"
$digest = (Get-FileHash -LiteralPath $outputFile -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $releasePath "Azee-DLP-Agent.sha256") -Value ($digest + "  Azee-DLP-Agent.exe") -Encoding ascii
Write-Host "Portable base executable built: $outputFile"
Write-Host "The base has no credentials. The dashboard adds a new expiring, single-use token to each authorized download."
