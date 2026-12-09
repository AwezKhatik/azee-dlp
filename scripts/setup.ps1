[CmdletBinding()]
param([string]$Python = 'python', [switch]$SkipFrontend)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$previousLocation = Get-Location
try {
    Set-Location -LiteralPath $projectRoot
    $pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $pythonExe)) {
        & $Python -c 'import sys; assert sys.version_info >= (3, 11), "Python 3.11 or newer is required"'
        if ($LASTEXITCODE -ne 0) { throw 'A suitable Python interpreter is required.' }
        & $Python -m venv (Join-Path $projectRoot '.venv')
        if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
    }
    $lockfile = Join-Path $projectRoot 'backend\requirements.lock.txt'
    if (-not (Test-Path -LiteralPath $lockfile)) { throw 'Pinned backend/requirements.lock.txt is missing; stop and restore the reviewed lockfile.' }
    & $pythonExe -m pip install --require-virtualenv --requirement $lockfile
    if ($LASTEXITCODE -ne 0) { throw 'Pinned Python dependency installation failed.' }
    & $pythonExe -m pip install --require-virtualenv setuptools==80.9.0 wheel==0.45.1
    if ($LASTEXITCODE -ne 0) { throw 'Pinned editable-build tooling installation failed.' }
    & $pythonExe -m pip install --require-virtualenv --no-deps --no-build-isolation --editable (Join-Path $projectRoot 'agent')
    if ($LASTEXITCODE -ne 0) { throw 'Agent installation failed.' }
    & $pythonExe -m pip install --require-virtualenv --no-deps --no-build-isolation --editable (Join-Path $projectRoot 'ocr\client')
    if ($LASTEXITCODE -ne 0) { throw 'Lightweight OCR client installation failed.' }
    & $pythonExe -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Python dependency compatibility check failed.' }
    $stateDirectory = Join-Path $projectRoot '.local'
    New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
    $currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $stateDirectory /inheritance:r /grant:r "${currentIdentity}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restrict local credential storage permissions.' }
    if (-not $SkipFrontend) {
        Set-Location -LiteralPath (Join-Path $projectRoot 'frontend')
        & npm.cmd ci --ignore-scripts
        if ($LASTEXITCODE -ne 0) { throw 'Pinned frontend installation failed.' }
        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) { throw 'Dashboard build failed.' }
    }
    Write-Host 'Azee-DLP setup complete. No monitoring or background services were started.'
    Write-Host 'Run .\scripts\start.ps1 from the project folder, then open http://127.0.0.1:8765.'
} finally {
    Set-Location -LiteralPath $previousLocation.Path
}
