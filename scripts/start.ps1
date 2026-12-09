[CmdletBinding()]
param([switch]$Worker)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) { throw 'Run scripts/setup.ps1 first.' }
$previousLocation = Get-Location
$previousPythonPath = $env:PYTHONPATH
try {
    Set-Location -LiteralPath $projectRoot
    $lanConfigPath = Join-Path $projectRoot '.local\lan-agent.json'
    if (Test-Path -LiteralPath $lanConfigPath) {
        $lanConfig = Get-Content -LiteralPath $lanConfigPath -Raw | ConvertFrom-Json
        if ($lanConfig.schema_version -ne 1 -or $lanConfig.server_url -notmatch '^https://') { throw 'Invalid LAN agent configuration.' }
        if (-not $env:AZEE_AGENT_SERVER_URL) {
            $env:AZEE_AGENT_SERVER_URL = $lanConfig.server_url
            $env:AZEE_AGENT_CA_CERTIFICATE = $lanConfig.ca_certificate
        }
    }
    # Read data only; never execute a local OCR configuration as PowerShell.
    $ocrConfigPath = Join-Path $projectRoot '.local\ocr.json'
    if (Test-Path -LiteralPath $ocrConfigPath) {
        $ocrConfig = Get-Content -LiteralPath $ocrConfigPath -Raw | ConvertFrom-Json
        foreach ($entry in $ocrConfig.PSObject.Properties) {
            if ($entry.Name -notin @('AZEE_OCR_ENABLED', 'AZEE_OCR_PYTHON', 'AZEE_OCR_WORKER', 'AZEE_OCR_MODELS', 'AZEE_OCR_TIMEOUT_SECONDS', 'AZEE_OCR_MAX_PAGES', 'AZEE_OCR_MAX_FRAMES', 'AZEE_OCR_MAX_PIXELS', 'AZEE_OCR_MAX_TOTAL_PIXELS', 'AZEE_OCR_MAX_FILE_BYTES', 'AZEE_OCR_CPU_THREADS', 'AZEE_OCR_DEVICE', 'AZEE_OCR_PROFILE')) { throw 'Unknown OCR configuration key.' }
            if ($entry.Value -isnot [string]) { throw 'OCR configuration values must be strings.' }
            [Environment]::SetEnvironmentVariable($entry.Name, $entry.Value, 'Process')
        }
    }
    $env:PYTHONPATH = Join-Path $projectRoot 'backend'
    if ($Worker) {
        Write-Host 'Azee-DLP integration worker is running in this terminal. Ctrl+C stops it.'
        & $pythonExe -m azee.worker
    } else {
        if (-not (Test-Path -LiteralPath (Join-Path $projectRoot 'frontend\dist\index.html'))) { throw 'Dashboard build is missing. Run scripts/setup.ps1.' }
        Write-Host 'Azee-DLP will listen at http://127.0.0.1:8765. Ctrl+C stops it.'
        Write-Host 'For default development setup, find your generated password in .local/admin-password.txt after startup.'
        & $pythonExe -m uvicorn 'azee.main:create_app' --factory --host 127.0.0.1 --port 8765 --no-proxy-headers
    }
    if ($LASTEXITCODE -ne 0) { throw "Azee-DLP exited with code $LASTEXITCODE." }
} finally {
    $env:PYTHONPATH = $previousPythonPath
    Set-Location -LiteralPath $previousLocation.Path
}
