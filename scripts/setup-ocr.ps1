param([Parameter(Mandatory=$true)][string]$RuntimePath, [switch]$UserOnly)
$ErrorActionPreference = 'Stop'
function Test-OcrPackage([string]$Root) {
    # Native bootstrap verification: an agent-only host need not have app Python.
    $rootPath = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Root).Path)
    $prefix = $rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $manifestPath = Join-Path $rootPath 'manifest.json'
    $manifestItem = Get-Item -LiteralPath $manifestPath -Force
    $ancestor = Get-Item -LiteralPath $rootPath -Force
    while ($ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe package ancestor link.' }
        $ancestor = $ancestor.Parent
    }
    if (($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $manifestItem.Length -gt 8MB) { throw 'Unsafe package manifest.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.schema_version -ne 1 -or $manifest.platform -ne 'windows-amd64') { throw 'Unsupported package manifest.' }
    if (!$manifest.files -or $manifest.files.Count -gt 50000) { throw 'Package file budget exceeded.' }
    $listed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $inventory = [Collections.Generic.List[IO.FileSystemInfo]]::new()
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force | ForEach-Object {
        if ($inventory.Count -ge 50000) { throw 'Package inventory budget exceeded.' }
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe package link.' }
        $inventory.Add($_)
    }
    [long]$totalBytes = 0
    foreach ($entry in $manifest.files) {
        $relative = [string]$entry.file
        if ([IO.Path]::IsPathRooted($relative) -or $relative.Contains(':') -or (($relative -split '[/\\]') -contains '..')) { throw 'Unsafe package path.' }
        $path = [IO.Path]::GetFullPath((Join-Path $rootPath $relative))
        if (!$path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or !$listed.Add($path) -or $entry.sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Unsafe package manifest.' }
        if (($entry.bytes -isnot [long] -and $entry.bytes -isnot [int]) -or $entry.bytes -lt 0 -or $entry.bytes -gt 2GB) { throw 'Package file byte budget exceeded.' }
        $totalBytes += $entry.bytes
        if ($totalBytes -gt 3GB) { throw 'Package total byte budget exceeded.' }
        $item = [IO.FileInfo]::new($path)
        if (!$item.Exists -or $item.Length -ne $entry.bytes) { throw 'Package checksum mismatch.' }
        $hasher = [Security.Cryptography.SHA256]::Create()
        $stream = [IO.File]::OpenRead($path)
        try { $digest = [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-', '') }
        finally { $stream.Dispose(); $hasher.Dispose() }
        if ($digest -ne $entry.sha256) { throw 'Package checksum mismatch.' }
    }
    $actual = @($inventory | Where-Object { !$_.PSIsContainer -and $_.FullName -ne $manifestPath })
    if ($actual.Count -ne $listed.Count -or ($actual | Where-Object { !$listed.Contains($_.FullName) })) { throw 'Unexpected package files.' }
    Write-Host "Offline OCR package integrity verified ($($listed.Count) files)."
}
$project = Split-Path $PSScriptRoot -Parent
$runtime = (Resolve-Path -LiteralPath $RuntimePath).Path
$python = Join-Path $runtime 'venv/Scripts/python.exe'
$models = Join-Path $runtime 'models'
$worker = Join-Path $project 'ocr/worker.py'
if (Test-Path -LiteralPath (Join-Path $runtime 'manifest.json')) {
    # A trusted PowerShell verifies every byte before running packaged code.
    Test-OcrPackage $runtime
    $python=Join-Path $runtime 'python/python.exe'
    $worker=Join-Path $runtime 'worker/worker.py'
}
if (!(Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Reviewed Python 3.11 OCR runtime not found.' }
$env:AZEE_OCR_MODELS = $models
$env:AZEE_OCR_WORKER = $worker
$validationCode = 'import os,runpy; w=runpy.run_path(os.environ["AZEE_OCR_WORKER"]); w["verify_models"](w["Path"](os.environ["AZEE_OCR_MODELS"])); w["verify_runtime"]()'
# Standard input preserves quotes in Windows PowerShell 5 as well as PowerShell 7.
$validationCode | & $python -I -B -
if ($LASTEXITCODE -ne 0) { throw 'OCR runtime or model validation failed; configuration was not saved.' }
$values = @{ AZEE_OCR_ENABLED='true'; AZEE_OCR_PYTHON=$python; AZEE_OCR_WORKER=$worker; AZEE_OCR_MODELS=$models }
$previousConfig=Join-Path $project '.local/ocr.json'
if ($UserOnly -or !(Test-Path -LiteralPath $previousConfig)) { $previousConfig=Join-Path $env:LOCALAPPDATA 'Azee-DLP/ocr.json' }
if (Test-Path -LiteralPath $previousConfig) {
    $previous=Get-Content -LiteralPath $previousConfig -Raw | ConvertFrom-Json
    foreach ($key in @('AZEE_OCR_ENABLED','AZEE_OCR_TIMEOUT_SECONDS','AZEE_OCR_MAX_PAGES','AZEE_OCR_MAX_FRAMES','AZEE_OCR_MAX_PIXELS','AZEE_OCR_MAX_TOTAL_PIXELS','AZEE_OCR_MAX_FILE_BYTES','AZEE_OCR_CPU_THREADS','AZEE_OCR_DEVICE','AZEE_OCR_PROFILE')) {
        if ($previous.$key -is [string]) { $values[$key]=$previous.$key }
    }
}
$json = $values | ConvertTo-Json
if (!$UserOnly) {
    New-Item -ItemType Directory -Force (Join-Path $project '.local') | Out-Null
    $json | Set-Content -LiteralPath (Join-Path $project '.local/ocr.json') -Encoding UTF8
}
$userDirectory = Join-Path $env:LOCALAPPDATA 'Azee-DLP'
New-Item -ItemType Directory -Force $userDirectory | Out-Null
$userConfig = Join-Path $userDirectory 'ocr.json'
$json | Set-Content -LiteralPath $userConfig -Encoding UTF8
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
# Update only the DACL; Windows PowerShell Set-Acl can request SACL privileges
# that ordinary endpoint accounts do not possess.
& (Join-Path $env:SystemRoot 'System32/icacls.exe') $userConfig /inheritance:r /grant:r "${identity}:F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to protect per-user OCR configuration permissions.' }
Write-Host 'Reviewed local OCR runtime configured. Restart Azee-DLP to load it. No packages or models were downloaded.'
