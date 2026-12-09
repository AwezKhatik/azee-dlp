[CmdletBinding()]
param([switch]$SetupOnly)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$expectedOcrHash = '__OCR_PACKAGE_SHA256__'
$expectedSetupHash = '__OCR_SETUP_SHA256__'
$expectedAgentHash = '__AGENT_SHA256__'
$archive = Join-Path $PSScriptRoot 'OCR-Runtime.zip'
$destination = Join-Path $PSScriptRoot 'OCR'
$connector = Join-Path $PSScriptRoot 'Azee-DLP-Connect.exe'

function Assert-NoLinks([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Package folders must not contain symbolic links or junctions.' }
        $item = if ($item -is [IO.DirectoryInfo]) { $item.Parent } else { $item.Directory }
    }
}
function Assert-Digest([string]$Path, [string]$Expected) {
    Assert-NoLinks $Path
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Expected) { throw 'Package integrity check failed. Download a fresh package from the administrator.' }
}

Assert-NoLinks $PSScriptRoot
Assert-Digest $archive $expectedOcrHash
Assert-Digest $connector $expectedAgentHash
$marker = Join-Path $destination '.azee-ocr-package.sha256'
if (Test-Path -LiteralPath $destination) {
    Assert-NoLinks $destination
    if (!(Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'An unrecognized OCR folder already exists. Extract this download into a new permanent folder and retry.' }
    Assert-NoLinks $marker
    if ((Get-Content -LiteralPath $marker -Raw).Trim() -ne $expectedOcrHash) { throw 'The OCR folder belongs to a different package. Extract this download into a new permanent folder.' }
} else {
    Write-Host 'Preparing the included offline OCR runtime. Keep this folder in place after setup.'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $destination)
    # A partial extraction has no marker and is never silently reused.
    $expectedOcrHash | Set-Content -LiteralPath $marker -Encoding Ascii
}
$setup = Join-Path $destination 'Setup-Endpoint-OCR.ps1'
Assert-Digest $setup $expectedSetupHash
Write-Host 'Verifying and enabling OCR for this Windows account. No models are downloaded.'
& { Set-StrictMode -Off; & $setup }
if ($SetupOnly) { Write-Host 'Included OCR setup completed. Agent startup was not requested.'; return }
Write-Host 'Opening the visible agent. Review the server, authorized folders and monitoring consent.'
& $connector
if ($LASTEXITCODE -ne 0) { throw 'The agent stopped with an error. Review the displayed connection message.' }
