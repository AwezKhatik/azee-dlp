[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$connector=Join-Path $PSScriptRoot 'Azee-DLP-Connect.exe'
$service=Join-Path $PSScriptRoot 'Azee-DLP-Device-Service.exe'
foreach($entry in @(@($connector,'__AGENT_SHA256__'),@($service,'__SERVICE_SHA256__'),@((Join-Path $PSScriptRoot 'Start-Azee-DLP.ps1'),'__START_SCRIPT_SHA256__'))) {
 $item=Get-Item -LiteralPath $entry[0] -Force
 while($item) {
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Setup folders must not contain symbolic links or junctions.'}
  $item=if($item -is [IO.DirectoryInfo]){$item.Parent}else{$item.Directory}
 }
 if((Get-FileHash -LiteralPath $entry[0] -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry[1]){throw 'Setup integrity check failed. Download a fresh package.'}
}
Write-Host 'Preparing OCR for this Windows account. Administrator approval is requested separately for device controls.'
& (Join-Path $PSScriptRoot 'Start-Azee-DLP.ps1') -SetupOnly
Write-Host 'Review enrollment and authorized folders. Setup offers an automatic device-control service with one administrator approval.'
& $connector --setup
if($LASTEXITCODE -ne 0){throw 'Setup did not complete. Review the connector message.'}
