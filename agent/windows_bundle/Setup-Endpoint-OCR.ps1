[CmdletBinding()]
param([string]$RuntimePath='')
$ErrorActionPreference='Stop'
$runtime=if($RuntimePath){(Resolve-Path -LiteralPath $RuntimePath).Path}else{Join-Path $PSScriptRoot 'Azee-OCR-runtime'}
$installer=Join-Path $PSScriptRoot 'Install-Azee-OCR.ps1'
$expectedInstaller='8a21fa0a8bf317c91b5525c3f8e6b7360bffc662e5c6517f5aa83e002c5a1ad6'
$expectedManifest='66f41e92793e445220e5e4a87e272124f70a3cc1197a79244c6972af0dd8f077'
if((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedInstaller){throw 'Setup script integrity check failed.'}
if((Get-FileHash -LiteralPath (Join-Path $runtime 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedManifest){throw 'Runtime manifest integrity check failed.'}
& $installer -RuntimePath $runtime -UserOnly
$configPath=Join-Path $env:LOCALAPPDATA 'Azee-DLP/ocr.json'
$config=Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$config.AZEE_OCR_ENABLED='true'
$config | ConvertTo-Json | Set-Content -LiteralPath $configPath -Encoding UTF8
# The synthetic readiness check never reads monitored files or enrollment secrets.
$env:AZEE_OCR_MODELS=Join-Path $runtime 'models'
$env:AZEE_OCR_CPU_THREADS='2'
$env:AZEE_OCR_DEVICE='cpu'
$env:AZEE_OCR_PROFILE='english'
$env:HF_HUB_OFFLINE='1'
$python=Join-Path $runtime 'python/python.exe'
$probe=Join-Path $runtime 'worker/health_probe.py'
$startInfo=[Diagnostics.ProcessStartInfo]::new()
$startInfo.FileName=$python
$startInfo.Arguments='-I -B "'+$probe+'"'
$startInfo.UseShellExecute=$false
$startInfo.CreateNoWindow=$true
$startInfo.RedirectStandardOutput=$true
$startInfo.RedirectStandardError=$true
$probeProcess=[Diagnostics.Process]::new()
$probeProcess.StartInfo=$startInfo
try{
    if(!$probeProcess.Start()){throw 'OCR readiness process could not start.'}
    $stdout=$probeProcess.StandardOutput.ReadToEndAsync()
    $stderr=$probeProcess.StandardError.ReadToEndAsync()
    if(!$probeProcess.WaitForExit(120000)){
        if(!$probeProcess.HasExited){$probeProcess.Kill();$probeProcess.WaitForExit()}
        throw 'OCR readiness timed out. Do not treat images as successfully inspected.'
    }
    $lines=@(($stdout.GetAwaiter().GetResult() -split '\r?\n') | Where-Object { $_ })
    $null=$stderr.GetAwaiter().GetResult()
    $result=$lines[-1] | ConvertFrom-Json
    if($probeProcess.ExitCode -ne 0 -or $result.ready -ne $true){throw 'OCR readiness failed. Check runtime access and endpoint compatibility.'}
    Write-Host 'OCR recognition self-test passed.'
    Write-Host 'OCR is enabled for this Windows account. Restart the agent, then create a NEW image inside an authorized folder.'
}finally{
    $probeProcess.Dispose()
}
