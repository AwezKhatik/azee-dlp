#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri]$Server,
    [Parameter(Mandatory)][string]$AgentExecutable,
    [Parameter(Mandatory)][string]$Cases,
    [string]$AgentConfig = (Join-Path $HOME '.azee-dlp/agent.json'),
    [switch]$Offline
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($Server.Scheme -ne 'https' -or $Server.IsLoopback -or $Server.UserInfo -or
    $Server.AbsolutePath -ne '/' -or $Server.Query -or $Server.Fragment) {
    throw 'Use the trusted HTTPS LAN server origin.'
}
$origin = $Server.GetLeftPart([UriPartial]::Authority)
$agent = (Get-Item -LiteralPath $AgentExecutable).FullName
$config = (Get-Item -LiteralPath $AgentConfig).FullName
$settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
if ([uri]$settings.server -ne $Server) { throw 'The enrolled agent uses a different server.' }
Remove-Variable settings
$casesFile = Get-Item -LiteralPath $Cases
$checks = @(Get-Content -LiteralPath $casesFile.FullName -Raw | ConvertFrom-Json)
if (!$checks.Count) { throw 'The scenario file has no checks.' }
foreach ($check in $checks) {
    if ($check.id -cnotmatch '^[a-z0-9-]{1,64}$' -or
        $check.channel -notin @('copy', 'upload') -or
        $check.expected -notin @('block', 'allow', 'unavailable') -or
        ($check.expected -eq 'unavailable') -ne [bool]$Offline -or
        ($Offline -and $check.channel -ne 'copy') -or
        (!$Offline -and $check.complete -isnot [bool]) -or
        ($check.detector -and $check.detector -cnotmatch '^[a-z0-9_-]{1,64}$')) {
        throw 'A scenario has invalid metadata for this mode.'
    }
}
if (!$Offline) {
    $heartbeat = & $agent --config $config heartbeat 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Endpoint heartbeat failed. Check enrollment and HTTPS trust.' }
    $sync = ($heartbeat | Out-String) | ConvertFrom-Json
    if ($sync.policy_sync_status -ne 'current') { throw 'The endpoint policy is not current.' }
    [pscustomobject]@{ check = 'policy-sync'; passed = $true; version = $sync.cached_policy_version }
    if (@($checks | Where-Object channel -eq 'upload').Count) {
        $token = Read-Host 'Enter a short-lived analyst API bearer token for gateway tests' -AsSecureString
    }
}
$destinationRoot = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('azee-ocr-lab-' + [guid]::NewGuid()))
$failed = $false
try {
    foreach ($check in $checks) {
        $passed = $false
        $decision = $null
        $observed = 'unverified'
        $destination = Join-Path $destinationRoot.FullName ([guid]::NewGuid().ToString() + '.lab')
        try {
            $samplePath = Join-Path $casesFile.DirectoryName ([string]$check.file)
            $sample = Get-Item -LiteralPath $samplePath
            if ($sample.PSIsContainer) { throw 'A fixture must be a file.' }
            if ($check.channel -eq 'copy') {
                $output = & $agent --config $config controlled-copy $sample.FullName $destination 2>&1
                $code = $LASTEXITCODE
                $exists = Test-Path -LiteralPath $destination -PathType Leaf
                if ($check.expected -eq 'unavailable') {
                    $passed = $code -eq 1 -and !$exists -and
                        ($output | Out-String).Trim() -eq 'Agent stopped: No authoritative decision available; transfer denied'
                    if ($passed) { $observed = 'no-authoritative-decision' }
                } else {
                    $result = ($output | Out-String) | ConvertFrom-Json
                    $decision = $result.decision
                    if ($check.expected -eq 'block') {
                        $passed = $code -eq 2 -and !$exists -and $result.copied -eq $false
                        if ($passed) { $observed = 'destination-absent' }
                    } elseif ($code -eq 0 -and $exists -and $result.copied -eq $true) {
                        $passed = (Get-FileHash -LiteralPath $destination).Hash -eq (Get-FileHash -LiteralPath $sample.FullName).Hash
                        if ($passed) { $observed = 'destination-hash-matched' }
                    }
                }
            } else {
                $response = Invoke-WebRequest -Uri "$origin/api/gateway/upload" -Method Post -Authentication Bearer -Token $token `
                    -Form @{ file = $sample; retain = 'true' } -SkipHttpErrorCheck -MaximumRedirection 0 -TimeoutSec 180
                $decision = $response.Content | ConvertFrom-Json
                if ($check.expected -eq 'block') {
                    $passed = $response.StatusCode -eq 403 -and $decision.retained -eq $false -and !$decision.object_id
                    if ($passed) { $observed = 'no-retained-object' }
                } elseif ($response.StatusCode -eq 200 -and $decision.retained -eq $true -and $decision.object_id -match '^[a-zA-Z0-9_-]{1,100}$') {
                    Invoke-WebRequest -Uri "$origin/api/uploads/$($decision.object_id)" -Authentication Bearer -Token $token `
                        -OutFile $destination -MaximumRedirection 0 -TimeoutSec 180
                    $passed = (Get-FileHash -LiteralPath $destination).Hash -eq (Get-FileHash -LiteralPath $sample.FullName).Hash
                    if ($passed) { $observed = 'retained-hash-matched' }
                }
            }
            if (!$Offline) {
                $passed = $passed -and $decision.action -eq $check.expected -and $decision.inspection_complete -eq $check.complete
                if ($check.detector) {
                    $passed = $passed -and ($check.detector -in @($decision.findings | ForEach-Object detector))
                }
            }
        } catch {
            # Responses and exceptions can contain local paths or confidential diagnostic material.
            $passed = $false
        } finally {
            if (Test-Path -LiteralPath $destination -PathType Leaf) { Remove-Item -LiteralPath $destination }
        }
        [pscustomobject]@{ check = $check.id; passed = $passed; observed = $observed }
        if (!$passed) { $failed = $true }
    }
} finally {
    Remove-Item -LiteralPath $destinationRoot.FullName
}
if ($failed) { throw 'One or more OCR deployment scenarios failed.' }
