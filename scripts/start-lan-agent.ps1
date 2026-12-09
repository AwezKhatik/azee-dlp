[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$config=Get-Content -LiteralPath (Join-Path $projectRoot '.local/lan-agent.json') -Raw | ConvertFrom-Json
if ($config.schema_version -ne 1 -or $config.host -notmatch '^(10\.|172\.|192\.168\.)' -or $config.port -lt 1024 -or $config.port -gt 65535) { throw 'Invalid LAN agent configuration.' }
foreach($key in @('ssl_keyfile','ssl_certfile','ca_certificate')) {if(!(Test-Path -LiteralPath $config.$key -PathType Leaf)){throw 'LAN certificate files missing.'}}
$env:PYTHONPATH=Join-Path $projectRoot 'backend'
$env:AZEE_AGENT_SERVER_URL=$config.server_url
$env:AZEE_AGENT_CA_CERTIFICATE=$config.ca_certificate
$env:AZEE_OCR_STARTUP_CHECK='false'
Push-Location -LiteralPath $projectRoot
try {
    Write-Host ('Agent-only HTTPS endpoint: '+$config.server_url)
    & (Join-Path $projectRoot '.venv/Scripts/python.exe') -m uvicorn 'azee.agent_gateway:create_agent_app' --factory --host $config.host --port $config.port --ssl-keyfile $config.ssl_keyfile --ssl-certfile $config.ssl_certfile --no-proxy-headers
    if($LASTEXITCODE -ne 0){throw 'LAN agent endpoint stopped.'}
} finally { Pop-Location }
