[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if(!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Open PowerShell as Administrator on the server computer, then run this script. It adds one subnet-scoped HTTPS rule; it never disables the firewall.'}
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$config=Get-Content -LiteralPath (Join-Path $projectRoot '.local/lan-agent.json') -Raw | ConvertFrom-Json
if($config.schema_version -ne 1 -or $config.host -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or $config.subnet -notmatch '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$' -or $config.port -lt 1024 -or $config.port -gt 65535){throw 'Invalid LAN rule configuration.'}
$name='Azee-DLP-Agent-LAN-HTTPS'
$bound=Get-NetIPAddress -IPAddress $config.host -AddressFamily IPv4 -ErrorAction Stop
$pythonExe=Join-Path $projectRoot '.venv/Scripts/python.exe'
$actualSubnet=(& $pythonExe -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1]+"/"+sys.argv[2],strict=False))' $config.host ([string]$bound.PrefixLength)).Trim()
if($config.subnet -ne $actualSubnet){throw 'Configured subnet does not match the server network interface.'}
$pythonProgram=(& $pythonExe -c 'import sys;print(sys._base_executable)').Trim()
if(!(Test-Path -LiteralPath $pythonProgram -PathType Leaf)){throw 'Listening Python runtime unavailable.'}
$existing=Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
if($existing){throw 'A rule with this name already exists. Review it before changing the LAN address or port.'}
New-NetFirewallRule -Name $name -DisplayName 'Azee-DLP agent HTTPS (local subnet only)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $config.port -LocalAddress $config.host -RemoteAddress $config.subnet -Profile Any -Program $pythonProgram | Out-Null
Write-Host ('Allowed agent HTTPS only at '+$config.server_url+' from '+$config.subnet+'.')
