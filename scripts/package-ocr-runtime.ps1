param([Parameter(Mandatory=$true)][string]$RuntimePath, [string]$Version='2026.10.25', [string]$OutputPath)
$ErrorActionPreference='Stop'
$project=Split-Path $PSScriptRoot -Parent
if (!$OutputPath) { $OutputPath=Join-Path $project ".local/releases/ocr-$Version" }
$runtime=(Resolve-Path -LiteralPath $RuntimePath).Path
$builder=Join-Path $project 'ocr/package_runtime.py'
& (Join-Path $runtime 'venv/Scripts/python.exe') -I $builder --runtime $runtime --output $OutputPath --version $Version
if ($LASTEXITCODE -ne 0) { throw 'OCR package build failed' }
