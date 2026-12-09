param([Parameter(Mandatory=$true)][string]$ImagePath)
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$config = Get-Content -LiteralPath (Join-Path $project '.local/ocr.json') -Raw | ConvertFrom-Json
$env:AZEE_OCR_ENABLED = 'true'
$env:AZEE_OCR_PYTHON = $config.AZEE_OCR_PYTHON
$env:AZEE_OCR_WORKER = $config.AZEE_OCR_WORKER
$env:AZEE_OCR_MODELS = $config.AZEE_OCR_MODELS
$env:AZEE_OCR_TEST_IMAGE = (Resolve-Path -LiteralPath $ImagePath).Path
$env:PYTHONPATH = Join-Path $project 'ocr/client'
# Display status only; avoid printing extracted sensitive text to the terminal.
& (Join-Path $project '.venv/Scripts/python.exe') -c 'from pathlib import Path; import os,json; from azee_ocr import extract_document; p=Path(os.environ["AZEE_OCR_TEST_IMAGE"]); r=extract_document(p.read_bytes(),p.name); print(json.dumps({"inspection_status":r["inspection_status"],"engine":r["engine"],"coverage":r["coverage"],"failures":r["failures"]})); raise SystemExit(0 if r["inspection_status"]=="inspected" else 1)'
if ($LASTEXITCODE -ne 0) { throw 'OCR smoke inspection failed.' }
