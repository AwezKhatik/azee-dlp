import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import pytest


def test_native_bootstrap_hashes_every_file_and_rejects_tampering(tmp_path):
    shell = shutil.which('powershell.exe')
    if not shell:
        pytest.skip('Windows PowerShell required')
    source = (Path(__file__).resolve().parents[2] / 'scripts/setup-ocr.ps1').read_text()
    function = source[source.index('function Test-OcrPackage'):source.index('$project =')]
    runtime = tmp_path / 'runtime'
    runtime.mkdir()
    payload = b'synthetic-original'
    file = runtime / 'fixture.bin'
    file.write_bytes(payload)
    (runtime / 'manifest.json').write_text(json.dumps({'schema_version': 1, 'platform': 'windows-amd64', 'files': [{'file': 'fixture.bin', 'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}]}))
    script = tmp_path / 'verify.ps1'
    script.write_text('param([string]$Root)\n$ErrorActionPreference="Stop"\n' + function + '\nTest-OcrPackage $Root\n')
    command = [shell, '-NoProfile', '-File', str(script), str(runtime)]
    run = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    file.write_bytes(b'synthetic-tampered')
    failed = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert failed.returncode != 0 and 'checksum mismatch' in failed.stderr


def test_python_stdin_preserves_dictionary_quotes_in_windows_powershell(tmp_path):
    shell = shutil.which('powershell.exe')
    if not shell:
        pytest.skip('Windows PowerShell required')
    source = (Path(__file__).resolve().parents[2] / 'scripts/setup-ocr.ps1').read_text()
    assert '$validationCode | & $python -I -B -' in source
    script = tmp_path / 'python-input.ps1'
    script.write_text('param([string]$python)\n$validationCode=\'print({"quoted_key":"quoted_value"}["quoted_key"])\'\n$validationCode | & $python -I -B -\nif($LASTEXITCODE -ne 0){throw "Python validation failed"}\n')
    run = subprocess.run([shell, '-NoProfile', '-File', str(script), sys.executable], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0 and 'quoted_value' in run.stdout, run.stderr


def test_user_configuration_acl_does_not_require_security_privilege(tmp_path):
    import os
    shell = shutil.which('powershell.exe')
    if not shell:
        pytest.skip('Windows PowerShell required')
    source = (Path(__file__).resolve().parents[2] / 'scripts/setup-ocr.ps1').read_text()
    tail = source[source.index("$userDirectory ="):]
    script = tmp_path / 'config-acl.ps1'
    script.write_text('$ErrorActionPreference="Stop"\n$json=\'{"synthetic":true}\'\n'+tail)
    run = subprocess.run([shell, '-NoProfile', '-File', str(script)], env=dict(os.environ, LOCALAPPDATA=str(tmp_path / 'isolated user')), capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    assert json.loads((tmp_path / 'isolated user/Azee-DLP/ocr.json').read_text(encoding='utf-8-sig')) == {'synthetic': True}


@pytest.mark.parametrize('successful', [True, False])
def test_readiness_process_exit_code_is_available_in_windows_powershell(tmp_path, successful):
    shell = shutil.which('powershell.exe')
    if not shell:
        pytest.skip('Windows PowerShell required')
    source = (Path(__file__).resolve().parents[2] / 'agent/windows_bundle/Setup-Endpoint-OCR.ps1').read_text()
    process_block = source[source.index('$startInfo='):]
    probe = tmp_path / 'synthetic readiness.py'
    probe.write_text('import json,sys\nprint(json.dumps({"ready":'+str(successful)+'}))\nsys.exit('+('0' if successful else '1')+')\n')
    script = tmp_path / 'readiness.ps1'
    script.write_text('param([string]$python,[string]$probe)\n$ErrorActionPreference="Stop"\n'+process_block)
    run = subprocess.run([shell, '-NoProfile', '-File', str(script), sys.executable, str(probe)], capture_output=True, text=True, timeout=30)
    if successful:
        assert run.returncode == 0 and 'recognition self-test passed' in run.stdout, run.stderr
    else:
        assert run.returncode != 0 and 'OCR readiness failed' in run.stderr
