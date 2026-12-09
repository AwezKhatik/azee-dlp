"""Offline OCR and personalized agent share one bounded, private download."""
import hashlib
import io
import json
import struct
import threading
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from azee.db import Enrollment, Audit
from azee.security import hash_token
from azee.installer import ocr_package, stream_ocr_bundle, service_package, trailer, setup_assets as reviewed_setup_assets
from sqlalchemy import select
from test_platform import system
from test_remote_installer import setup_template


@pytest.fixture(autouse=True)
def install_assets(monkeypatch):
    # Never execute downloaded fixture scripts or synthetic PE files.
    scripts = {"Setup-Azee-DLP.ps1": b"# synthetic-only __SERVICE_SHA256__ __AGENT_SHA256__ __OCR_PACKAGE_SHA256__ __OCR_SETUP_SHA256__ __START_SCRIPT_SHA256__", "Setup-Azee-DLP.cmd": b"@rem synthetic-only"}
    monkeypatch.setattr("azee.main.setup_assets", lambda: scripts)
    monkeypatch.setattr("azee.installer.setup_assets", lambda: scripts)
    return scripts


def service(tmp_path, app=None):
    path = tmp_path / "service.exe"
    path.write_bytes(b"MZ" + b"synthetic-never-execute" * 100)
    if app:
        app.state.settings.windows_agent_service_path = str(path)
    return service_package(path)


def kit(tmp_path, extra=None):
    path = tmp_path / 'ocr.zip'
    files = {
        'Setup-Endpoint-OCR.ps1': b'Write-Host "Synthetic setup: never execute this fixture"',
        'Install-Azee-OCR.ps1': b'# synthetic bootstrap',
        'Azee-OCR-runtime/manifest.json': b'{"synthetic":true}',
        'Azee-OCR-runtime/python/python.exe': b'synthetic-not-executable-' * 100,
        'Azee-OCR-runtime/worker/worker.py': b'# synthetic worker',
        'Azee-OCR-runtime/worker/health_probe.py': b'# synthetic probe',
    }
    files.update(extra or {})
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            info.filename = name  # Keep deliberately unsafe fixture separators.
            archive.writestr(info, data)
    return path


def test_single_download_contains_runtime_and_existing_overlay(system, tmp_path):
    app, client, headers = system
    setup_template(app, tmp_path)
    device_service = service(tmp_path, app)
    runtime = kit(tmp_path)
    app.state.settings.windows_agent_ocr_path = str(runtime)
    app.state.settings.windows_agent_ocr_sha256 = hashlib.sha256(runtime.read_bytes()).hexdigest()
    metadata = client.get('/api/endpoints/installer', headers=headers).json()
    assert metadata['ocr_available'] and metadata['ocr_package_bytes'] == runtime.stat().st_size
    assert metadata['service_available'] is True
    token = client.post('/api/endpoints/enrollment', headers=headers, json={}).json()['token']
    response = client.post('/api/endpoints/installer', headers=headers, json={
        'token': token, 'include_ocr': True, 'server_url': 'https://dlp.example.test', 'target': 'remote'})
    assert response.status_code == 200
    assert response.headers['content-type'] == 'application/zip'
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['content-disposition'].endswith('Azee-DLP-Windows-Agent-OCR.zip"')
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        assert set(archive.namelist()) == {'OCR-Runtime.zip', 'Azee-DLP-Connect.exe', 'Start-Azee-DLP.cmd', 'Start-Azee-DLP.ps1', 'READ-ME.txt', 'Setup-Azee-DLP.ps1', 'Setup-Azee-DLP.cmd', 'Azee-DLP-Device-Service.exe'}
        assert archive.read('OCR-Runtime.zip') == runtime.read_bytes()
        binary = archive.read('Azee-DLP-Connect.exe')
        size = struct.unpack('>I', binary[-12:-8])[0]
        payload = json.loads(binary[-12-size:-12])
        assert payload['token'] == token and payload['server_url'] == 'https://dlp.example.test'
        assert payload['version'] == 3 and payload['service_sha256'] == device_service.sha256
        assert archive.read('Azee-DLP-Device-Service.exe') == device_service.path.read_bytes()
        script = archive.read('Start-Azee-DLP.ps1').decode()
        assert '__OCR_' not in script and '__AGENT_' not in script
        assert hashlib.sha256(binary).hexdigest() in script
        assert hashlib.sha256(runtime.read_bytes()).hexdigest() in script
        setup = archive.read('Setup-Azee-DLP.ps1').decode()
        assert '__' not in setup
        assert device_service.sha256 in setup
        assert hashlib.sha256(binary).hexdigest() in setup
        assert hashlib.sha256(script.encode()).hexdigest() in setup
        assert '& $setup' in script and script.index('& $setup') < script.index('& $connector')
        assert 'SetupOnly' in script and 'ZipFile]::ExtractToDirectory' in script
        command = archive.read('Start-Azee-DLP.cmd').decode()
        assert 'ExecutionPolicy' not in command and 'powershell.exe -NoProfile -File' in command
        assert 'silently replaces' in archive.read('READ-ME.txt').decode()
    with app.state.factory() as db:
        assert db.get(Enrollment, hash_token(token)).used is False
        assert token not in str([(row.action, row.resource) for row in db.scalars(select(Audit))])


def test_unavailable_ocr_never_silently_returns_exe_or_consumes_token(system, tmp_path):
    app, client, headers = system
    setup_template(app, tmp_path)
    app.state.settings.windows_agent_ocr_path = str(tmp_path / 'missing.zip')
    token = client.post('/api/endpoints/enrollment', headers=headers, json={}).json()['token']
    result = client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'include_ocr': True})
    assert result.status_code == 503 and 'OCR' in result.json()['detail']
    assert client.get('/api/endpoints/installer', headers=headers).json()['ocr_available'] is False
    assert client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'server_url': 'http://127.0.0.1:8765'}).content.startswith(b'MZ')
    with app.state.factory() as db:
        assert not db.get(Enrollment, hash_token(token)).used


def test_missing_service_or_setup_fails_before_download_issuance(system, tmp_path, monkeypatch):
    app, client, headers = system
    setup_template(app, tmp_path)
    app.state.settings.windows_agent_ocr_path = str(kit(tmp_path))
    app.state.settings.windows_agent_service_path = str(tmp_path / 'missing-service.exe')
    token = client.post('/api/endpoints/enrollment', headers=headers, json={}).json()['token']
    body = {'token': token, 'include_ocr': True}
    assert client.get('/api/endpoints/installer', headers=headers).json()['service_available'] is False
    response = client.post('/api/endpoints/installer', headers=headers, json=body)
    assert response.status_code == 503 and 'service' in response.json()['detail']
    service(tmp_path, app)
    monkeypatch.setattr('azee.main.setup_assets', lambda: None)
    assert client.post('/api/endpoints/installer', headers=headers, json=body).status_code == 503
    with app.state.factory() as db:
        assert not db.get(Enrollment, hash_token(token)).used
        assert not list(db.scalars(select(Audit).where(Audit.action == 'endpoint.installer_download_issued')))
    # Explicit legacy downloads retain v1/v2 and never claim service installation.
    legacy = client.post('/api/endpoints/installer', headers=headers, json=body | {'include_ocr': False, 'server_url': 'http://127.0.0.1:8765'})
    assert legacy.status_code == 200 and legacy.content.startswith(b'MZ')
    size = struct.unpack('>I', legacy.content[-12:-8])[0]
    payload = json.loads(legacy.content[-12-size:-12])
    assert payload['version'] == 1 and 'service_sha256' not in payload


def test_service_artifact_validation_and_tampering(tmp_path):
    artifact = service(tmp_path)
    assert artifact and service_package(artifact.path, artifact.sha256)
    assert service_package(artifact.path, '0' * 64) is None
    assert service_package(artifact.path, 'invalid') is None
    runtime = kit(tmp_path)
    package = ocr_package(runtime)
    base = tmp_path / 'base.exe'
    base.write_bytes(b'MZ' + b'x' * 2048)
    artifact.path.write_bytes(b'MZ' + b'changed' * 300)
    with pytest.raises(RuntimeError, match='Windows agent package streaming failed'):
        b''.join(stream_ocr_bundle(base, b'synthetic-overlay', package, artifact))
    artifact.path.write_bytes(b'not-a-windows-binary' * 100)
    assert service_package(artifact.path) is None
    artifact.path.write_bytes(b'MZ' + b'x' * 2048 + trailer('fixture', 'http://127.0.0.1', '2099', 'fixture'))
    assert service_package(artifact.path) is None


def test_reviewed_setup_templates_are_rendered_without_execution(tmp_path):
    scripts = reviewed_setup_assets()
    assert scripts is not None
    runtime = kit(tmp_path)
    base = tmp_path / 'base.exe'
    base.write_bytes(b'MZ' + b'synthetic-never-execute' * 100)
    artifact = service(tmp_path)
    contents = b''.join(stream_ocr_bundle(base, b'synthetic-overlay', ocr_package(runtime), artifact, scripts))
    with zipfile.ZipFile(io.BytesIO(contents)) as archive:
        assert archive.testzip() is None
        setup = archive.read('Setup-Azee-DLP.ps1').decode()
        assert '__AGENT_SHA256__' not in setup and '__SERVICE_SHA256__' not in setup
        assert '__START_SCRIPT_SHA256__' not in setup
        assert artifact.sha256 in setup
        assert hashlib.sha256(archive.read('Start-Azee-DLP.ps1')).hexdigest() in setup
        assert hashlib.sha256(archive.read('Azee-DLP-Connect.exe')).hexdigest() in setup
        assert '--setup' in setup and '-SetupOnly' in setup
        assert 'ExecutionPolicy' not in archive.read('Setup-Azee-DLP.cmd').decode()


def test_ocr_package_rejects_missing_entries_checksum_and_unsafe_names(tmp_path):
    path = kit(tmp_path)
    assert ocr_package(path) is not None
    assert ocr_package(path, '0' * 64) is None
    assert ocr_package(path, 'invalid-digest') is None
    for name in ['../escape.ps1', '/absolute', 'C:/windows', 'back\\slash']:
        path = kit(tmp_path, {name: b'unsafe'})
        assert ocr_package(path) is None, name
    with zipfile.ZipFile(path, 'w') as archive:
        archive.writestr('incomplete.txt', b'x' * 2048)
    assert ocr_package(path) is None


def test_cancelled_stream_stops_producer_and_limits_chunk_memory(tmp_path):
    runtime = kit(tmp_path, {'Azee-OCR-runtime/large.bin': b'x' * (4 * 1024 * 1024)})
    base = tmp_path / 'base.exe'
    base.write_bytes(b'MZ' + b'x' * 2048)
    package = ocr_package(runtime)
    stream = stream_ocr_bundle(base, b'synthetic-overlay', package, service(tmp_path))
    first = next(stream)
    assert 0 < len(first) <= 64 * 1024
    stream.close()
    assert not any(thread.is_alive() and thread.name == 'azee-agent-ocr-download' for thread in threading.enumerate())


def test_asgi_disconnect_closes_bundle_producer(tmp_path):
    import asyncio
    from azee.installer import BundleDownloadResponse
    runtime = kit(tmp_path, {'Azee-OCR-runtime/large.bin': b'x' * (4 * 1024 * 1024)})
    base = tmp_path / 'base.exe'
    base.write_bytes(b'MZ' + b'x' * 2048)
    response = BundleDownloadResponse(stream_ocr_bundle(base, b'synthetic-overlay', ocr_package(runtime), service(tmp_path)))
    async def exercise():
        async def receive():
            await asyncio.sleep(100)
        async def send(message):
            if message['type'] == 'http.response.body':
                raise OSError('synthetic client disconnected')
        with pytest.raises(Exception):
            await response({'type': 'http', 'asgi': {'spec_version': '2.4'}}, receive, send)
    asyncio.run(exercise())
    assert not any(thread.is_alive() and thread.name == 'azee-agent-ocr-download' for thread in threading.enumerate())


def test_changed_runtime_during_download_fails_safely(tmp_path):
    runtime = kit(tmp_path)
    package = ocr_package(runtime)
    base = tmp_path / 'base.exe'
    base.write_bytes(b'MZ' + b'x' * 2048)
    runtime.write_bytes(b'changed')
    with pytest.raises(RuntimeError, match='Windows agent package streaming failed'):
        b''.join(stream_ocr_bundle(base, b'synthetic-overlay', package, service(tmp_path)))


def test_windows_link_guard_accepts_native_parent_directory_objects(tmp_path):
    powershell = shutil.which('powershell.exe')
    if powershell is None:
        pytest.skip('Windows PowerShell is unavailable')
    source = (Path(__file__).resolve().parents[2] / 'agent/windows_bundle/Start-Azee-DLP.ps1').read_text()
    function = source[source.index('function Assert-NoLinks'):source.index('function Assert-Digest')]
    probe = tmp_path / 'path-guard.ps1'
    probe.write_text('param([string]$Target)\n$ErrorActionPreference="Stop"\nSet-StrictMode -Version Latest\n' + function + '\nAssert-NoLinks $Target\nWrite-Output "guard-passed"\n')
    file = tmp_path / 'synthetic file.txt'
    file.write_text('synthetic fixture')
    for target in (file, tmp_path):
        run = subprocess.run([powershell, '-NoProfile', '-NonInteractive', '-File', str(probe), str(target)], capture_output=True, text=True, timeout=20)
        assert run.returncode == 0, run.stderr
        assert 'guard-passed' in run.stdout


def test_windows_setup_child_scope_allows_optional_existing_config_fields(tmp_path):
    powershell = shutil.which('powershell.exe')
    if powershell is None:
        pytest.skip('Windows PowerShell is unavailable')
    source = (Path(__file__).resolve().parents[2] / 'agent/windows_bundle/Start-Azee-DLP.ps1').read_text()
    invocation = '& { Set-StrictMode -Off; & $setup }'
    assert invocation in source
    setup = tmp_path / 'synthetic-setup.ps1'
    setup.write_text('$previous=\'{"AZEE_OCR_ENABLED":"true","AZEE_OCR_PYTHON":"synthetic","AZEE_OCR_WORKER":"synthetic","AZEE_OCR_MODELS":"synthetic"}\' | ConvertFrom-Json\n$key="AZEE_OCR_TIMEOUT_SECONDS"\nif($previous.$key -is [string]){throw "Unexpected synthetic field"}\nWrite-Output "optional-config-passed"\n')
    probe = tmp_path / 'scope-probe.ps1'
    probe.write_text('param([string]$SetupFile)\n$ErrorActionPreference="Stop"\nSet-StrictMode -Version Latest\n$setup=$SetupFile\n' + invocation + '\n$outerStrict=$false\ntry{$null=$undefinedOuterVariable}catch{$outerStrict=$true}\nif(!$outerStrict){throw "Outer strict mode was lost"}\nWrite-Output "outer-strict-preserved"\n')
    run = subprocess.run([powershell, '-NoProfile', '-NonInteractive', '-File', str(probe), str(setup)], capture_output=True, text=True, timeout=20)
    assert run.returncode == 0, run.stderr
    assert 'optional-config-passed' in run.stdout and 'outer-strict-preserved' in run.stdout


def test_windows_native_zip_extraction_preserves_files_and_refuses_overwrite(tmp_path):
    powershell = shutil.which('powershell.exe')
    if powershell is None:
        pytest.skip('Windows PowerShell is unavailable')
    source = (Path(__file__).resolve().parents[2] / 'agent/windows_bundle/Start-Azee-DLP.ps1').read_text()
    extraction = '\n'.join(line.strip() for line in source.splitlines() if 'Add-Type -AssemblyName System.IO.Compression.FileSystem' in line or 'ZipFile]::ExtractToDirectory' in line)
    assert len(extraction.splitlines()) == 2
    archive = tmp_path / 'synthetic.zip'
    with zipfile.ZipFile(archive, 'w') as package:
        package.writestr('subfolder/fixture.txt', 'synthetic original')
    destination = tmp_path / 'extracted runtime'
    probe = tmp_path / 'extract-probe.ps1'
    probe.write_text('param([string]$archive,[string]$destination)\n$ErrorActionPreference="Stop"\nSet-StrictMode -Version Latest\n' + extraction + '\nWrite-Output "extraction-passed"\n')
    command = [powershell, '-NoProfile', '-NonInteractive', '-File', str(probe), str(archive), str(destination)]
    run = subprocess.run(command, capture_output=True, text=True, timeout=20)
    assert run.returncode == 0, run.stderr
    assert 'extraction-passed' in run.stdout
    target = destination / 'subfolder/fixture.txt'
    assert target.read_text() == 'synthetic original'
    target.write_text('preserve existing')
    repeated = subprocess.run(command, capture_output=True, text=True, timeout=20)
    assert repeated.returncode != 0
    assert target.read_text() == 'preserve existing'
