import hashlib
import json
from pathlib import Path
import runpy
import pytest

verify=runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/verify-ocr-package.py'))['verify']

def package(tmp_path):
    (tmp_path/'python.exe').write_bytes(b'synthetic package')
    manifest={'schema_version':1,'platform':'windows-amd64','package_version':'test','files':[{'file':'python.exe','bytes':17,'sha256':hashlib.sha256(b'synthetic package').hexdigest()}]}
    (tmp_path/'manifest.json').write_text(json.dumps(manifest))
    return manifest

def test_package_detects_tamper(tmp_path):
    package(tmp_path)
    assert verify(tmp_path)['verified']
    (tmp_path/'python.exe').write_bytes(b'tampered content!')
    with pytest.raises(ValueError,match='Checksum'): verify(tmp_path)

def test_package_rejects_extra_file(tmp_path):
    package(tmp_path);(tmp_path/'injected.py').touch()
    with pytest.raises(ValueError,match='Unexpected'): verify(tmp_path)


def test_package_rejects_unlisted_nested_manifest(tmp_path):
    package(tmp_path)
    (tmp_path/'extra').mkdir()
    (tmp_path/'extra/manifest.json').write_text('{}')
    with pytest.raises(ValueError,match='Unexpected'): verify(tmp_path)

def test_package_rejects_manifest_escape(tmp_path):
    manifest=package(tmp_path);manifest['files'][0]['file']='../'+tmp_path.name+'/python.exe'
    (tmp_path/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError): verify(tmp_path)


def test_package_rejects_file_count_and_byte_budgets(tmp_path):
    manifest=package(tmp_path)
    manifest['files']=manifest['files']*50001
    (tmp_path/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError,match='file budget'): verify(tmp_path)
    manifest=package(tmp_path)
    manifest['files'][0]['bytes']=2*1024**3+1
    (tmp_path/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError,match='byte budget'): verify(tmp_path)
