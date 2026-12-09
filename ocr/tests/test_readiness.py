import hashlib
import json
from pathlib import Path
import runpy
import importlib.metadata
import pytest

WORKER=runpy.run_path(str(Path(__file__).resolve().parents[1]/'worker.py'))

def test_model_manifest_rejects_changed_bytes(tmp_path):
    model = tmp_path / "models"
    model.mkdir()
    files = ("craft_mlt_25k.pth", "english_g2.pth")
    for name in files:
        (model / name).write_bytes(b"approved")
    manifest = tmp_path / "hashes.json"
    manifest.write_text(json.dumps([{"file": "models/" + name, "bytes": 8,
                                    "sha256": hashlib.sha256(b"approved").hexdigest()} for name in files]))
    WORKER["verify_models"](model, manifest)
    (model / files[0]).write_bytes(b"modified")
    with pytest.raises(ValueError): WORKER['verify_models'](model,manifest)

def test_model_manifest_rejects_escape(tmp_path):
    model=tmp_path/'models';model.mkdir();(tmp_path/'outside').write_bytes(b'x')
    manifest=tmp_path/'hashes.json';manifest.write_text(json.dumps([{'file':'models/../outside','bytes':1,'sha256':hashlib.sha256(b'x').hexdigest()}]))
    with pytest.raises(ValueError): WORKER['verify_models'](model,manifest)

def test_wrong_runtime_version_fails_before_loading_models(monkeypatch):
    monkeypatch.setattr(importlib.metadata,'version',lambda name:'0.0.0')
    with pytest.raises(ValueError,match='Runtime version'): WORKER['create_engine']()
