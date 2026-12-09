import json
import subprocess
from types import SimpleNamespace
import azee.ocr_health as health
from test_platform import system
from sqlalchemy import select
from azee.db import Audit
from azee.db import Config
from azee.ocr_health import check_health

def configured(tmp_path):
    for name in ('python.exe','worker.py','health_probe.py'): (tmp_path/name).touch()
    (tmp_path/'models').mkdir()
    return {"AZEE_OCR_PYTHON":str(tmp_path/'python.exe'),"AZEE_OCR_WORKER":str(tmp_path/'worker.py'),"AZEE_OCR_MODELS":str(tmp_path/'models')}

def test_missing_paths():
    assert check_health({}) == {"ready":False,"code":"runtime_paths_missing"}

def test_failure_never_ready(tmp_path,monkeypatch):
    monkeypatch.setattr(health,'_run_probe',lambda *a,**k:subprocess.CompletedProcess(a,1,b'{"ready":true}',b''))
    result=check_health(configured(tmp_path))
    assert not result['ready']
    assert 'runtime_or_model' in result['code']

def test_corrupt_response(tmp_path,monkeypatch):
    monkeypatch.setattr(health,'_run_probe',lambda *a,**k:subprocess.CompletedProcess(a,0,b'not json',b''))
    assert not check_health(configured(tmp_path))['ready']

def test_timeout(tmp_path,monkeypatch):
    def timeout(*a,**k): raise subprocess.TimeoutExpired('probe',1)
    monkeypatch.setattr(health,'_run_probe',timeout)
    assert check_health(configured(tmp_path))['code']=='health_check_timeout'

def test_success_sanitizes_output(tmp_path,monkeypatch):
    monkeypatch.setattr(health,'_run_probe',lambda *a,**k:subprocess.CompletedProcess(a,0,b'{"ready":true,"engine":"EasyOCR","engine_version":"1.7.2","secret":"never return me"}',b''))
    result=check_health(configured(tmp_path))
    assert result['ready'] and 'secret' not in result

def test_admin_endpoint_audits_code_only(system,monkeypatch):
    app,client,headers=system
    monkeypatch.setattr(health,'check_health',lambda:{'ready':False,'code':'health_check_timeout'})
    assert client.post('/api/ocr/health-check').status_code==401
    response=client.post('/api/ocr/health-check',headers=headers)
    assert response.status_code==200 and response.json()=={'ready':False,'code':'health_check_timeout'}
    with app.state.factory() as db:
        assert db.scalar(select(Audit).where(Audit.action=='ocr.health.checked'))
    assert client.get('/api/ocr/health-check').status_code==401
    cached=client.get('/api/ocr/health-check',headers=headers)
    assert cached.status_code==200 and cached.json()['code']=='health_check_timeout'


def test_startup_check_is_nonblocking_once_and_caches(monkeypatch):
    monkeypatch.setenv('AZEE_OCR_STARTUP_CHECK','true')
    import threading
    entered, finish = threading.Event(), threading.Event()
    def probe(settings):
        entered.set()
        assert finish.wait(2)
        return {'ready':True,'code':'ready'}
    monkeypatch.setattr(health,'check_health',probe)
    app=SimpleNamespace(state=SimpleNamespace())
    thread=health.start_background_check(app, {'AZEE_OCR_ENABLED':'true'})
    assert entered.wait(1)
    assert app.state.ocr_health_result['state']=='running'
    assert health.start_background_check(app, {'AZEE_OCR_ENABLED':'true'}) is thread
    finish.set();thread.join(2)
    assert app.state.ocr_health_result=={'ready':True,'code':'ready','state':'complete'}


def test_disabled_startup_does_not_load_models(monkeypatch):
    monkeypatch.setenv('AZEE_OCR_STARTUP_CHECK','true')
    monkeypatch.setattr(health,'check_health',lambda *a: (_ for _ in ()).throw(AssertionError('must not initialize')))
    app=SimpleNamespace(state=SimpleNamespace())
    assert health.start_background_check(app, {}) is None
    assert app.state.ocr_health_result['code']=='local_ocr_disabled'


def test_startup_probe_can_be_explicitly_disabled(monkeypatch):
    monkeypatch.setenv('AZEE_OCR_STARTUP_CHECK','false')
    app=SimpleNamespace(state=SimpleNamespace())
    assert health.start_background_check(app, {'AZEE_OCR_ENABLED':'true'}) is None
    assert app.state.ocr_health_result['code']=='startup_check_disabled'


def test_missing_optional_client_does_not_break_startup(monkeypatch):
    import builtins
    real_import=builtins.__import__
    def missing(name,*args,**kwargs):
        if name=='azee_ocr': raise ImportError('synthetic missing optional client')
        return real_import(name,*args,**kwargs)
    monkeypatch.setattr(builtins,'__import__',missing)
    monkeypatch.setenv('AZEE_OCR_STARTUP_CHECK','true')
    app=SimpleNamespace(state=SimpleNamespace())
    assert health.start_background_check(app) is None
    assert app.state.ocr_health_result['code']=='ocr_client_unavailable'
    assert check_health()['code']=='ocr_client_unavailable'


def test_server_disabled_startup_does_not_load_models(system,monkeypatch):
    app,_,_=system
    monkeypatch.setenv('AZEE_OCR_STARTUP_CHECK','true')
    monkeypatch.setattr(health,'check_health',lambda *a: (_ for _ in ()).throw(AssertionError('must not initialize')))
    with app.state.factory() as db:
        row=db.get(Config,'ocr_settings')
        if row:row.body=dict(row.body,enabled=False)
        else:db.add(Config(key='ocr_settings',body={'enabled':False}))
        db.commit()
    app.state.ocr_health_started=False
    assert health.start_background_check(app, {'AZEE_OCR_ENABLED':'true'}) is None
    assert app.state.ocr_health_result['code']=='server_ocr_disabled'
