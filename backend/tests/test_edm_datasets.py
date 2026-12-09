"""Structured EDM API lifecycle, record relationships and private-index boundaries."""
import json
from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from azee.db import EDMDatasetRevision, Audit
from test_platform import system, enroll, event
CSV=b'customer_name,bank_account\nAlice Morgan,00123456789\nBob Taylor,00987654321\n'
FIELDS=[{'name':'customer_name','normalizer':'name'},{'name':'bank_account','normalizer':'digits'}]

def register(client,headers,data=CSV):
    return client.post('/api/edm-datasets',headers=headers,data={'name':'Customers','classification':'Financial','schema':json.dumps(FIELDS)},files={'file':('customers.csv',data,'text/csv')})

def policy(identifier):
    return {'name':'Customer pair','priority':1,'mode':'enforce','action':'block','conditions':{'detectors':[]},'edm_rules':[{'dataset_id':identifier,'primary_field':'bank_account','supporting_fields':['customer_name'],'min_supporting_fields':1,'proximity':100}]}


def test_scheduled_refresh_guard_retry_and_restore(system):
    _, client, admin = system
    dataset = register(client, admin).json()
    path = '/api/edm-datasets/' + dataset['id']
    assert client.post('/api/policies', headers=admin, json=policy(dataset['id'])).status_code == 201
    settings = {'enabled': True, 'minimum_rows': 1, 'max_drop_percent': 20, 'freshness_hours': 24}
    configured = client.put(path + '/refresh', headers=admin, json=settings)
    assert configured.status_code == 200, configured.text
    token = configured.json()['token']
    auth = {'Authorization': 'Bearer ' + token}
    timestamp = datetime.now(timezone.utc) + timedelta(seconds=1)

    def push(identifier, data, credentials=auth, source=timestamp):
        return client.post(path + '/refresh', headers=credentials,
                           data={'import_id': identifier, 'source_timestamp': source.isoformat()},
                           files={'file': ('snapshot.csv', data)})

    assert push('unauthorized', CSV, admin).status_code == 401
    assert push('malformed', b'wrong\nvalue').status_code == 422
    assert push('too-small', b'\n'.join(CSV.splitlines()[:2]) + b'\n').status_code == 422
    assert client.get(path, headers=admin).json()['version'] == 1
    assert client.get(path + '/refresh', headers=admin).json()['last_error']
    _, endpoint, _ = enroll(client, admin)
    assert client.post('/api/agent/evaluate', headers=endpoint,
                       json=event(text='Bob Taylor 00987654321')).json()['matched']
    updated = CSV + b'Carol Reed,00111111111\n'
    accepted = push('good', updated)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()['version'] == 2
    assert push('good', updated).json() == accepted.json()
    assert push('good', CSV).status_code == 409
    assert push('older', CSV, source=timestamp - timedelta(seconds=1)).status_code == 409
    status = client.get(path + '/refresh', headers=admin)
    assert token not in status.text and 'Carol' not in status.text
    for text, expected in [('Carol Reed 00111111111', True), ('Alice Morgan 00111111111', False)]:
        assert client.post('/api/agent/evaluate', headers=endpoint, json=event(text=text)).json()['matched'] is expected
    restored = client.post(path + '/rollback', headers=admin, data={'version': 1, 'expected_version': 2})
    assert restored.status_code == 200, restored.text
    assert restored.json()['version'] == 3
    assert not client.post('/api/agent/evaluate', headers=endpoint, json=event(text='Carol Reed 00111111111')).json()['matched']
    assert client.put(path + '/refresh', headers=admin, json=settings | {'enabled': False}).status_code == 200
    assert push('revoked', updated).status_code == 401

def test_edm_simulation_diagnostics_explain_misses_without_exposing_records(system):
    _, client, admin = system
    dataset = register(client, admin).json()
    draft = policy(dataset['id'])
    cases = [
        ('Alice Morgan 00123456789', 'matched', False),
        ('Alice Morgan 00111111111', 'primary_not_matched', False),
        ('00123456789', 'same_record_threshold_not_met', False),
        ('Bob Taylor 00123456789', 'same_record_threshold_not_met', True),
        ('Alice Morgan ' + 'ordinary ' * 20 + '00123456789', 'proximity_or_region_not_met', False),
    ]
    for sample, outcome, other_records in cases:
        response = client.post('/api/policies/test', headers=admin, json={'policy': draft, 'text': sample})
        assert response.status_code == 200, response.text
        result = response.json()
        check, = result['edm_diagnostics']
        assert check['outcome'] == outcome
        assert check['support_in_other_records'] is other_records
        assert check['dataset_version'] == 1
        assert result['matched'] is (outcome == 'matched')
        assert all(value not in json.dumps(check) for value in ('Alice Morgan', 'Bob Taylor', '00123456789', 'key_id'))
    failed = client.post('/api/classification/test-file', headers=admin, data={'policy': json.dumps(draft)},
                         files={'file': ('unknown.bin', b'\x00\xffsynthetic')})
    assert failed.status_code == 200, failed.text
    assert failed.json()['inspection_complete'] is False
    assert failed.json()['action'] == 'block'
    assert failed.json()['edm_diagnostics'][0]['outcome'] == 'primary_not_matched'
    assert client.post('/api/policies', headers=admin, json=draft).status_code == 201
    _, endpoint, _ = enroll(client, admin)
    decision = client.post('/api/agent/evaluate', headers=endpoint, json=event(text=cases[0][0])).json()
    assert decision['matched'] and 'edm_diagnostics' not in decision


def test_normalization_rebuild_and_managed_enforcement(system, tmp_path, monkeypatch):
    from pathlib import Path
    from azee.db import UploadObject

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / 'agent' / 'src'))
    from azee_agent.core import API, Agent, AgentError, enroll as enroll_agent

    app, client, admin = system
    dataset = register(client, admin).json()
    path = '/api/edm-datasets/' + dataset['id']
    draft = policy(dataset['id'])
    saved = client.post('/api/policies', headers=admin, json=draft)
    assert saved.status_code == 201, saved.text
    positive = 'Alice Morgan account ００１２３４５６７８９'
    assert not client.post('/api/policies/test', headers=admin, json={'policy': draft, 'text': positive}).json()['matched']
    mapping = [FIELDS[0], FIELDS[1] | {'normalizer': 'width_digits', 'unique': True}]

    def rebuild(csv, fields):
        return client.post(path + '/versions', headers=admin, data={'version': 1, 'schema': json.dumps(fields)},
                           files={'file': ('rebuild.csv', csv)})

    collision = CSV + 'Carol Reed,００１２３４５６７８９\n'.encode()
    rejected = rebuild(collision, mapping)
    assert rejected.status_code == 422 and 'unique field' in rejected.json()['detail']
    assert 'Carol Reed' not in rejected.text
    assert rebuild(CSV, mapping[:1]).status_code == 422
    assert client.get(path, headers=admin).json()['version'] == 1
    rebuilt = rebuild(CSV, mapping)
    assert rebuilt.status_code == 200, rebuilt.text
    assert rebuilt.json()['schema'] == mapping

    def call(api, route, payload=None):
        headers = {'Authorization': 'Bearer ' + api.token} if api.token else {}
        response = client.request('POST' if payload is not None else 'GET', '/api' + route,
                                  headers=headers, json=payload)
        assert response.status_code == 200, response.text
        return response.json()

    monkeypatch.setattr(API, 'call', call)
    token = client.post('/api/endpoints/enrollment', headers=admin, json={}).json()['token']
    root = tmp_path / 'approved'
    root.mkdir()
    configuration = tmp_path / 'agent-state' / 'agent.json'
    enroll_agent(configuration, 'http://127.0.0.1:8765', token, [str(root)])
    agent = Agent(configuration)
    for index, (sample, blocked) in enumerate([
        (positive, True),
        ('Alice Morgan account 001-234-56789', True),
        ('Alice Morgan account ００１２３４５６７８８', False),
        ('Alice Morgan account ０１２３４５６７８９', False),
        ('Bob Taylor account ００１２３４５６７８９', False),
        ('Alice Morgan account 9 ００１２３４５６７８９', False),
    ]):
        source, destination = root / f'source-{index}.txt', tmp_path / f'copy-{index}.txt'
        source.write_bytes(sample.encode())
        copied = agent.controlled_copy(source, destination)
        assert copied['copied'] is not blocked
        assert destination.exists() is not blocked
        if blocked:
            assert copied['decision']['policy_id'] == saved.json()['id']
            assert any(f.get('dataset_version') == 2 for f in copied['decision']['findings'])
        else:
            assert destination.read_bytes() == source.read_bytes()
        upload = client.post('/api/gateway/upload', headers=admin, data={'retain': 'true'},
                             files={'file': ('sample.txt', sample.encode())})
        assert upload.status_code == (403 if blocked else 200), upload.text
        assert upload.json()['retained'] is not blocked
        if not blocked:
            assert client.get('/api/uploads/' + upload.json()['object_id'], headers=admin).content == sample.encode()
    with app.state.factory() as db:
        assert len(list(db.scalars(select(UploadObject)))) == 4

    def unavailable(route, payload=None):
        if route == '/agent/evaluate':
            raise AgentError('fixture connection unavailable')
        return call(agent.api, route, payload)

    monkeypatch.setattr(agent.api, 'call', unavailable)
    destination = tmp_path / 'offline-copy.txt'
    import pytest
    with pytest.raises(AgentError, match='transfer denied'):
        agent.controlled_copy(source, destination)
    assert not destination.exists()


def test_managed_copy_receipt_keeps_the_transfer_version_after_refresh(system):
    _, client, admin = system
    dataset = register(client, admin).json()
    dataset_id = dataset['id']
    assert client.post('/api/policies', headers=admin, json=policy(dataset_id)).status_code == 201
    _, endpoint, _ = enroll(client, admin)
    sample = event(text='Alice Morgan 00123456789', operation='copy')
    evaluated = client.post('/api/agent/evaluate', headers=endpoint, json=sample)
    assert evaluated.status_code == 200
    receipt = evaluated.json()['decision_receipt']
    later_match = event(text='Alice Morgan 00111111111', operation='copy')
    permitted = client.post('/api/agent/evaluate', headers=endpoint, json=later_match).json()
    assert permitted['action'] == 'allow'
    replacement = CSV.replace(b'00123456789', b'00111111111')
    assert client.post(f'/api/edm-datasets/{dataset_id}/versions', headers=admin,
                       data={'version': 1}, files={'file': ('refresh.csv', replacement)}).status_code == 200
    report = sample | {'decision_receipt': receipt, 'enforcement': 'blocked'}
    assert client.post('/api/agent/events', headers=endpoint,
                       json=report | {'destination': 'different-destination'}).status_code == 422
    _, other_endpoint, _ = enroll(client, admin)
    assert client.post('/api/agent/events', headers=other_endpoint, json=report).status_code == 422
    recorded = client.post('/api/agent/events', headers=endpoint, json=report)
    assert recorded.status_code == 200
    incident_id = recorded.json()['incident_id']
    detail = client.get('/api/incidents/' + incident_id, headers=admin).json()
    assert detail['edm_enforcement']['datasets'] == [{'dataset_id': dataset_id, 'dataset_version': 1}]
    assert detail['edm_enforcement']['enforcement'] == 'blocked'
    assert receipt not in json.dumps(detail)
    assert client.post('/api/agent/events', headers=endpoint, json=report).json()['duplicate']
    delayed_allow = client.post('/api/agent/events', headers=endpoint, json=later_match | {
        'decision_receipt': permitted['decision_receipt'], 'enforcement': 'allowed',
    }).json()
    assert delayed_allow['action'] == 'allow' and delayed_allow['incident_id'] is None


def test_import_auth_validation_privacy(system):
    app,client,headers=system
    assert register(client,{}).status_code==401
    preview=client.post('/api/edm-datasets/preview',headers=headers,files={'file':('x.csv',CSV)})
    assert preview.status_code==200 and preview.json()=={'headers':['customer_name','bank_account'],'row_count':2}
    assert 'Alice' not in preview.text
    for data in (b'bad,bad\na,b', b'customer_name,bank_account\nAlice,invalid', CSV+b'Alice Morgan,00123456789\n'):
        assert register(client,headers,data).status_code==422
    result=register(client,headers);assert result.status_code==201,result.text
    item=result.json();assert item['schema']==FIELDS and item['row_count']==2
    with app.state.factory() as db:
        stored=json.dumps(db.scalar(select(EDMDatasetRevision)).body)
        assert 'Alice' not in stored and '00123456789' not in stored and 'records' in stored
    detail=client.get('/api/edm-datasets/'+item['id'],headers=headers)
    assert detail.status_code==200
    for private in ('key_id','records','index','lengths','Alice','00123456789'):
        assert private not in detail.text
    for role in ('viewer','analyst'):
        client.post('/api/users',headers=headers,json={'username':role,'password':'testing-role-password-123','role':role})
        token=client.post('/api/auth/login',json={'username':role,'password':'testing-role-password-123'}).json()['access_token']
        auth={'Authorization':'Bearer '+token}
        assert client.get('/api/edm-datasets',headers=auth).status_code==200
        assert register(client,auth).status_code==403
        assert client.post('/api/edm-datasets/preview',headers=auth,files={'file':('x.csv',CSV)}).status_code==403

def test_record_matching_versions_and_no_private_distribution(system):
    app,client,headers=system
    item=register(client,headers).json();path='/api/edm-datasets/'+item['id']
    created=client.post('/api/policies',headers=headers,json=policy(item['id']))
    assert created.status_code==201,created.text
    bound=created.json();assert bound['edm_dataset_versions']=={item['id']:1}
    for text,expected in [('Alice Morgan 00123456789',True),('Alice Morgan 00987654321',False),('00123456789',False),('ALICE MORGAN 001-234-56789',True)]:
        sim=client.post('/api/policies/test',headers=headers,json={'policy':bound,'text':text})
        assert sim.status_code==200,sim.text
        assert sim.json()['matched']==expected,sim.text
        assert '_edm_datasets' not in sim.text and 'key_id' not in sim.text
    assert client.delete(path+'?version=1',headers=headers).status_code==409
    assert client.put(path,headers=headers,json={'version':1,'name':'Customers','classification':'Financial','enabled':False}).status_code==409
    assert client.post(path+'/versions',headers=headers,data={'version':1},files={'file':('bad.csv',b'wrong\nvalue')}).status_code==422
    assert client.get(path,headers=headers).json()['version']==1
    replacement=CSV.replace(b'00123456789',b'00111111111')
    result=client.post(path+'/versions',headers=headers,data={'version':1},files={'file':('replacement.csv',replacement)})
    assert result.status_code==200,result.text
    assert result.json()['version']==2
    assert client.post(path+'/versions',headers=headers,data={'version':1},files={'file':('replacement.csv',replacement)}).status_code==409
    current=next(p for p in client.get('/api/policies',headers=headers).json()['items'] if p['id']==bound['id'])
    assert current['version']==2 and current['edm_dataset_versions']=={item['id']:2}
    history=client.get('/api/policies/'+bound['id']+'/history',headers=headers).json()['items']
    assert history[-1]['edm_dataset_versions']=={item['id']:1}
    rollback=client.post('/api/policies/'+bound['id']+'/rollback',headers=headers,json={'version':1})
    assert rollback.status_code==200,rollback.text
    assert rollback.json()['edm_dataset_versions']=={item['id']:2}
    _,device,_=enroll(client,headers)
    distributed=client.get('/api/agent/policies',headers=device)
    assert distributed.status_code==200 and '_edm_datasets' not in distributed.text and 'key_id' not in distributed.text
    response=client.post('/api/agent/events',headers=device,json=event(text='Alice Morgan 00111111111'))
    assert response.status_code==200,response.text
    assert response.json()['action']=='block'
    finding=next(f for f in response.json()['findings'] if f['detector']=='edm')
    assert finding['dataset_version']==2 and '00111111111' not in json.dumps(finding)
    with app.state.factory() as db:
        actions=[r.action for r in db.scalars(select(Audit))]
    assert 'policy.edm_dataset_updated' in actions and 'edm_dataset.replaced' in actions

def test_metadata_deletion_and_invalid_binding(system):
    _,client,headers=system
    missing=client.post('/api/policies',headers=headers,json=policy('00000000-0000-0000-0000-000000000000'))
    assert missing.status_code==409
    item=register(client,headers).json();path='/api/edm-datasets/'+item['id']
    bad=policy(item['id']);bad['edm_rules'][0]['primary_field']='missing'
    assert client.post('/api/policies',headers=headers,json=bad).status_code==409
    body={'version':1,'name':'Renamed','classification':'Financial','owner':'Finance','enabled':False}
    changed=client.put(path,headers=headers,json=body)
    assert changed.status_code==200,changed.text
    assert changed.json()['version']==2
    assert client.put(path,headers=headers,json=body).status_code==409
    assert client.post('/api/policies',headers=headers,json=policy(item['id'])).status_code==409
    assert client.delete(path+'?version=1',headers=headers).status_code==409
    assert client.delete(path+'?version=2',headers=headers).status_code==200
    assert client.get(path,headers=headers).status_code==404


def test_discovery_and_source_locations_preserve_masking(system):
    _,client,headers=system
    dataset=register(client,headers).json()
    assert client.post('/api/policies',headers=headers,json=policy(dataset['id'])).status_code==201
    _,device,_=enroll(client,headers)
    text='Alice Morgan 00123456789'
    extraction={'method':'ocr','file_type':'pdf','inspection_status':'inspected','segments':[{'id':'page3','method':'ocr','source':{'page':3},'confidence':0.98,'start':0,'end':len(text)}]}
    response=client.post('/api/agent/events',headers=device,json=event(text=text,filename='scan.pdf',channel='discovery',enforcement='observed',extraction=extraction))
    assert response.status_code==200,response.text
    finding=next(f for f in response.json()['findings'] if f['detector']=='edm')
    assert finding['locations'][0]['source']['page']==3
    rows=client.get('/api/discovery',headers=headers).json()['items']
    assert any(any(f['detector']=='edm' for f in r['findings']) for r in rows)
    assert 'Alice Morgan' not in json.dumps(rows) and '00123456789' not in json.dumps(rows)
