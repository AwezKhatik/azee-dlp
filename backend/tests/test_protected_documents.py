"""Synthetic protected-document API lifecycle, privacy and policy integration."""
import json
from sqlalchemy import select
from azee.db import Audit, ProtectedDocumentRevision, Policy
from test_platform import system, enroll, event

TEXT = ("Project Falcon engineering design specifies a redundant encrypted telemetry channel for remote sensors. "
        "The prototype uses a dedicated optical module with adaptive calibration and independent fault monitoring. "
        "Manufacturing tolerances require quarterly validation before every deployment release.")
OTHER = ("Project Harbor purchasing schedule describes seasonal logistics for warehouse supplies. "
         "Regional distributors deliver replacement packaging materials through approved transport corridors. "
         "Procurement managers reconcile inventory quantities against monthly delivery invoices.")


def register(client, headers, text=TEXT, **data):
    return client.post('/api/protected-documents', headers=headers,
                       data={'name': 'Falcon', 'classification': 'Corporate & HR', **data},
                       files={'file': ('reference.txt', text.encode(), 'text/plain')})


def bind(client, headers, identifier):
    return client.post('/api/policies', headers=headers, json={
        'name': 'Protected designs', 'priority': 1, 'mode': 'enforce', 'action': 'block',
        'conditions': {'detectors': []}, 'protected_document_ids': [identifier], 'idm_min_chars': 120})


def test_reference_auth_validation_and_no_raw_storage(system):
    app, client, headers = system
    assert client.get('/api/protected-documents').status_code == 401
    assert register(client, {}, TEXT).status_code == 401
    assert register(client, headers, 'short reference').status_code == 422
    bad = client.post('/api/protected-documents', headers=headers, data={'name':'bad', 'classification':'test'}, files={'file': ('bad.exe', b'MZfake')})
    assert bad.status_code == 422
    result = register(client, headers)
    assert result.status_code == 201, result.text
    doc = result.json()
    assert doc['fingerprint_count'] > 0 and doc['version'] == 1
    with app.state.factory() as db:
        revision = db.scalar(select(ProtectedDocumentRevision))
        stored = json.dumps(revision.body)
        assert 'fingerprints' in stored and TEXT not in stored and 'Project Falcon' not in stored
    public = client.get('/api/protected-documents/'+doc['id'], headers=headers).text
    assert 'fingerprints' not in public and '"hash"' not in public and 'key_id' not in public


def test_binding_matching_propagation_history_and_privacy(system):
    app, client, headers = system
    doc = register(client, headers).json()
    response = bind(client, headers, doc['id'])
    assert response.status_code == 201, response.text
    policy = response.json()
    assert policy['protected_document_versions'] == {doc['id']: 1}
    sim = client.post('/api/policies/test', headers=headers, json={'policy': policy, 'text': TEXT})
    assert sim.status_code == 200, sim.text
    assert sim.json()['matched'] and sim.json()['action'] == 'block'
    assert '"hash"' not in sim.text and '_protected_documents' not in sim.text
    _, endpoint_headers, _ = enroll(client, headers)
    distributed = client.get('/api/agent/policies', headers=endpoint_headers)
    assert distributed.status_code == 200
    assert '"hash"' not in distributed.text and '_protected_documents' not in distributed.text
    update = client.post('/api/protected-documents/'+doc['id']+'/versions', headers=headers, data={'version':1}, files={'file':('revised.txt',OTHER.encode())})
    assert update.status_code == 200, update.text
    assert update.json()['version'] == 2
    stale = client.post('/api/protected-documents/'+doc['id']+'/versions', headers=headers, data={'version':1}, files={'file':('revised.txt',OTHER.encode())})
    assert stale.status_code == 409
    current = next(p for p in client.get('/api/policies', headers=headers).json()['items'] if p['id'] == policy['id'])
    assert current['version'] == 2 and current['protected_document_versions'] == {doc['id']:2}
    history = client.get('/api/policies/'+policy['id']+'/history', headers=headers).json()['items']
    assert history[-1]['protected_document_versions'] == {doc['id']:1}
    assert client.delete('/api/protected-documents/'+doc['id']+'?version=2', headers=headers).status_code == 409
    disabled = client.put('/api/protected-documents/'+doc['id'],headers=headers,json={'version':2,'name':'Falcon','classification':'Corporate','enabled':False})
    assert disabled.status_code == 409
    with app.state.factory() as db:
        actions = [r.action for r in db.scalars(select(Audit))]
    assert 'policy.protected_document_updated' in actions
    assert 'protected_document.replaced' in actions


def test_metadata_revision_delete_and_unavailable_refs(system):
    _, client, headers = system
    assert bind(client,headers,'00000000-0000-0000-0000-000000000000').status_code == 409
    doc = register(client,headers).json()
    path='/api/protected-documents/'+doc['id']
    payload={'version':1,'name':'Renamed','classification':'Financial','owner':'Finance','enabled':False}
    result=client.put(path,headers=headers,json=payload)
    assert result.status_code == 200 and result.json()['version'] == 2
    assert client.put(path,headers=headers,json=payload).status_code == 409
    assert bind(client,headers,doc['id']).status_code == 409
    assert client.delete(path+'?version=1',headers=headers).status_code == 409
    assert client.delete(path+'?version=2',headers=headers).status_code == 200
    assert client.get(path,headers=headers).status_code == 404


def test_incomplete_reference_is_rejected(system, monkeypatch):
    _, client, headers = system
    def incomplete(data, filename, **kwargs):
        kwargs['metadata'].update({'inspection_status':'partial'})
        return TEXT
    monkeypatch.setattr('azee.main.extract', incomplete)
    assert register(client,headers).status_code == 422

def test_reference_roles_and_incident_version_source_stability(system):
    app, client, headers = system
    client.post('/api/users',headers=headers,json={'username':'reader','password':'reader-test-password-123','role':'viewer'})
    token=client.post('/api/auth/login',json={'username':'reader','password':'reader-test-password-123'}).json()['access_token']
    viewer={'Authorization':'Bearer '+token}
    assert client.get('/api/protected-documents',headers=viewer).status_code == 200
    assert register(client,viewer).status_code == 403
    doc=register(client,headers).json()
    assert bind(client,headers,doc['id']).status_code == 201
    _, device, _=enroll(client,headers)
    extraction={'method':'native','file_type':'pdf','inspection_status':'inspected',
                'segments':[{'id':'page7','method':'native','source':{'page':7},'start':0,'end':len(TEXT)}]}
    decision=client.post('/api/agent/events',headers=device,json=event(text=TEXT,filename='design.pdf',extraction=extraction))
    assert decision.status_code == 200,decision.text
    result=decision.json()
    finding=next(f for f in result['findings'] if f['detector']=='idm')
    assert finding['locations'][0]['source']['page'] == 7
    assert finding['document_version'] == 1
    assert client.post('/api/protected-documents/'+doc['id']+'/versions',headers=headers,data={'version':1},files={'file':('v2.txt',OTHER.encode())}).status_code == 200
    detail=client.get('/api/incidents/'+result['incident_id'],headers=headers).json()
    stored=next(f for f in detail['findings'] if f['detector']=='idm')
    assert stored['document_version'] == 1
    assert TEXT not in json.dumps(detail)
