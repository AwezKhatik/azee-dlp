"""Enterprise classification additions retain identity, RBAC and privacy boundaries."""
import json
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from azee.db import Audit, Event, Incident, UploadObject
from azee.main import create_app
from azee.schemas import CustomPattern
from test_platform import system


def catalog(client, headers):
    response = client.get('/api/classification-library', headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def test_reusable_classification_snapshot_preserves_conditions(system):
    _, client, headers = system
    path = '/api/classification-library/profiles'
    policy = {'name': 'Synthetic employee classification',
              'conditions': {'match': 'all', 'destinations': ['unused.example']},
              'keywords': ['synthetic project'],
              'custom_patterns': [{'name': 'Employee identifier', 'pattern': r'\bEMP-[0-9]{4}\b',
                                   'context_keywords': ['employee'], 'context_distance': 20}]}
    body = {'name': policy['name'], 'category': 'Employee & HR Information', 'policy': policy}
    assert client.post(path, json=body).status_code == 401
    response = client.post(path, headers=headers, json=body)
    assert response.status_code == 201, response.text
    item = response.json()
    assert item['policy']['conditions']['destinations'] == []
    for sample, expected in [('synthetic project employee EMP-1234', True),
                             ('synthetic project EMP-1234', False),
                             ('employee EMP-1234', False)]:
        tested = client.post('/api/policies/test', headers=headers,
                             json={'policy': item['policy'], 'text': sample})
        assert tested.status_code == 200, tested.text
        assert tested.json()['matched'] is expected
    assigned = item['policy'] | {'classification_source_id': item['id'], 'classification_source_revision': 1}
    saved = client.post('/api/policies', headers=headers, json=assigned)
    assert saved.status_code == 201, saved.text
    changed = client.put(path + '/' + item['id'], headers=headers,
                         json=body | {'revision': 1, 'enabled': False, 'policy': policy | {'keywords': ['different term']}})
    assert changed.status_code == 200, changed.text
    assert changed.json()['revision'] == 2
    assert client.put(path + '/' + item['id'], headers=headers, json=body | {'revision': 1}).status_code == 409
    profiles = client.get(path, headers=headers).json()['items']
    assert profiles[0]['linked_policy_count'] == 1
    stored = next(row for row in client.get('/api/policies', headers=headers).json()['items'] if row['id'] == saved.json()['id'])
    assert stored['keywords'] == ['synthetic project']
    assert stored['conditions']['match'] == 'all'


def definition(catalogue, name):
    return next(item for group in catalogue['categories'] for item in group['definitions'] if item['name'] == name)


def restricted_headers(client, headers, role):
    username = 'redesign-' + role
    password = 'synthetic-redesign-password-123'
    created = client.post('/api/users', headers=headers, json={'username': username, 'password': password, 'role': role})
    assert created.status_code == 201, created.text
    login = client.post('/api/auth/login', json={'username': username, 'password': password})
    assert login.status_code == 200
    return {'Authorization': 'Bearer ' + login.json()['access_token']}


def test_dictionary_create_rbac_revision_validation_and_compatibility(system):
    _, client, headers = system
    initial = catalog(client, headers)
    initial_ids = {group['id'] for group in initial['categories']}
    body = {'revision': initial['library_revision'], 'name': 'Synthetic project dictionary',
            'description': 'Synthetic test terms', 'category': 'Corporate', 'enabled': True,
            'keywords': ['SyntheticProject', 'Synthetic phrase']}
    path = '/api/classification-library/categories'
    assert client.post(path, json=body).status_code == 401
    for role in ('viewer', 'analyst'):
        limited = restricted_headers(client, headers, role)
        assert client.get('/api/classification-library', headers=limited).status_code == 200
        assert client.post(path, headers=limited, json=body).status_code == 403
    for changes in ({'name': ' '}, {'category': ' '}, {'keywords': [' ']}, {'keywords': ['x' * 257]}, {'keywords': ['x'] * 101}, {'enabled': 'not-a-bool'}):
        assert client.post(path, headers=headers, json=body | changes).status_code == 422
    result = client.post(path, headers=headers, json=body)
    assert result.status_code == 201, result.text
    current = result.json()
    created = next(group for group in current['categories'] if group['id'] not in initial_ids)
    assert str(uuid.UUID(created['id'])) == created['id']
    assert created['is_custom'] and created['keywords'] == body['keywords'] and created['enabled']
    assert current['library_revision'] == initial['library_revision'] + 1
    assert initial_ids.issubset({group['id'] for group in current['categories']})
    assert client.post(path, headers=headers, json=body | {'revision': current['library_revision'], 'name': body['name'].upper()}).status_code == 409
    assert client.post(path, headers=headers, json=body | {'name': 'Another synthetic dictionary'}).status_code == 409
    edit_path = path + '/' + created['id']
    update = {'revision': current['library_revision'], 'keywords': ['Changed synthetic phrase'], 'name': '  Revised synthetic dictionary  ', 'description': 'Revised', 'category': '  Custom  ', 'enabled': False}
    saved = client.put(edit_path, headers=headers, json=update)
    assert saved.status_code == 200, saved.text
    changed = next(group for group in saved.json()['categories'] if group['id'] == created['id'])
    assert changed['name'] == update['name'].strip() and changed['category'] == 'Custom'
    assert changed['enabled'] is False and changed['keywords'] == update['keywords']
    duplicate_after_rename = client.post(path, headers=headers, json=body | {'revision': saved.json()['library_revision'], 'name': update['name'].strip().upper()})
    assert duplicate_after_rename.status_code == 409
    assert client.put(edit_path, headers=headers, json=update).status_code == 409
    disabled_definition = client.post('/api/classification-library/definitions', headers=headers, json={
        'revision': saved.json()['library_revision'], 'category_id': created['id'],
        'definition': {'name': 'Disabled category classifier', 'pattern': r'\bSYNTHETIC\b'}})
    assert disabled_definition.status_code == 422
    built_in = client.put(path+'/pii', headers=headers, json={'revision': saved.json()['library_revision'], 'keywords': [], 'name': 'Rename built-in'})
    assert built_in.status_code == 422


def test_custom_classifier_stable_identity_policy_propagation_and_restart(system):
    app, client, headers = system
    initial = catalog(client, headers)
    existing = next(item for group in initial['categories'] for item in group['definitions'] if item['id'] == 'employee_id')
    custom = {'name': 'Synthetic project identifier', 'description': 'Synthetic format', 'pattern': r'\bSYN-[0-9]{6}\b',
              'context_keywords': [], 'validator': 'none', 'min_matches': 1}
    path = '/api/classification-library/definitions'
    request = {'revision': initial['library_revision'], 'category_id': 'corporate', 'definition': custom}
    assert client.post(path, json=request).status_code == 401
    for changes in ({'category_id': 'unknown'}, {'definition': custom | {'name': ' '}}, {'definition': custom | {'pattern': '(?=unsupported)'}}, {'definition': custom | {'min_matches': 0}}):
        assert client.post(path, headers=headers, json=request | changes).status_code == 422
    created = client.post(path, headers=headers, json=request)
    assert created.status_code == 201, created.text
    item = definition(created.json(), custom['name'])
    assert str(uuid.UUID(item['id'])) == item['id'] and item['is_custom']
    assert item['source_revision'] == created.json()['library_revision']
    assert client.post(path, headers=headers, json=request | {'revision': created.json()['library_revision']}).status_code == 409
    assert client.post(path, headers=headers, json=request | {'definition': custom | {'name': 'Stale synthetic'}}).status_code == 409
    linked = {key: item[key] for key in CustomPattern.model_fields if key in item} | {'source_definition_id': item['id']}
    existing_link = {key: existing[key] for key in CustomPattern.model_fields if key in existing} | {'source_definition_id': existing['id']}
    policy = client.post('/api/policies', headers=headers, json={'name': 'Synthetic reused classifiers', 'custom_patterns': [linked, existing_link]})
    assert policy.status_code == 201, policy.text
    changed = custom | {'pattern': r'\bSYN-REV-[0-9]{6}\b'}
    updated = client.put(path+'/'+item['id'], headers=headers, json={'revision': created.json()['library_revision'], 'definition': changed})
    assert updated.status_code == 200, updated.text
    same = definition(updated.json(), custom['name'])
    assert same['id'] == item['id'] and same['linked_policy_count'] == 1 and same['pattern'] == changed['pattern']
    saved_policy = next(p for p in client.get('/api/policies', headers=headers).json()['items'] if p['id'] == policy.json()['id'])
    assert saved_policy['version'] == policy.json()['version'] + 1
    assert saved_policy['custom_patterns'][0]['source_definition_id'] == item['id']
    assert saved_policy['custom_patterns'][0]['source_revision'] == updated.json()['library_revision']
    assert saved_policy['custom_patterns'][0]['pattern'] == changed['pattern']
    assert saved_policy['custom_patterns'][1]['source_definition_id'] == 'employee_id'
    assert saved_policy['custom_patterns'][1]['pattern'] == existing['pattern']
    restarted = create_app(app.state.settings)
    try:
        with TestClient(restarted) as other:
            persisted = definition(catalog(other, headers), custom['name'])
            assert persisted['id'] == item['id'] and persisted['pattern'] == changed['pattern']
    finally:
        restarted.state.engine.dispose()


def counts(app):
    with app.state.factory() as db:
        return tuple(db.scalar(select(func.count()).select_from(model)) for model in (Event, Incident, UploadObject))


def test_file_simulation_uses_existing_engine_without_retention_and_failure_never_clean(system):
    app, client, headers = system
    policy = {'name': 'Synthetic simulation', 'enabled': True, 'mode': 'enforce', 'action': 'block', 'conditions': {'detectors': ['payment_card']}}
    path = '/api/classification/test-file'
    before = counts(app)
    body = {'policy': json.dumps(policy), 'channel': 'managed_transfer'}
    sample = b'Synthetic payment card: 4111 1111 1111 1111'
    assert client.post(path, data=body, files={'file': ('synthetic.txt', sample, 'text/plain')}).status_code == 401
    viewer = restricted_headers(client, headers, 'viewer')
    assert client.post(path, headers=viewer, data=body, files={'file': ('synthetic.txt', sample, 'text/plain')}).status_code == 403
    analyst = restricted_headers(client, headers, 'analyst')
    response = client.post(path, headers=analyst, data=body, files={'file': ('synthetic.txt', sample, 'text/plain')})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result['simulation'] is True and result['retained'] is False and result['forwarded'] is False
    assert result['matched'] and result['action'] == 'block' and result['inspection_complete']
    assert any(finding['detector'] == 'payment_card' for finding in result['findings'])
    assert result['extraction_summary']['ocr_attempted'] is False
    assert '4111' not in response.text
    negative = client.post(path, headers=analyst, data=body, files={'file': ('ordinary.txt', b'Ordinary synthetic text without payment data', 'text/plain')})
    assert negative.status_code == 200, negative.text
    assert negative.json()['matched'] is False and negative.json()['inspection_complete']
    failed = client.post(path, headers=headers, data=body, files={'file': ('unsupported.bin', b'\x00\xffsynthetic', 'application/octet-stream')})
    assert failed.status_code == 200, failed.text
    failure = failed.json()
    assert failure['inspection_complete'] is False
    assert failure['extraction_summary']['inspection_status'] == 'failed'
    assert failure['extraction_summary']['failures'] == [{'code': 'unsupported_format', 'source': {}}]
    assert failure['scan_status'] not in {'scanned_clean', 'scanned_no_findings'}
    assert failure['action'] == 'block'
    assert client.post(path, headers=headers, data=body | {'policy': '{invalid'}, files={'file': ('synthetic.txt', sample, 'text/plain')}).status_code == 422
    assert counts(app) == before
    with app.state.factory() as db:
        audits = list(db.scalars(select(Audit).where(Audit.action == 'classification.file_simulated')))
        assert len(audits) == 3
        assert all('4111' not in audit.resource and 'synthetic.txt' not in audit.resource for audit in audits)


def test_file_simulation_applies_destination_context_without_retention(system):
    app, client, headers = system
    policy = {'name': 'Synthetic destination scoped simulation', 'enabled': True, 'mode': 'enforce', 'action': 'block',
              'conditions': {'detectors': ['payment_card'], 'destinations': ['blocked.example']}}
    path = '/api/classification/test-file'
    before = counts(app)
    data = {'policy': json.dumps(policy), 'channel': 'managed_transfer'}
    sample = b'Synthetic card: 4111 1111 1111 1111'
    blocked = client.post(path, headers=headers,
                          data=data | {'context': json.dumps({'destination': 'https://blocked.example/upload'})},
                          files={'file': ('synthetic.txt', sample, 'text/plain')})
    assert blocked.status_code == 200, blocked.text
    assert blocked.json()['matched'] and blocked.json()['action'] == 'block'
    unrelated = client.post(path, headers=headers,
                            data=data | {'context': json.dumps({'destination': 'https://other.example/upload'})},
                            files={'file': ('synthetic.txt', sample, 'text/plain')})
    assert unrelated.status_code == 200, unrelated.text
    assert unrelated.json()['matched'] is False and unrelated.json()['inspection_complete']
    assert unrelated.json()['action'] == 'allow'
    invalid = client.post(path, headers=headers, data=data | {'context': '[]'}, files={'file': ('synthetic.txt', sample, 'text/plain')})
    assert invalid.status_code == 422
    assert counts(app) == before


def test_simulation_offsets_use_engine_context_and_never_enter_operational_results(system):
    _, client, headers = system
    from azee.detection import evaluate, prepare_policy
    from azee.schemas import PolicyInput
    key = b'synthetic-test-key-32-characters!!'
    policy = {'name': 'Synthetic word offsets', 'keywords': ['café'], 'keyword_match': 'whole_term',
              'keyword_exclusions': ['ignore'], 'keyword_exclusion_distance': 5}
    sample = '😀 cafe\u0301 ordinary text. ignore café'
    response = client.post('/api/policies/test', headers=headers, json={'policy': policy, 'text': sample})
    assert response.status_code == 200, response.text
    findings = [f for f in response.json()['findings'] if f['detector'] == 'keyword']
    assert len(findings) == 1 and findings[0]['count'] == 1
    assert findings[0]['sample_spans'] == [[2,7]]
    assert findings[0]['masked'] == '[redacted]'
    operational = evaluate([prepare_policy(PolicyInput.model_validate(policy).model_dump(), key)], {'text': sample, 'filename': 'sample.txt'}, key)
    assert all('sample_spans' not in f for f in operational['findings'])


def test_file_simulation_reports_ocr_failure_without_raw_exception(system, monkeypatch):
    from azee_ocr import OCRError

    _, client, headers = system

    def timeout(*args, **kwargs):
        raise OCRError("synthetic private exception text", "ocr_timeout")

    monkeypatch.setattr("azee_ocr.extract_document", timeout)
    policy = {'name': 'OCR timeout test', 'mode': 'enforce', 'action': 'block',
              'conditions': {'detectors': ['payment_card']}}
    response = client.post('/api/classification/test-file', headers=headers,
                           data={'policy': json.dumps(policy)},
                           files={'file': ('scan.png', b'\x89PNG\r\n\x1a\nfixture', 'image/png')})
    assert response.status_code == 200, response.text
    result = response.json()
    assert not result['inspection_complete'] and result['action'] == 'block'
    assert result['extraction_summary']['failures'] == [{'code': 'ocr_timeout', 'source': {}}]
    assert 'synthetic private exception text' not in response.text
