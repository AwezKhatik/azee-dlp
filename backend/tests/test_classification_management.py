"""Shared classification editing with synthetic data only."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from azee.main import create_app
from azee.db import Audit
from azee.schemas import CustomPattern
from test_platform import system


def library(client, headers):
    return client.get('/api/classification-library', headers=headers).json()


def find(catalog, identifier='employee_id'):
    return next(d for c in catalog['categories'] for d in c['definitions'] if d['id'] == identifier)


def editable(item):
    return {k: item[k] for k in ['name', 'description', 'pattern', 'context_keywords', 'context_distance', 'validator', 'min_matches']}


def linked(item):
    return {k: item[k] for k in CustomPattern.model_fields if k in item} | {'source_definition_id': item['id']}


def test_shared_edits_persist_propagate_version_and_rollback(system):
    app, client, headers = system
    original = find(library(client, headers))
    policy_ids = []
    for name in ['Linked A', 'Linked B']:
        response = client.post('/api/policies', headers=headers, json={'name': name, 'priority': 7, 'custom_patterns': [linked(original)]})
        assert response.status_code == 201, response.text
        policy_ids.append(response.json()['id'])
    independent = client.post('/api/policies', headers=headers, json={'name': 'Independent', 'custom_patterns': [editable(original)]}).json()
    assert find(library(client, headers))['linked_policy_count'] == 2
    new_definition = editable(original) | {'name': 'Changed employee identifier', 'pattern': r'\bSTAFF-[0-9]{6}\b'}
    result = client.put('/api/classification-library/definitions/employee_id', headers=headers, json={'revision': 0, 'definition': new_definition})
    assert result.status_code == 200, result.text
    assert result.json()['library_revision'] == 1
    rows = {p['id']: p for p in client.get('/api/policies', headers=headers).json()['items']}
    for identifier in policy_ids:
        row = rows[identifier]
        assert row['version'] == 2 and row['priority'] == 7
        assert row['custom_patterns'][0]['pattern'] == new_definition['pattern']
        assert row['custom_patterns'][0]['source_revision'] == 1
        history = client.get(f'/api/policies/{identifier}/history', headers=headers).json()['items']
        assert len(history) == 2 and history[1]['custom_patterns'][0]['pattern'] == original['pattern']
    assert rows[independent['id']]['version'] == 1
    stale = client.put('/api/classification-library/definitions/employee_id', headers=headers, json={'revision': 0, 'definition': editable(original)})
    assert stale.status_code == 409
    stale_policy = client.put('/api/policies/' + policy_ids[0], headers=headers, json={'name': 'Stale', 'custom_patterns': [linked(original)]})
    assert stale_policy.status_code == 409
    stale_simulation = client.post('/api/policies/test', headers=headers, json={'policy': {'name': 'Stale', 'custom_patterns': [linked(original)]}, 'text': 'EMP-123456'})
    assert stale_simulation.status_code == 409
    current = find(result.json())
    forged = linked(current) | {'pattern': r'\bOTHER\b'}
    simulated = client.post('/api/policies/test', headers=headers, json={'policy': {'name': 'Canonical', 'custom_patterns': [forged]}, 'text': 'STAFF-123456'})
    assert simulated.status_code == 200 and simulated.json()['matched']
    unknown = client.post('/api/policies/test', headers=headers, json={'policy': {'name': 'Unknown', 'custom_patterns': [linked(current) | {'source_definition_id': 'unknown'}]}, 'text': 'STAFF-123456'})
    assert unknown.status_code == 422
    rolled = client.post('/api/policies/' + policy_ids[0] + '/rollback', headers=headers, json={'version': 1}).json()
    assert rolled['custom_patterns'][0]['pattern'] == original['pattern']
    assert not rolled['custom_patterns'][0].get('source_definition_id')
    assert find(library(client, headers))['linked_policy_count'] == 1
    with app.state.factory() as db:
        actions = list(db.scalars(select(Audit.action)))
        assert actions.count('policy.classification_updated') == 2
        assert 'policy.classification_unlinked_on_rollback' in actions
    restarted = create_app(app.state.settings)
    with TestClient(restarted) as other:
        assert find(library(other, headers))['pattern'] == new_definition['pattern']
    restarted.state.engine.dispose()


def test_category_revision_authorization_validation_and_no_secret_echo(system):
    _, client, headers = system
    definition = editable(find(library(client, headers)))
    path = '/api/classification-library/definitions/employee_id'
    body = {'revision': 0, 'definition': definition}
    assert client.put(path, json=body).status_code == 401
    for role in ['viewer', 'analyst']:
        client.post('/api/users', headers=headers, json={'username': role, 'password': 'synthetic-password-123', 'role': role})
        token = client.post('/api/auth/login', json={'username': role, 'password': 'synthetic-password-123'}).json()['access_token']
        limited = {'Authorization': 'Bearer ' + token}
        assert client.get('/api/classification-library', headers=limited).status_code == 200
        assert client.put(path, headers=limited, json=body).status_code == 403
    for changes in [{'pattern': 'SYNTHETIC_PRIVATE(?=x)'}, {'name': ' '}, {'min_matches': 0}, {'id': 'changed'}, {'context_distance': 1001}]:
        response = client.put(path, headers=headers, json=body | {'definition': definition | changes})
        assert response.status_code == 422
        assert 'SYNTHETIC_PRIVATE' not in response.text
    assert library(client, headers)['library_revision'] == 0
    assert client.put(path.replace('employee_id', 'unknown'), headers=headers, json=body).status_code == 404
    category = '/api/classification-library/categories/corporate'
    assert client.put(category, headers=headers, json={'revision': 0, 'keywords': [' ']}).status_code == 422
    result = client.put(category, headers=headers, json={'revision': 0, 'keywords': [' Project secret ']})
    assert result.status_code == 200
    assert next(c for c in result.json()['categories'] if c['id'] == 'corporate')['keywords'] == ['Project secret']
    assert find(result.json())['source_revision'] == 0
    assert client.put(category, headers=headers, json={'revision': 0, 'keywords': []}).status_code == 409
