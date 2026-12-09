"""Classification workflow backed by registered resources and real detectors."""

import pytest

from test_edm_datasets import policy as edm_policy, register as register_dataset
from test_platform import enroll, event, system
from test_protected_documents import OTHER, TEXT, register as register_document


@pytest.mark.parametrize('method', ['edm', 'idm', 'ssn'])
def test_profile_simulation_and_assigned_policy(system, method):
    _, client, headers = system
    if method == 'edm':
        registered = register_dataset(client, headers)
        assert registered.status_code == 201, registered.text
        detection = {'edm_rules': edm_policy(registered.json()['id'])['edm_rules']}
        positive = 'Alice Morgan account 00123456789'
        negative = 'Bob Taylor account 00123456789'
        expected_detector = 'edm'
    elif method == 'idm':
        registered = register_document(client, headers)
        assert registered.status_code == 201, registered.text
        detection = {'protected_document_ids': [registered.json()['id']], 'idm_min_chars': 120}
        positive = 'Synthetic document excerpt. ' + TEXT
        negative = OTHER
        expected_detector = 'idm'
    else:
        detection = {'conditions': {'detectors': ['ssn']}}
        positive = 'Synthetic SSN 123-45-6789'
        negative = 'Synthetic SSN 000-45-6789'
        expected_detector = 'ssn'

    profile_name = f'Synthetic {method} classification'
    profiles_path = '/api/classification-library/profiles'
    created = client.post(profiles_path, headers=headers, json={
        'name': profile_name,
        'category': 'Synthetic fixtures',
        'policy': {'name': profile_name, **detection},
    })
    assert created.status_code == 201, created.text
    profile = created.json()
    assert profile['revision'] == 1 and profile['policy']['action'] == 'audit'

    for sample, expected in [(positive, True), (negative, False)]:
        simulated = client.post('/api/policies/test', headers=headers, json={
            'policy': profile['policy'], 'text': sample, 'channel': 'managed_transfer',
        })
        assert simulated.status_code == 200, simulated.text
        assert simulated.json()['matched'] is expected
        if expected:
            assert any(finding['detector'] == expected_detector for finding in simulated.json()['findings'])

    assigned = client.post('/api/policies', headers=headers, json=profile['policy'] | {
        'name': f'Enforce {profile_name}',
        'priority': 1,
        'mode': 'enforce',
        'action': 'block',
        'classification_source_id': profile['id'],
        'classification_source_revision': profile['revision'],
    })
    assert assigned.status_code == 201, assigned.text
    assert assigned.json()['classification_source_id'] == profile['id']
    assert assigned.json()['classification_source_revision'] == profile['revision']
    listed = client.get(profiles_path, headers=headers)
    assert listed.status_code == 200, listed.text
    item = next(item for item in listed.json()['items'] if item['id'] == profile['id'])
    assert item['linked_policy_count'] == 1

    _, device, _ = enroll(client, headers)
    evaluated = client.post('/api/agent/evaluate', headers=device, json=event(text=positive))
    assert evaluated.status_code == 200, evaluated.text
    assert evaluated.json()['policy_id'] == assigned.json()['id']
    assert evaluated.json()['action'] == 'block'
