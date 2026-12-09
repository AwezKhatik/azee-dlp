"""New adapters use the real backend policy, incident and receipt contracts."""
from email.message import EmailMessage
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'agent/src'))
from azee_agent.mail_filter import inspect_message
from azee_agent.managed_actions import release_text
from azee_agent.cloud_scan import scan
from test_platform import system, enroll, event


def endpoint(client, credentials):
    agent = Mock()
    def call(path, payload=None):
        response = client.post('/api' + path, headers=credentials, json=payload)
        assert response.status_code == 200, response.text
        return response.json()
    agent.api.call.side_effect = call
    agent.submit.side_effect = lambda payload: call('/agent/events', payload)
    return agent


def test_real_mail_policy_blocks_and_records_incident(system):
    _, client, admin = system
    _, credentials, _ = enroll(client, admin)
    agent = endpoint(client, credentials)
    message = EmailMessage()
    message.set_content('Synthetic card: 4111 1111 1111 1111')
    assert not inspect_message(agent, message.as_bytes(), ['external@example.test'])['allowed']
    incidents = client.get('/api/incidents', headers=admin).json()['items']
    assert incidents


def test_real_clipboard_policy_prevents_sink_call(system):
    _, client, admin = system
    _, credentials, _ = enroll(client, admin)
    sink = Mock()
    result = release_text(endpoint(client, credentials), b'4111 1111 1111 1111', 'clipboard', sink=sink)
    assert not result['released']
    sink.assert_not_called()


def test_real_print_approval_and_tampered_receipt_rejected(system):
    _, client, admin = system
    _, credentials, _ = enroll(client, admin)
    agent = endpoint(client, credentials)
    sink = Mock()
    assert release_text(agent, b'Ordinary synthetic text', 'print', 'Test printer', sink)['released']
    sink.assert_called_once()
    payload = event(operation='managed_print', enforcement='observed')
    decision = client.post('/api/agent/evaluate', headers=credentials, json=payload).json()
    assert 'decision_receipt' in decision
    payload.update(decision_receipt=decision['decision_receipt'], destination='tampered')
    assert client.post('/api/agent/events', headers=credentials, json=payload).status_code == 422


def test_cloud_discovery_posts_to_real_backend(system, monkeypatch):
    _, client, admin = system
    _, credentials, _ = enroll(client, admin)
    reader = Mock()
    data = b'4111 1111 1111 1111'
    reader.listing.return_value = {'value': [{'id': 'item', 'file': {}, 'name': 'cloud.txt', 'size': len(data)}]}
    reader.content.return_value = data
    monkeypatch.setattr('azee_agent.cloud_scan.extract', lambda data, name, metadata: data.decode())
    report = scan(endpoint(client, credentials), reader, 'drive', 'folder')
    assert report['complete'] and report['reported'] == 1
