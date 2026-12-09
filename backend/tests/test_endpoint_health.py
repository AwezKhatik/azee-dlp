from datetime import datetime, timedelta, timezone

from azee.db import Config, Endpoint, Event, uid
from azee.endpoint_health import fresh
from test_platform import system, enroll


def checks(response):
    return {item['id']: item for item in response.json()['checks']}


def test_health_auth_no_fabricated_ocr_or_service(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    path = f'/api/endpoints/{identifier}/health'
    assert client.get(path).status_code == 401
    assert client.get(path, headers=device).status_code == 401
    result = client.get(path, headers=headers)
    assert result.status_code == 200
    fields = checks(result)
    assert fields['agent']['status'] == 'online'
    assert fields['ocr']['status'] == 'not_reported'
    assert fields['device_service']['status'] == 'not_reported'
    assert fields['last_inspection']['status'] == 'not_reported'
    assert client.get('/api/endpoints/missing/health', headers=headers).status_code == 404


def test_health_keeps_service_independent_from_watcher_and_reports_scan_failure(system):
    app, client, headers = system
    identifier, _, _ = enroll(client, headers)
    stamp = datetime.now(timezone.utc).isoformat()
    with app.state.factory() as db:
        endpoint = db.get(Endpoint, identifier)
        endpoint.last_seen = (datetime.now(timezone.utc)-timedelta(hours=1)).isoformat()
        endpoint.capabilities = ['local_document_ocr']
        db.add(Config(key='device_policy_result:'+identifier, body={'revision': 0, 'runtime': 'service', 'usb_write': 'unchanged', 'wpd_write': 'unchanged', 'reported_at': stamp}))
        db.add(Event(id=uid(), endpoint_id=identifier, client_event_id=uid(), body={'decision': {'scan_status': 'failed'}, 'private': 'never show this value'}))
        db.commit()
    result = client.get(f'/api/endpoints/{identifier}/health', headers=headers)
    fields = checks(result)
    assert fields['agent']['status'] == 'offline'
    assert fields['ocr']['status'] == 'stale'
    assert fields['device_service']['status'] == 'reported'
    assert fields['last_inspection']['status'] == 'failed'
    assert result.json()['overall'] == 'needs_attention'
    assert 'never show this value' not in result.text


def test_revocation_and_portable_reports_never_imply_installed_service_health(system):
    app, client, headers = system
    identifier, _, _ = enroll(client, headers)
    with app.state.factory() as db:
        db.add(Config(key='device_policy_result:'+identifier, body={'revision': 0, 'runtime': 'portable', 'usb_write': 'unchanged', 'wpd_write': 'unchanged', 'reported_at': datetime.now(timezone.utc).isoformat()}))
        db.commit()
    assert checks(client.get(f'/api/endpoints/{identifier}/health', headers=headers))['device_service']['status'] == 'not_reported'
    client.post(f'/api/endpoints/{identifier}/revoke', headers=headers)
    assert checks(client.get(f'/api/endpoints/{identifier}/health', headers=headers))['agent']['status'] == 'revoked'


def test_freshness_rejects_naive_future_and_malformed_timestamps():
    clock = datetime.now(timezone.utc)
    assert fresh(clock.isoformat(), clock)
    assert not fresh((clock+timedelta(days=1)).isoformat(), clock)
    assert not fresh(clock.replace(tzinfo=None).isoformat(), clock)
    assert not fresh('invalid', clock)
