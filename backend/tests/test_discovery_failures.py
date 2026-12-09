from test_platform import system, enroll, event


def test_failed_watched_image_is_visible_in_discovery(system):
    _, client, headers = system
    _, device, _ = enroll(client, headers)
    response = client.post('/api/agent/events', headers=device, json=event(
        channel='file_watch', filename='image.png', file_path='fixture/image.png',
        text='', enforcement='observed', extraction={
            'inspection_status': 'failed', 'method': 'ocr', 'file_type': 'image',
            'failures': [{'code': 'ocr_runtime_unavailable'}]}))
    assert response.status_code == 200
    assert response.json()['inspection_complete'] is False
    rows = client.get('/api/discovery', headers=headers).json()['items']
    assert len(rows) == 1
    assert rows[0]['scan_status'] == 'failed'
    assert rows[0]['classifications'] == []
    assert rows[0]['extraction']['failures'][0]['code'] == 'ocr_runtime_unavailable'


def test_known_watched_file_clears_stale_classification(system):
    _, client, headers = system
    _, device, _ = enroll(client, headers)
    assert client.post('/api/agent/events', headers=device, json=event(
        channel='file_watch', enforcement='observed')).status_code == 200
    before = client.get('/api/discovery', headers=headers).json()['items']
    assert len(before) == 1 and before[0]['classifications']
    assert client.post('/api/agent/events', headers=device, json=event(
        channel='file_watch', text='ordinary meeting notes', file_sha256='b' * 64,
        enforcement='observed')).status_code == 200
    after = client.get('/api/discovery', headers=headers).json()['items']
    assert len(after) == 1 and after[0]['id'] == before[0]['id']
    assert after[0]['classifications'] == []
    assert after[0]['scan_status'] == 'scanned_no_findings'


def test_new_clean_watcher_event_does_not_expand_inventory(system):
    _, client, headers = system
    _, device, _ = enroll(client, headers)
    assert client.post('/api/agent/events', headers=device, json=event(
        channel='file_watch', text='ordinary meeting notes', enforcement='observed')).status_code == 200
    assert client.get('/api/discovery', headers=headers).json()['total'] == 0


def test_explicit_discovery_still_records_clean_files(system):
    _, client, headers = system
    _, device, _ = enroll(client, headers)
    assert client.post('/api/agent/events', headers=device, json=event(
        channel='discovery', text='ordinary meeting notes', enforcement='observed')).status_code == 200
    row = client.get('/api/discovery', headers=headers).json()['items'][0]
    assert row['scan_status'] == 'scanned_no_findings'
