from unittest.mock import Mock
from test_platform import system


def test_gateway_never_forwards_blocked_or_unknown_target(system, monkeypatch):
    app, client, admin = system
    app.state.settings.managed_upload_targets = {'approved': 'https://upload.example.test/accept'}
    sender = Mock(return_value=201)
    monkeypatch.setattr('azee.upload_forwarder.forward', sender)
    blocked = client.post('/api/gateway/forward/approved', headers=admin,
                          files={'file': ('card.txt', b'4111 1111 1111 1111', 'text/plain')})
    assert blocked.status_code == 403
    unknown = client.post('/api/gateway/forward/unapproved', headers=admin,
                          files={'file': ('plain.txt', b'ordinary', 'text/plain')})
    assert unknown.status_code == 404
    sender.assert_not_called()


def test_gateway_forwards_only_inspected_snapshot(system, monkeypatch):
    app, client, admin = system
    app.state.settings.managed_upload_targets = {'approved': 'https://upload.example.test/accept'}
    sender = Mock(return_value=201)
    monkeypatch.setattr('azee.upload_forwarder.forward', sender)
    data = b'Ordinary synthetic text'
    response = client.post('/api/gateway/forward/approved', headers=admin,
                           files={'file': ('plain.txt', data, 'text/plain')})
    assert response.status_code == 200, response.text
    assert response.json()['forwarded'] is True
    sender.assert_called_once_with('https://upload.example.test/accept', data, 'plain.txt')


def test_gateway_timeout_is_unconfirmed_and_not_retried(system, monkeypatch):
    app, client, admin = system
    app.state.settings.managed_upload_targets = {'approved': 'https://upload.example.test/accept'}
    sender = Mock(side_effect=TimeoutError())
    monkeypatch.setattr('azee.upload_forwarder.forward', sender)
    response = client.post('/api/gateway/forward/approved', headers=admin,
                           files={'file': ('plain.txt', b'ordinary', 'text/plain')})
    assert response.status_code == 502 and response.json()['forwarded'] is None
    assert sender.call_count == 1


def test_gateway_forward_requires_authentication(system, monkeypatch):
    _, client, _ = system
    sender = Mock()
    monkeypatch.setattr('azee.upload_forwarder.forward', sender)
    assert client.post('/api/gateway/forward/approved', files={'file': ('a.txt', b'ordinary')}).status_code in {401, 403}
    sender.assert_not_called()


def test_forwarder_rejects_private_destination_before_connect(monkeypatch):
    import pytest
    from azee import upload_forwarder
    monkeypatch.setattr(upload_forwarder.socket, 'getaddrinfo', lambda *args, **kw: [(2, 1, 6, '', ('127.0.0.1', 443))])
    connect = Mock()
    monkeypatch.setattr(upload_forwarder.socket, 'create_connection', connect)
    with pytest.raises(ValueError):
        upload_forwarder.forward('https://internal.example.test', b'synthetic', 'test.txt')
    connect.assert_not_called()


def test_forwarder_never_follows_redirect_or_returns_remote_body(monkeypatch):
    import pytest
    from azee import upload_forwarder
    monkeypatch.setattr(upload_forwarder.socket, 'getaddrinfo', lambda *args, **kw: [(2, 1, 6, '', ('8.8.8.8', 443))])
    requests = []
    class FakeConnection:
        def __init__(self, *args, **kw): pass
        def request(self, *args, **kw): requests.append((args, kw))
        def getresponse(self): return Mock(status=302)
        def close(self): pass
    monkeypatch.setattr(upload_forwarder.http.client, 'HTTPSConnection', FakeConnection)
    with pytest.raises(ValueError):
        upload_forwarder.forward('https://approved.example.test/upload', b'exact-snapshot', 'test\r\n.txt')
    assert len(requests) == 1
    assert requests[0][1]['body'] == b'exact-snapshot'
    assert '\r' not in requests[0][1]['headers']['X-Azee-Filename']
