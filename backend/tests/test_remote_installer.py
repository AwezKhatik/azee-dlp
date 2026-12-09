"""Remote connector address and trusted public CA overlay checks."""
import json
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from azee.db import Enrollment
from azee.security import hash_token
from azee.installer import configured_ca, is_loopback_origin
from test_platform import system


def ca(tmp_path, valid_ca=True):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic LAN CA')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=valid_ca, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    path = tmp_path/'ca.pem'
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def setup_template(app, tmp_path):
    path = tmp_path/'base.exe'
    path.write_bytes(b'MZ'+b'synthetic-not-executable'*100)
    app.state.settings.windows_agent_path = str(path)


def test_remote_rejects_loopback_before_using_token(system, tmp_path):
    app, client, headers = system
    setup_template(app, tmp_path)
    token = client.post('/api/endpoints/enrollment', headers=headers, json={}).json()['token']
    for origin in ['http://127.0.0.1:8765', 'https://localhost', 'https://LOCALHOST.', 'https://x.localhost',
                   'https://127.2.3.4', 'https://127.1', 'https://2130706433', 'https://0x7f000001', 'https://[::1]', 'https://[::ffff:127.0.0.1]', 'https://0.0.0.0', 'http://192.168.12.180:8766']:
        result = client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'server_url': origin, 'target': 'remote'})
        assert result.status_code == 422, (origin, result.text)
    assert client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'target': 'remote'}).status_code == 422
    assert client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'target': 'local', 'server_url': 'http://127.0.0.1:8765'}).status_code == 200
    with app.state.factory() as db:
        assert db.get(Enrollment, hash_token(token)).used is False


def test_configured_ca_is_public_and_only_bound_to_configured_origin(system, tmp_path):
    app, client, headers = system
    setup_template(app, tmp_path)
    settings = app.state.settings
    settings.agent_server_url = 'https://192.168.12.180:8766'
    settings.agent_ca_certificate = str(ca(tmp_path))
    token = client.post('/api/endpoints/enrollment', headers=headers, json={}).json()['token']
    metadata = client.get('/api/endpoints/installer', headers=headers)
    assert metadata.json()['ca_included'] is True and metadata.json()['connection_scope'] == 'remote'
    assert 'BEGIN CERTIFICATE' not in metadata.text
    response = client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'target': 'remote'})
    assert response.status_code == 200, response.text
    size = struct.unpack('>I', response.content[-12:-8])[0]
    payload = json.loads(response.content[-12-size:-12])
    assert payload['version'] == 2 and payload['ca_certificate'] == Path(settings.agent_ca_certificate).read_text()
    assert 'PRIVATE KEY' not in payload['ca_certificate']
    other = client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'target': 'remote', 'server_url': 'https://other.example.test'})
    size = struct.unpack('>I', other.content[-12:-8])[0]
    payload = json.loads(other.content[-12-size:-12])
    assert payload['version'] == 1 and 'ca_certificate' not in payload
    Path(settings.agent_ca_certificate).write_text('not a certificate')
    assert client.post('/api/endpoints/installer', headers=headers, json={'token': token, 'target': 'remote'}).status_code == 503


def test_ca_validation_rejects_leaf_private_keys_and_multiple_certs(system, tmp_path):
    app, _, _ = system
    settings = app.state.settings
    settings.agent_server_url = 'https://dlp.example.test'
    settings.agent_ca_certificate = str(ca(tmp_path, False))
    with pytest.raises(ValueError):
        configured_ca(settings, settings.agent_server_url)
    path = ca(tmp_path)
    settings.agent_ca_certificate = str(path)
    valid = path.read_bytes()
    for data in [valid+valid, valid+b'-----BEGIN PRIVATE KEY-----', b'x'*4097]:
        path.write_bytes(data)
        with pytest.raises(ValueError):
            configured_ca(settings, settings.agent_server_url)
    assert is_loopback_origin('https://[::ffff:127.0.0.1]')
