"""Safe diagnostics and verified private-CA enrollment contracts."""
from datetime import datetime, timedelta, timezone
import io
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import Mock, patch
import urllib.error
import urllib.request
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from azee_agent.core import API, Agent, AgentError, AgentConnectionError, connection_failure_message, enroll
from azee_agent.bundle import validate_bundle, encode_bundle, read_bundle, bundle_summary


@pytest.fixture(scope="module")
def ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic agent test CA")])
    now = datetime.now(timezone.utc)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False).sign(key, hashes.SHA256())
    return key, cert, cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.parametrize("reason,code", [
    (socket.gaierror(-2, "secret-token.example"), "dns_failed"),
    (ConnectionRefusedError(10061, "secret-token"), "connection_refused"),
    (TimeoutError("secret-token"), "connection_timeout"),
    (ssl.SSLCertVerificationError(1, "secret-token"), "certificate_untrusted"),
    (ssl.SSLError(1, "secret-token"), "tls_failed"),
    (OSError("secret-token"), "server_unreachable"),
])
def test_network_errors_do_not_echo_details(reason, code):
    api = API("https://example.invalid", "secret-token")
    api.opener = SimpleNamespace(open=Mock(side_effect=urllib.error.URLError(reason)))
    with pytest.raises(AgentConnectionError) as caught:
        api.call("/agent/heartbeat", {})
    assert caught.value.code == code
    assert "secret-token" not in str(caught.value)
    assert "secret-token" not in connection_failure_message(caught.value, "https://example.invalid")


@pytest.mark.parametrize("path,code", [("/agent/enroll", "enrollment_rejected"), ("/agent/heartbeat", "device_unauthorized")])
def test_unauthorized_context_does_not_display_remote_body(path, code):
    error = urllib.error.HTTPError("https://private.invalid", 401, "secret-token", {}, io.BytesIO(b"secret-token raw response"))
    api = API("https://example.invalid")
    api.opener = SimpleNamespace(open=Mock(side_effect=error))
    with pytest.raises(AgentConnectionError) as caught:
        api.call(path, {})
    assert caught.value.code == code and "secret-token" not in str(caught.value)


def test_wizard_sanitizes_unknown_errors_and_explains_loopback():
    assert "secret-token" not in connection_failure_message(AgentError("secret-token"))
    text = connection_failure_message(AgentConnectionError("connection_refused"), "http://127.0.0.1:8765")
    assert "loopback" in text and "another computer" in text
    assert "fresh agent download" in connection_failure_message(AgentError("Enrollment package expired; download a new one from your administrator"))


def test_v2_ca_bundle_and_legacy_contract(ca, tmp_path):
    pem = ca[2]
    body = {"version": 2, "token": "t"*43, "server_url": "https://localhost:8766", "name": "Synthetic endpoint", "expires_at": (datetime.now(timezone.utc)+timedelta(minutes=30)).isoformat(), "ca_certificate": pem}
    assert validate_bundle(body) == body
    path = tmp_path/"agent.exe"
    path.write_bytes(b"MZ-test-only"+encode_bundle(body))
    assert read_bundle(path) == body
    assert "ca_certificate" not in bundle_summary(body) and "token" not in bundle_summary(body)
    for changes in ({"version": 1}, {"server_url": "http://127.0.0.1:8765"}, {"ca_certificate": "invalid"}, {"ca_certificate": pem+pem}, {"ca_certificate": pem+"-----BEGIN PRIVATE KEY-----"}):
        with pytest.raises(AgentError):
            validate_bundle(body | changes)
    legacy = {k: v for k, v in body.items() if k != "ca_certificate"} | {"version": 1}
    assert validate_bundle(legacy) == legacy
    with pytest.raises(AgentError):
        API("http://127.0.0.1:8765", ca_certificate=pem)
    api = API("https://localhost", ca_certificate=pem)
    handler = next(h for h in api.opener.handlers if isinstance(h, urllib.request.HTTPSHandler))
    assert handler._context.check_hostname and handler._context.verify_mode == ssl.CERT_REQUIRED


def test_real_https_ca_trust_and_hostname_verification(ca, tmp_path):
    ca_key, ca_cert, pem = ca
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])).issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False).add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).sign(ca_key, hashes.SHA256())
    certpath, keypath = tmp_path/"server.pem", tmp_path/"server.key"
    certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keypath.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            data = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certpath, keypath)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert API(f"https://localhost:{server.server_port}", ca_certificate=pem).call("/health")["status"] == "ok"
        for url, trust in [(f"https://localhost:{server.server_port}", None), (f"https://127.0.0.1:{server.server_port}", pem)]:
            with pytest.raises(AgentConnectionError) as caught:
                API(url, ca_certificate=trust).call("/health")
            assert caught.value.code == "certificate_untrusted"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_enrollment_save_failure_is_not_token_expiry(tmp_path):
    root = tmp_path/"authorized"
    root.mkdir()
    with patch("azee_agent.core.API.call", return_value={"token": "device-token", "endpoint_id": "device", "policy_version": 1}), patch("azee_agent.core.write_private", side_effect=AgentError("secret-file-detail")):
        with pytest.raises(AgentConnectionError) as caught:
            enroll(tmp_path/"agent.json", "https://example.invalid", "enrollment-token", [str(root)])
    assert caught.value.code == "enrollment_state_not_saved" and "secret-file-detail" not in str(caught.value)


def test_same_origin_ca_change_is_verified_before_persistence(ca, tmp_path):
    from cryptography.fernet import Fernet
    agent = object.__new__(Agent)
    agent.path = tmp_path/"agent.json"
    agent.config = {"server": "https://example.invalid/api", "token": "existing-token", "roots": ["unchanged"], "policy_version": 1}
    agent.cipher = Fernet(Fernet.generate_key())
    oldapi = object()
    agent.api = oldapi
    original = dict(agent.config)
    with patch("azee_agent.core.API") as klass, patch("azee_agent.core.write_private") as write:
        klass.return_value.call.side_effect = AgentConnectionError("certificate_untrusted")
        with pytest.raises(AgentConnectionError):
            agent.refresh_connection(ca[2])
        assert agent.config == original and agent.api is oldapi and not write.called
    with patch("azee_agent.core.API") as klass, patch("azee_agent.core.write_private") as write:
        klass.return_value.call.side_effect = [{"server_time": "synthetic"}, {"version": 2, "policies": []}]
        agent.refresh_connection(ca[2])
        assert agent.config["ca_certificate"] == ca[2] and agent.config["roots"] == ["unchanged"]
        assert agent.config["token"] == "existing-token" and write.call_count == 2
