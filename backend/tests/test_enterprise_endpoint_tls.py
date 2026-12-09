"""Exercise the agent's real HTTPS transport against an isolated backend."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ipaddress
import socket
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.responses import RedirectResponse
import pytest
import uvicorn

from test_platform import system


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject, issuer, key, signer, *, ca=False, hostname=None):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        ).add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(hostname))]),
            critical=False,
        )
    return builder.sign(signer, hashes.SHA256())


@contextmanager
def _plaintext_listener():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


@pytest.fixture
def tls_endpoint(system, tmp_path, monkeypatch):
    app, client, admin_headers = system
    project = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(project / "agent" / "src"))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root_name = _name("Synthetic Azee TLS test root")
    root = _certificate(root_name, root_name, ca_key, ca_key, ca=True)
    leaf = _certificate(_name("Azee TLS test"), root_name, leaf_key, ca_key, hostname="127.0.0.1")
    cert_path = tmp_path / "tls-cert.pem"
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path = tmp_path / "tls-key.pem"
    key_path.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    ca_pem = root.public_bytes(serialization.Encoding.PEM).decode("ascii")

    with _plaintext_listener() as (plaintext_url, plaintext_requests):
        @app.get("/api/test-transport-downgrade")
        def redirect_to_plaintext():
            return RedirectResponse(plaintext_url + "/unexpected-plaintext", status_code=302)

        # The application ends with a catch-all frontend route.
        app.router.routes.insert(0, app.router.routes.pop())

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            url = f"https://127.0.0.1:{listener.getsockname()[1]}"
            config = uvicorn.Config(
                app, log_level="error", access_log=False, lifespan="off", timeout_graceful_shutdown=1,
                ssl_keyfile=str(key_path), ssl_certfile=str(cert_path),
            )
            server = uvicorn.Server(config)
            thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 10
                while not server.started and thread.is_alive() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert server.started, "Isolated HTTPS backend did not start"
                yield url, ca_pem, client, admin_headers, plaintext_url, plaintext_requests
            finally:
                server.should_exit = True
                thread.join(timeout=10)
                assert not thread.is_alive(), "Isolated HTTPS backend did not stop"


def test_real_tls_enrollment_heartbeat_and_revocation(tls_endpoint, tmp_path):
    from azee_agent.core import API, Agent, AgentConnectionError, enroll

    url, ca_pem, client, admin_headers, _, _ = tls_endpoint
    assert API(url, ca_certificate=ca_pem).call("/health")["status"] == "ok"
    response = client.post("/api/endpoints/enrollment", headers=admin_headers, json={})
    assert response.status_code in (200, 201)
    root = tmp_path / "authorized"
    root.mkdir()
    path = tmp_path / "endpoint" / "agent.json"
    endpoint_id = enroll(
        path, url, response.json()["token"], [str(root)],
        name="Synthetic HTTPS endpoint", ca_certificate=ca_pem,
    )
    agent = Agent(path)
    assert "server_time" in agent.heartbeat()
    assert agent.config["endpoint_id"] == endpoint_id
    assert client.post(f"/api/endpoints/{endpoint_id}/revoke", headers=admin_headers).status_code == 200
    with pytest.raises(AgentConnectionError) as failure:
        agent.heartbeat()
    assert failure.value.code == "device_unauthorized"


def test_real_tls_rejects_unknown_ca_and_hostname_mismatch(tls_endpoint):
    from azee_agent.core import API, AgentConnectionError

    url, ca_pem, *_ = tls_endpoint
    with pytest.raises(AgentConnectionError) as untrusted:
        API(url).call("/health")
    assert untrusted.value.code == "certificate_untrusted"

    # This certificate has only the IP SAN, not a DNS SAN for localhost.
    with pytest.raises(AgentConnectionError) as mismatch:
        API(url.replace("127.0.0.1", "localhost"), ca_certificate=ca_pem).call("/health")
    assert mismatch.value.code == "certificate_untrusted"


def test_real_tls_never_downgrades_or_falls_back_to_plaintext(tls_endpoint):
    from azee_agent.core import API, AgentConnectionError

    url, ca_pem, _, _, plaintext_url, requests = tls_endpoint
    with pytest.raises(AgentConnectionError) as redirected:
        API(url, ca_certificate=ca_pem).call("/test-transport-downgrade")
    assert redirected.value.code == "redirect_rejected"
    assert requests == []

    with pytest.raises(AgentConnectionError):
        API(plaintext_url.replace("http://", "https://"), ca_certificate=ca_pem).call("/health")
    assert requests == []


