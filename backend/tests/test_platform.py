import hashlib
from datetime import datetime, timedelta, timezone
import json
import io
import zipfile
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from azee.config import Settings
from azee.main import create_app
from azee.db import Audit, Evidence, Event, Incident, Enrollment, Integration, Delivery, UploadObject, PolicyRevision, uid, now
from azee.detection import luhn, destination_matches, extract, InspectionError, evaluate
from azee.security import hash_token, validate_webhook
from azee.worker import process_once


@pytest.fixture
def system(tmp_path):
    settings = Settings(database_url="sqlite:///" + str(tmp_path / "test.db"), state_dir=str(tmp_path), secret_key="fixture-secret-" * 6, admin_password="testing-password-only-123", frontend_dir=str(tmp_path / "missing"))
    app = create_app(settings)
    client = TestClient(app)
    login = client.post("/api/auth/login", json={"username": "admin", "password": settings.admin_password})
    assert login.status_code == 200, login.text
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    yield app, client, headers
    client.close()
    app.state.engine.dispose()


def enroll(client, headers):
    token = client.post("/api/endpoints/enrollment", headers=headers, json={}).json()["token"]
    body = {"token": token, "name": "Fixture endpoint", "platform": "test", "capabilities": ["managed_transfer", "file_watch"], "username": "fixture-user"}
    response = client.post("/api/agent/enroll", json=body)
    assert response.status_code == 200, response.text
    return response.json()["endpoint_id"], {"Authorization": "Bearer " + response.json()["token"]}, body


def event(**kw):
    text = "Payment card: 4111 1111 1111 1111"
    return {"client_event_id": uid(), "channel": "managed_transfer", "operation": "copy", "filename": "financial.txt", "file_path": "fixture/financial.txt", "file_size": len(text), "file_sha256": hashlib.sha256(text.encode()).hexdigest(), "text": text, "destination": "https://unapproved.example/upload", "occurred_at": now(), "enforcement": "blocked", **kw}


def test_auth_role_and_session_boundaries(system):
    _, client, headers = system
    assert client.get("/api/overview").status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    created = client.post("/api/users", headers=headers, json={"username": "viewer", "password": "viewer-test-password-123", "role": "viewer"})
    assert created.status_code == 201
    token = client.post("/api/auth/login", json={"username": "viewer", "password": "viewer-test-password-123"}).json()["access_token"]
    viewer = {"Authorization": "Bearer " + token}
    assert client.get("/api/overview", headers=viewer).status_code == 200
    assert client.get("/api/audit", headers=viewer).status_code == 403
    assert client.post("/api/endpoints/enrollment", json={}, headers=viewer).status_code == 403
    assert client.post("/api/auth/logout", headers=viewer).status_code == 200
    assert client.get("/api/overview", headers=viewer).status_code == 401


def test_enrollment_expiry_replay_revocation(system):
    app, client, headers = system
    identifier, device, body = enroll(client, headers)
    assert client.post("/api/agent/enroll", json=body).status_code == 401
    assert client.get("/api/overview", headers=device).status_code == 401
    assert client.get("/api/agent/policies", headers=headers).status_code == 401
    with app.state.factory() as db, db.begin():
        db.add(Enrollment(token_hash=hash_token("expired"), expires_at=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat()))
    assert client.post("/api/agent/enroll", json=body | {"token": "expired"}).status_code == 401
    assert client.post("/api/endpoints/" + identifier + "/revoke", headers=headers).status_code == 200
    assert client.get("/api/agent/policies", headers=device).status_code == 401


def test_incident_evidence_redaction_and_idempotency(system):
    app, client, headers = system
    _, device, _ = enroll(client, headers)
    body = event()
    response = client.post("/api/agent/events", json=body, headers=device)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["action"] == "block" and result["incident_id"]
    duplicate = client.post("/api/agent/events", json=body, headers=device).json()
    assert duplicate["duplicate"] and duplicate["event_id"] == result["event_id"]
    detail = client.get("/api/incidents/" + result["incident_id"], headers=headers).json()
    assert len(detail["events"]) == 1 and len(detail["evidence"]) == 3
    assert detail["events"][0]["attribution"] == "agent_reported"
    for e in detail["evidence"]:
        fetched = client.get("/api/evidence/" + e["id"], headers=headers)
        assert fetched.json()["verified"]
        assert "4111" not in fetched.text
    with app.state.factory() as db:
        assert "4111" not in json.dumps(db.scalar(select(Event)).body)
        assert "4111" not in db.scalar(select(Evidence)).ciphertext
    assert client.get("/api/audit/verify", headers=headers).json()["valid"]


def test_evidence_and_audit_tamper_detection(system):
    app, client, headers = system
    _, device, _ = enroll(client, headers)
    incident_id = client.post("/api/agent/events", headers=device, json=event()).json()["incident_id"]
    detail = client.get("/api/incidents/" + incident_id, headers=headers).json()
    identifier = detail["evidence"][0]["id"]
    with app.state.factory() as db, db.begin():
        row = db.get(Evidence, identifier)
        row.ciphertext = row.ciphertext[:-6] + "AAAAAA"
    assert client.get("/api/evidence/" + identifier, headers=headers).status_code == 409
    with app.state.factory() as db, db.begin():
        db.scalar(select(Audit).limit(1)).action = "altered"
    assert not client.get("/api/audit/verify", headers=headers).json()["valid"]


def test_policy_simulation_exception_and_rollback(system):
    _, client, headers = system
    policy = client.get("/api/policies", headers=headers).json()["items"][0]
    policy["conditions"]["excluded_destinations"] = ["approved.example"]
    test = {"policy": policy, "text": "4111 1111 1111 1111", "destination": "https://approved.example/path", "channel": "managed_transfer"}
    assert client.post("/api/policies/test", headers=headers, json=test).json()["action"] == "allow"
    test["destination"] = "https://approved.example.evil.test"
    assert client.post("/api/policies/test", headers=headers, json=test).json()["action"] == "block"
    updated = client.put("/api/policies/" + policy["id"], headers=headers, json=policy | {"mode": "audit"})
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    rolled = client.post("/api/policies/" + policy["id"] + "/rollback", headers=headers, json={"version": 1})
    assert rolled.json()["version"] == 3 and rolled.json()["mode"] == "enforce"


def test_exact_matching_write_only_and_regex_budget(system):
    _, client, headers = system
    policy = {"name": "Exact records", "mode": "enforce", "action": "block", "conditions": {}, "exact_values": ["record-123456"]}
    created = client.post("/api/policies", headers=headers, json=policy)
    assert created.status_code == 201
    assert "record-123456" not in created.text and created.json()["exact_match_count"] == 1
    _, device, _ = enroll(client, headers)
    decision = client.post("/api/agent/evaluate", headers=device, json=event(text="record-123456"))
    assert decision.json()["action"] == "block"
    bad = {"name": "Timeout", "conditions": {}, "custom_patterns": [{"name": "slow", "pattern": "(a+)+$"}]}
    response = client.post("/api/policies/test", headers=headers, json={"policy": bad, "text": "a" * 100000 + "!"})
    assert response.status_code == 200, response.text
    assert response.json()["action"] == "allow"


@pytest.mark.parametrize("pattern", [r"secret(?=value)", r"(secret)\1", "["])
def test_re2_policy_api_rejects_unsupported_syntax(system, pattern):
    _, client, headers = system
    policy = {"name": "RE2 validation", "custom_patterns": [{"name": "Custom", "pattern": pattern}]}
    for route, payload in [("/api/policies", policy), ("/api/policies/test", {"policy": policy, "text": "secretvalue"})]:
        response = client.post(route, headers=headers, json=payload)
        assert response.status_code == 422, response.text
        assert "RE2" in response.text
        assert all("input" not in error for error in response.json()["detail"])


def test_re2_policy_api_case_insensitive_match(system):
    _, client, headers = system
    policy = {"name": "Employee IDs", "mode": "enforce", "action": "block", "custom_patterns": [{"name": "Employee ID", "pattern": r"\bEMP-[0-9]{4}\b"}]}
    created = client.post("/api/policies", headers=headers, json=policy)
    assert created.status_code == 201, created.text
    response = client.post("/api/policies/test", headers=headers, json={"policy": policy, "text": "emp-1234"})
    assert response.status_code == 200, response.text
    assert response.json()["action"] == "block"
    assert response.json()["findings"][0]["count"] == 1


def test_context_policy_roundtrip_evaluation_and_discovery(system):
    _, client, headers = system
    pattern = {"name": "Internal network address", "pattern": r"\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b",
               "context_keywords": ["server"], "context_distance": 2, "validator": "ipv4", "min_matches": 2,
               "context_match": "any", "context_direction": "both", "context_excluded_keywords": []}
    policy = {"name": "Validated network context", "priority": 0, "mode": "enforce", "action": "block", "custom_patterns": [pattern]}
    created = client.post("/api/policies", headers=headers, json=policy)
    assert created.status_code == 201, created.text
    assert created.json()["custom_patterns"] == [pattern]
    assert client.put("/api/policies/" + created.json()["id"], headers=headers, json=policy).json()["custom_patterns"] == [pattern]
    _, device, _ = enroll(client, headers)
    assert next(p for p in client.get("/api/agent/policies", headers=device).json()["policies"] if p["name"] == policy["name"])["custom_patterns"] == [pattern]
    good = "SERVER: 192.168.1.1 server: 10.0.0.1"
    bad = "server: 999.168.1.1 server: 10.0.0.1"
    for text, expected in [(good, True), (bad, False)]:
        simulation = client.post("/api/policies/test", headers=headers, json={"policy": policy, "text": text})
        assert simulation.status_code == 200, simulation.text
        assert simulation.json()["matched"] is expected
        decision = client.post("/api/agent/evaluate", headers=device, json=event(text=text))
        assert decision.status_code == 200, decision.text
        assert decision.json()["matched"] is expected
        reported = client.post("/api/agent/events", headers=device, json=event(text=text, channel="discovery", file_path="fixture/" + str(expected) + ".txt", enforcement="observed"))
        assert reported.status_code == 200, reported.text
    rows = client.get("/api/discovery", headers=headers).json()["items"]
    assert next(r for r in rows if r["path"] == "fixture/True.txt")["classifications"] == [pattern["name"]]
    assert next(r for r in rows if r["path"] == "fixture/False.txt")["classifications"] == []
    assert good not in str(rows)


def test_context_candidate_budget_api_fails_closed(system, monkeypatch):
    _, client, headers = system
    policy = {"name": "Bounded candidates", "priority": 0, "mode": "enforce", "action": "block", "custom_patterns": [
        {"name": "Code", "pattern": "ID-[0-9]+", "context_keywords": ["account"], "context_distance": 2}]}
    assert client.post("/api/policies", headers=headers, json=policy).status_code == 201
    _, device, _ = enroll(client, headers)
    monkeypatch.setattr("azee.detection.MAX_CUSTOM_CANDIDATES", 2)
    response = client.post("/api/agent/evaluate", headers=device, json=event(text="ID-1 ID-2 account: ID-3"))
    assert response.status_code == 422 and response.json()["action"] == "block"
    assert response.json()["inspection_complete"] is False


def test_re2_legacy_rollback_cannot_allow_uninspected_transfer(system):
    app, client, headers = system
    policy = {"name": "Legacy policy", "priority": 0, "mode": "enforce", "action": "block", "custom_patterns": [{"name": "Legacy", "pattern": "marker"}]}
    created = client.post("/api/policies", headers=headers, json=policy).json()
    with app.state.factory() as db, db.begin():
        revision = db.scalar(select(PolicyRevision).where(PolicyRevision.policy_id == created["id"], PolicyRevision.version == 1))
        legacy = dict(revision.body)
        legacy["custom_patterns"] = [{"name": "Legacy", "pattern": "marker(?=value)"}]
        revision.body = legacy
    assert client.post("/api/policies/" + created["id"] + "/rollback", headers=headers, json={"version": 1}).status_code == 200
    _, device, _ = enroll(client, headers)
    response = client.post("/api/agent/evaluate", headers=device, json=event(text="ordinary text"))
    assert response.status_code == 422, response.text
    assert response.json()["action"] == "block"
    assert response.json()["inspection_complete"] is False
    assert "RE2" in response.json()["detail"]


def test_gateway_denies_sensitive_and_uninspectable(system):
    app, client, headers = system
    r = client.post("/api/gateway/upload", headers=headers, files={"file": ("card.txt", b"4111 1111 1111 1111", "text/plain")}, data={"destination": "https://example.test"})
    assert r.status_code == 403 and r.json()["enforcement"] == "blocked"
    r = client.post("/api/gateway/upload", headers=headers, files={"file": ("binary.bin", b"\x00\x01\x02", "application/octet-stream")})
    assert r.status_code == 403 and r.json()["scan_status"] == "failed"
    r = client.post("/api/gateway/upload", headers=headers, files={"file": ("hello.txt", b"ordinary public content", "text/plain")})
    assert r.status_code == 200 and not r.json()["retained"] and not r.json()["forwarded"]
    r = client.post("/api/gateway/upload", headers=headers, files={"file": ("hello.txt", b"ordinary public content", "text/plain")}, data={"retain": "true"})
    assert r.status_code == 200 and r.json()["object_id"]
    assert client.get("/api/uploads/" + r.json()["object_id"], headers=headers).content == b"ordinary public content"


def test_image_ocr_gateway_fail_closed_and_private_metadata(system, monkeypatch):
    import azee_ocr
    app, client, headers = system
    image_bytes = b"\x89PNG\r\n\x1a\nsynthetic-image-bytes"
    def recognize(data, filename, **kwargs):
        assert data == image_bytes and filename == "card.png"
        return {"text": "4111 1111 1111 1111", "inspection_status": "inspected", "engine": "PaddleOCR"}
    monkeypatch.setattr(azee_ocr, "extract_document", recognize, raising=False)
    monkeypatch.setattr(azee_ocr, "availability", lambda: {"enabled": True, "configured": True, "status": "configured"})
    response = client.post("/api/gateway/upload", headers=headers, files={"file": ("card.png", image_bytes, "image/png")})
    assert response.status_code == 403
    with app.state.factory() as db:
        evidence = db.scalar(select(Evidence).where(Evidence.kind == "file_metadata"))
        metadata = app.state.security.decrypt(evidence.ciphertext, evidence.id + ":" + evidence.kind)
        assert metadata["extraction"]["method"] == "ocr"
        assert metadata["extraction"]["inspection_status"] == "inspected"
        assert "4111" not in json.dumps(metadata)
        assert not db.scalar(select(UploadObject))
    def fail(*args, **kwargs):
        raise azee_ocr.OCRError("internal details must not be disclosed")
    monkeypatch.setattr(azee_ocr, "extract_document", fail, raising=False)
    response = client.post("/api/gateway/upload", headers=headers, files={"file": ("card.png", image_bytes)})
    assert response.status_code == 403 and response.json()["scan_status"] == "failed" and "internal details" not in response.text


def test_ocr_status_auth_and_no_paths(system, monkeypatch):
    import azee_ocr
    _, client, headers = system
    monkeypatch.setattr(azee_ocr, "availability", lambda: {"enabled": True, "configured": True, "status": "configured", "path": "private-host-path"})
    assert client.get("/api/ocr/status").status_code == 401
    response = client.get("/api/ocr/status", headers=headers)
    assert response.status_code == 200 and response.json()["status"] == "configured"
    assert "private-host-path" not in response.text


def test_ocr_does_not_block_server_event_loop(system, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    import azee_ocr
    _, client, headers = system
    entered, release = threading.Event(), threading.Event()
    def recognize(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return {"text": "public", "inspection_status": "inspected"}
    monkeypatch.setattr(azee_ocr, "extract_document", recognize, raising=False)
    monkeypatch.setattr(azee_ocr, "availability", lambda: {"enabled": True, "configured": True, "status": "configured"})
    # A shared portal models requests served by the same event loop.
    with client, ThreadPoolExecutor(max_workers=2) as executor:
        upload = executor.submit(client.post, "/api/gateway/upload", headers=headers, files={"file": ("sample.png", b"\x89PNG\r\n\x1a\nimage")})
        assert entered.wait(5)
        try:
            status = executor.submit(client.get, "/api/ocr/status", headers=headers)
            assert status.result(timeout=2).status_code == 200
        finally:
            release.set()
        assert upload.result(timeout=5).status_code == 200


def test_gateway_device_scope_uses_same_decision_for_enforcement(system):
    _, client, headers = system
    created = client.post("/api/policies", headers=headers, json={"name": "Gateway only", "mode": "enforce", "action": "block", "priority": 0, "keywords": ["sensitive-gateway-marker"], "conditions": {"endpoint_ids": ["managed-gateway"]}})
    assert created.status_code == 201
    result = client.post("/api/gateway/upload", headers=headers, files={"file": ("scope.txt", b"sensitive-gateway-marker")}, data={"retain": "true"})
    assert result.status_code == 403
    assert result.json()["action"] == "block" and result.json()["enforcement"] == "blocked"
    assert not result.json()["retained"]


def test_upload_expiry_and_disabled_evidence(system):
    app, client, headers = system
    files = {"file": ("public.txt", b"ordinary public text")}
    response = client.post("/api/gateway/upload", headers=headers, files=files, data={"retain": "true"})
    identifier = response.json()["object_id"]
    with app.state.factory() as db, db.begin():
        db.get(UploadObject, identifier).expires_at = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert client.get("/api/uploads/" + identifier, headers=headers).status_code == 404
    assert client.post("/api/retention", headers=headers, json={"dry_run": True}).json()["counts"]["uploads"] == 1
    client.post("/api/retention", headers=headers, json={"dry_run": False})
    with app.state.factory() as db:
        assert db.get(UploadObject, identifier) is None
    client.put("/api/settings", headers=headers, json={"evidence_enabled": False, "retention_days": 30})
    assert client.post("/api/gateway/upload", headers=headers, files=files, data={"retain": "true"}).status_code == 409
    _, device, _ = enroll(client, headers)
    incident = client.post("/api/agent/events", headers=device, json=event()).json()["incident_id"]
    detail = client.get("/api/incidents/" + incident, headers=headers).json()
    assert detail["evidence"] == [] and "file_path" not in detail["events"][0]


def test_event_details_encrypted_viewer_denied_and_revision_preserved(system):
    app, client, headers = system
    _, device, _ = enroll(client, headers)
    result = client.post("/api/agent/events", headers=device, json=event(file_path="private-path-marker")).json()
    assert result["policy_version"] == 1 and result["policy_snapshot"]["version"] == 1
    with app.state.factory() as db:
        assert "private-path-marker" not in json.dumps(db.get(Event, result["event_id"]).body)
    detail = client.get("/api/incidents/" + result["incident_id"], headers=headers).json()
    assert detail["events"][0]["file_path"] == "private-path-marker"
    client.post("/api/users", headers=headers, json={"username": "viewer", "password": "viewer-password-test-123", "role": "viewer"})
    token = client.post("/api/auth/login", json={"username": "viewer", "password": "viewer-password-test-123"}).json()["access_token"]
    viewer = {"Authorization": "Bearer " + token}
    restricted = client.get("/api/incidents/" + result["incident_id"], headers=viewer).json()
    assert restricted["evidence"] == [] and "file_path" not in restricted["events"][0]
    assert client.get("/api/evidence/" + detail["evidence"][0]["id"], headers=viewer).status_code == 403
    audit = client.get("/api/audit", headers=headers).json()["items"]
    assert any(x["action"] == "incident.evidence_read" for x in audit)


def test_exact_whitespace_and_total_budget(system, monkeypatch):
    _, client, headers = system
    policy = {"name": "Whitespace", "mode": "enforce", "action": "block", "exact_values": ["Alice   Smith\t123"], "conditions": {}}
    assert client.post("/api/policies/test", headers=headers, json={"policy": policy, "text": "alice\nSmith 123"}).json()["action"] == "block"
    policy["exact_values"] = ["word " * 17]
    assert client.post("/api/policies", headers=headers, json=policy).status_code == 422
    import azee.detection as module
    clock = iter([0, 2])
    monkeypatch.setattr(module.time, "monotonic", lambda: next(clock))
    with pytest.raises(InspectionError, match="Total policy"):
        evaluate([], {"text": "ordinary"}, b"test-key")


def test_docx_all_text_parts_run_adjacency_and_unsupported_content():
    from docx import Document
    document = Document()
    document.add_paragraph("Ordinary memo")
    header = document.sections[0].header.paragraphs[0]
    header.add_run("4111 1111 ")
    header.add_run("1111 1111")
    output = io.BytesIO()
    document.save(output)
    assert "4111 1111 1111 1111" in extract(output.getvalue(), "header.docx")
    with zipfile.ZipFile(io.BytesIO(output.getvalue())) as original:
        payloads = {name: original.read(name) for name in original.namelist()}
    for extra in ("word/media/hidden.png", "word/secret.html"):
        target = io.BytesIO()
        with zipfile.ZipFile(target, "w") as z:
            for name, content in payloads.items():
                z.writestr(name, content)
            z.writestr(extra, b"sensitive")
        with pytest.raises(InspectionError):
            extract(target.getvalue(), "unsupported.docx")
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w") as z:
        for name, content in payloads.items():
            if name == "word/document.xml":
                content = content.replace(b"<w:body>", b'<w:body><w:altChunk r:id="hidden"/>')
            z.writestr(name, content)
    with pytest.raises(InspectionError):
        extract(target.getvalue(), "chunk.docx")


def test_peak_risk_factors_stay_with_peak_score(system):
    _, client, headers = system
    _, device, _ = enroll(client, headers)
    first = client.post("/api/agent/events", headers=device, json=event(file_size=2 * 1024 * 1024)).json()
    second = client.post("/api/agent/events", headers=device, json=event(file_size=20)).json()
    assert first["incident_id"] == second["incident_id"]
    detail = client.get("/api/incidents/" + first["incident_id"], headers=headers).json()
    assert detail["risk_score"] == first["risk_score"]
    assert detail["risk_factors"] == first["risk_factors"]


def test_request_limit_and_validation_do_not_echo_sensitive_input(system):
    _, client, headers = system
    response = client.post("/api/policies", headers=headers, json={"name": "invalid", "exact_values": ["private-marker-" * 40]})
    assert response.status_code == 422 and "private-marker" not in response.text
    response = client.post("/api/auth/login", content=b"x" * (7 * 1024 * 1024 + 1), headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def test_demo_and_dashboard_apis(system):
    _, client, headers = system
    assert client.post("/api/demo/seed", headers=headers).json()["created"] == 6
    assert client.post("/api/demo/seed", headers=headers).json()["created"] == 0
    for path in ("overview", "analytics", "discovery", "incidents", "endpoints", "integrations", "settings", "capabilities", "notifications"):
        response = client.get("/api/" + path, headers=headers)
        assert response.status_code == 200, (path, response.text)
    overview = client.get("/api/overview", headers=headers).json()
    assert overview["incidents"] == 6 and overview["blocked"] == 2 and overview["is_demo"]
    assert overview["healthy_endpoints"] == 0


def test_csv_formula_escape_and_retention_preserves_open(system):
    app, client, headers = system
    _, device, _ = enroll(client, headers)
    result = client.post("/api/agent/events", headers=device, json=event(filename="=2+2.txt")).json()
    report = client.get("/api/reports/incidents.csv", headers=headers)
    assert "'=2+2.txt" in report.text
    with app.state.factory() as db, db.begin():
        row = db.get(Incident, result["incident_id"])
        row.updated_at = (datetime.now(timezone.utc) - timedelta(days=100)).isoformat()
    assert client.post("/api/retention", headers=headers, json={"dry_run": True}).json()["counts"]["incidents"] == 0
    with app.state.factory() as db, db.begin():
        db.get(Incident, result["incident_id"]).status = "resolved"
    assert client.post("/api/retention", headers=headers, json={"dry_run": False}).json()["counts"]["incidents"] == 1
    assert client.get("/api/audit/verify", headers=headers).json()["valid"]


def test_webhook_ssrf_rejection_and_worker_retry(system):
    app, client, headers = system
    for url in ("http://example.com", "https://127.0.0.1/x", "https://[::1]/x", "https://user:pass@example.com"):
        r = client.post("/api/integrations", headers=headers, json={"name": "unsafe", "url": url, "secret": "signing-secret-fixture-123"})
        assert r.status_code == 422
    client.post("/api/demo/seed", headers=headers)
    with app.state.factory() as db, db.begin():
        incident = db.scalar(select(Incident))
        integration = Integration(id=uid(), name="Fixture", url="https://example.com", enabled=True, encrypted_secret="")
        integration.encrypted_secret = app.state.security.encrypt({"secret": "test-signing-key"}, "integration:" + integration.id)
        db.add(integration)
        db.add(Delivery(integration_id=integration.id, incident_id=incident.id))
    delivered = []
    assert process_once(app.state.factory, app.state.security, sender=lambda u, p, s: delivered.append(p))
    assert delivered[0]["type"] == "dlp.incident"
    with app.state.factory() as db:
        assert db.scalar(select(Delivery)).status == "delivered"


def test_detector_boundaries():
    assert luhn("4111 1111 1111 1111")
    assert not luhn("4111 1111 1111 1112")
    assert not luhn("0000000000000000")
    assert destination_matches("https://a.example.test/path", "*.example.test")
    assert not destination_matches("https://example.test.evil", "*.example.test")
    with pytest.raises(InspectionError):
        extract(b"\x00bad", "bad.bin")


def test_oidc_signed_claim_validation_and_role_mapping(system, monkeypatch):
    import jwt
    from types import SimpleNamespace
    from cryptography.hazmat.primitives.asymmetric import rsa
    app, client, _ = system
    app.state.settings.oidc_issuer = "https://identity.example.test"
    app.state.settings.oidc_audience = "azee-test"
    app.state.settings.oidc_jwks_url = "https://identity.example.test/jwks"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(jwt.PyJWKClient, "get_signing_key_from_jwt", lambda self, token: SimpleNamespace(key=key.public_key()))
    claims = {"sub": "synthetic-identity", "iss": app.state.settings.oidc_issuer, "aud": "azee-test", "exp": datetime.now(timezone.utc) + timedelta(minutes=5), "roles": ["analyst"]}
    token = jwt.encode(claims, key, algorithm="RS256")
    result = client.post("/api/auth/oidc", headers={"Authorization": "Bearer " + token})
    assert result.status_code == 200, result.text
    assert result.json()["user"]["role"] == "analyst"
    for invalid in ({"aud": "wrong"}, {"iss": "https://attacker.example.test"}, {"exp": datetime.now(timezone.utc) - timedelta(minutes=1)}):
        rejected = jwt.encode(claims | invalid, key, algorithm="RS256")
        assert client.post("/api/auth/oidc", headers={"Authorization": "Bearer " + rejected}).status_code == 401
    forged = jwt.encode(claims, b"not-an-rsa-key", algorithm="HS256")
    assert client.post("/api/auth/oidc", headers={"Authorization": "Bearer " + forged}).status_code == 401


def test_production_configuration_rejects_weak_setup(tmp_path):
    with pytest.raises(RuntimeError, match="at least 14"):
        Settings(state_dir=str(tmp_path), admin_password="weak").prepare()
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        Settings(state_dir=str(tmp_path), environment="production", secret_key="x" * 50, admin_password="valid-test-password").prepare()


def test_personalized_installer_requires_admin_and_unused_token(system, tmp_path):
    import struct
    app, client, headers = system
    binary = tmp_path / "base.exe"
    base = b"MZ" + b"synthetic-not-executable-fixture" * 100
    binary.write_bytes(base)
    app.state.settings.windows_agent_path = str(binary)
    assert client.get("/api/endpoints/installer").status_code == 401
    assert client.get("/api/endpoints/installer", headers=headers).json()["available"]
    issue = client.post("/api/endpoints/enrollment", headers=headers, json={}).json()
    request = {"token": issue["token"], "server_url": "https://dlp.example.test", "name": "Authorized fixture"}
    response = client.post("/api/endpoints/installer", headers=headers, json=request)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "Azee-DLP-Connect.exe" in response.headers["content-disposition"]
    assert response.content.startswith(base) and response.content.endswith(b"AZEEBND1")
    size = struct.unpack(">I", response.content[-12:-8])[0]
    payload = json.loads(response.content[-12-size:-12])
    assert payload == {"version": 1, "token": issue["token"], "server_url": "https://dlp.example.test", "expires_at": issue["expires_at"], "name": "Authorized fixture"}
    from azee_agent.bundle import read_bundle
    downloaded = tmp_path / "personalized.exe"
    downloaded.write_bytes(response.content)
    assert read_bundle(downloaded) == payload
    assert len(response.content) == int(response.headers["content-length"])
    with app.state.factory() as db:
        assert not db.get(Enrollment, hash_token(issue["token"])).used
        assert issue["token"] not in "".join(row.resource for row in db.scalars(select(Audit)))
    enrolled = client.post("/api/agent/enroll", json={"token": payload["token"], "name": payload["name"], "platform": "Windows"})
    assert enrolled.status_code == 200
    assert client.post("/api/endpoints/installer", headers=headers, json=request).status_code == 409
    assert client.post("/api/agent/enroll", json={"token": payload["token"], "name": "second", "platform": "Windows"}).status_code == 401
    client.post("/api/users", headers=headers, json={"username": "analyst", "password": "installer-analyst-password", "role": "analyst"})
    token = client.post("/api/auth/login", json={"username": "analyst", "password": "installer-analyst-password"}).json()["access_token"]
    assert client.post("/api/endpoints/installer", headers={"Authorization": "Bearer " + token}, json=request).status_code == 403


def test_installer_rejects_expiry_unsafe_server_and_missing_template(system, tmp_path):
    app, client, headers = system
    binary = tmp_path / "base.exe"
    app.state.settings.windows_agent_path = str(binary)
    issue = client.post("/api/endpoints/enrollment", headers=headers, json={}).json()
    request = {"token": issue["token"], "server_url": "http://127.0.0.1:8765"}
    assert not client.get("/api/endpoints/installer", headers=headers).json()["available"]
    assert client.post("/api/endpoints/installer", headers=headers, json=request).status_code == 503
    binary.write_bytes(b"MZ" + b"x" * 1024)
    from azee_agent.bundle import read_bundle
    downloaded = tmp_path / "personalized.exe"
    for label in ("", "x" * 180):
        response = client.post("/api/endpoints/installer", headers=headers, json=request | {"name": label})
        assert response.status_code == 200
        downloaded.write_bytes(response.content)
        assert read_bundle(downloaded)["name"] == (label or "Authorized endpoint")
    assert client.post("/api/endpoints/installer", headers=headers, json=request | {"name": "invalid\nname"}).status_code == 422
    for bad in ("http://remote.example.test", "https://user:pass@example.test", "https:///missing", "https://example.test?token=secret", "https://example.test:bad"):
        assert client.post("/api/endpoints/installer", headers=headers, json=request | {"server_url": bad}).status_code == 422
    with app.state.factory() as db, db.begin():
        db.get(Enrollment, hash_token(issue["token"])).expires_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    assert client.post("/api/endpoints/installer", headers=headers, json=request).status_code == 409
    binary.write_bytes(b"MZ" + b"x" * 1024 + b"AZEEBND1")
    assert not client.get("/api/endpoints/installer", headers=headers).json()["available"]



def test_ocr_toggle_persistence_audit_and_gateway_enforcement(system, monkeypatch):
    import azee_ocr
    app, client, headers = system
    monkeypatch.setattr(azee_ocr, 'availability', lambda: {'enabled': True, 'configured': True, 'status': 'configured', 'path': 'private-path'})
    calls = []
    def recognize(*args, **kwargs):
        if not kwargs.get('ocr_enabled', True):
            return {'text': '', 'inspection_status': 'failed', 'failures': [{'code': 'ocr_disabled'}]}
        calls.append(args)
        return {'text': 'public image text', 'inspection_status': 'inspected'}
    monkeypatch.setattr(azee_ocr, 'extract_document', recognize, raising=False)
    assert client.get('/api/ocr/status', headers=headers).json()['enabled'] is True
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': False}).json()['status'] == 'disabled'
    assert client.get('/api/ocr/status', headers=headers).json()['configured'] is True
    for route in ['/api/gateway/upload', '/api/gateway/inspect']:
        response = client.post(route, headers=headers, files={'file': ('image.png', b'\x89PNG\r\n\x1a\nimage')})
        assert response.status_code == (403 if route.endswith("upload") else 200)
        assert response.json()["inspection_complete"] is False
    assert calls == []
    assert client.post('/api/gateway/upload', headers=headers, files={'file': ('file.txt', b'public text')}).status_code == 200
    restarted = create_app(app.state.settings)
    try:
        with TestClient(restarted) as second:
            assert second.get('/api/ocr/status', headers=headers).json()['enabled'] is False
    finally:
        restarted.state.engine.dispose()
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': True}).json()['enabled'] is True
    assert client.post('/api/gateway/upload', headers=headers, files={'file': ('image.png', b'\x89PNG\r\n\x1a\nimage')}).status_code == 200
    assert len(calls) == 1
    with app.state.factory() as db:
        rows = list(db.scalars(select(Audit).where(Audit.action == 'ocr.settings.updated')))
        assert [r.resource for r in rows] == ['server-image-ocr:disabled', 'server-image-ocr:enabled']
    assert client.get('/api/audit/verify', headers=headers).json()['valid']


def test_ocr_toggle_authorization_validation_and_unavailable_runtime(system, monkeypatch):
    import azee_ocr
    _, client, headers = system
    monkeypatch.setattr(azee_ocr, 'availability', lambda: {'enabled': False, 'configured': False, 'status': 'disabled'})
    assert client.put('/api/ocr/settings', json={'enabled': False}).status_code == 401
    for role in ['viewer', 'analyst']:
        assert client.post('/api/users', headers=headers, json={'username': role, 'password': 'testing-role-password-123', 'role': role}).status_code == 201
        token = client.post('/api/auth/login', json={'username': role, 'password': 'testing-role-password-123'}).json()['access_token']
        restricted = {'Authorization': 'Bearer ' + token}
        assert client.get('/api/ocr/status', headers=restricted).status_code == 200
        assert client.put('/api/ocr/settings', headers=restricted, json={'enabled': False}).status_code == 403
    for body in [{'enabled': 'false'}, {'enabled': 0}, {}, {'enabled': False, 'extra': True}]:
        assert client.put('/api/ocr/settings', headers=headers, json=body).status_code == 422
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': True}).status_code == 409
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': False}).status_code == 200
    monkeypatch.setattr(azee_ocr, 'availability', lambda: {'enabled': False, 'configured': True, 'status': 'disabled'})
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': True}).status_code == 409


def test_ocr_toggle_does_not_disable_agent_events(system, monkeypatch):
    import azee_ocr
    _, client, headers = system
    monkeypatch.setattr(azee_ocr, 'availability', lambda: {'enabled': True, 'configured': True, 'status': 'configured'})
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': False}).status_code == 200
    _, device, _ = enroll(client, headers)
    reported = client.post('/api/agent/events', headers=device, json=event(filename='card.png', extraction={'method': 'ocr', 'engine': 'PaddleOCR', 'inspection_status': 'inspected'}))
    assert reported.status_code == 200 and reported.json()['action'] == 'block'


def test_ocr_status_when_client_is_missing(system, monkeypatch):
    import sys
    _, client, headers = system
    monkeypatch.setitem(sys.modules, 'azee_ocr', None)
    assert client.get('/api/ocr/status', headers=headers).json()['status'] == 'unavailable'
    assert client.put('/api/ocr/settings', headers=headers, json={'enabled': True}).status_code == 409


def test_incomplete_gateway_requires_explicit_guarded_acknowledgment(system, monkeypatch):
    import azee_ocr
    app, client, headers = system
    monkeypatch.setattr(azee_ocr, "availability", lambda: {"enabled": True, "configured": True, "status": "configured"})
    monkeypatch.setattr(azee_ocr, "extract_document", lambda *a, **kw: {
        "text": "ordinary", "inspection_status": "partial", "file_type": "pdf",
        "coverage": {"pages_total": 2, "pages_scanned": 1}, "failures": [{"code": "page_limit"}]})
    assert client.put("/api/ocr/settings", headers=headers, json={"enabled": True, "inspection_failure_mode": "open", "inspection_failure_max_risk": 80}).status_code == 200
    def upload(**data):
        return client.post("/api/gateway/upload", headers=headers, files={"file": ("sample.pdf", b"%PDF-1.7\nfixture")}, data=data)
    denied = upload()
    assert denied.status_code == 403 and denied.json()["action"] == "warn"
    accepted = upload(acknowledge_warning="true")
    assert accepted.status_code == 200
    assert accepted.json()["scan_status"] == "partial"
    assert accepted.json()["inspection_complete"] is False
    assert accepted.json()["enforcement"] == "warned"
    with app.state.factory() as db:
        assert db.scalar(select(Audit).where(Audit.action == "gateway.incomplete_inspection.acknowledged"))
    assert client.get("/api/discovery", headers=headers).status_code == 200
    # A lower risk threshold cannot authorize a partial scan.
    client.put("/api/ocr/settings", headers=headers, json={"enabled": True, "inspection_failure_mode": "open", "inspection_failure_max_risk": 25})
    assert upload(acknowledge_warning="true").status_code == 403


def test_document_source_validation_and_private_offsets():
    from azee.schemas import EventInput
    from pydantic import ValidationError
    summary = {"inspection_status": "partial", "segments": [{"id": "s1", "method": "ocr", "source": {"page": 2, "object": 42}, "start": 0, "end": 9, "confidence": .8}], "failures": [{"code": "timeout"}]}
    body = event(text="123456789", extraction=summary)
    parsed = EventInput.model_validate(body).model_dump(mode="json")
    assert parsed["extraction"]["segments"][0]["source"]["object"] == 42
    assert "123456789" not in json.dumps(parsed["extraction"])
    summary["segments"][0]["end"] = 100
    with pytest.raises(ValidationError):
        EventInput.model_validate(body)
