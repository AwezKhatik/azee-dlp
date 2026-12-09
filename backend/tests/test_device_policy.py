from sqlalchemy import select

from azee.db import Audit, Config
from test_platform import system, enroll


def desired(revision=0, **kw):
    return {"revision": revision, "inventory_enabled": True, "usb_write": "deny_write", "wpd_write": "unmanaged", **kw}


def report(revision, **kw):
    return {"revision": revision, "usb_write": "configured_pending_verification", "wpd_write": "unchanged", **kw}


def test_versioned_desired_policy_compare_and_swap_and_audit(system):
    app, client, headers = system
    identifier, device, _ = enroll(client, headers)
    path = f"/api/endpoints/{identifier}/device-policy"
    initial = client.get(path, headers=headers).json()
    assert initial["desired"]["revision"] == 0
    assert initial["desired"]["inventory_enabled"] is False
    assert initial["result"] is None and not initial["pending"]
    first = client.put(path, headers=headers, json=desired())
    assert first.status_code == 200
    assert first.json()["desired"]["revision"] == 1
    assert first.json()["desired"]["updated_at"]
    assert first.json()["pending"]
    assert client.get("/api/agent/device-policy", headers=device).json() == first.json()["desired"]
    assert client.put(path, headers=headers, json=desired()).status_code == 409
    assert client.put(path, headers=headers, json=desired(1)).json() == first.json()
    second = client.put(path, headers=headers, json=desired(1, usb_write="restore"))
    assert second.json()["desired"]["revision"] == 2
    with app.state.factory() as db:
        assert db.get(Config, "device_policy:" + identifier + ":v1").body["usb_write"] == "deny_write"
        assert db.get(Config, "device_policy:" + identifier + ":v2").body["usb_write"] == "restore"
        assert len(list(db.scalars(select(Audit).where(Audit.action == "endpoint.device_policy_updated")))) == 2
    assert client.get("/api/audit/verify", headers=headers).json()["valid"]


def test_device_policy_role_boundaries_revocation_and_isolation(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    other, other_device, _ = enroll(client, headers)
    path = f"/api/endpoints/{identifier}/device-policy"
    assert client.get(path).status_code == 401
    assert client.put(path, headers=device, json=desired()).status_code == 401
    assert client.get("/api/agent/device-policy", headers=headers).status_code == 401
    client.post("/api/users", headers=headers, json={"username": "policy-viewer", "password": "viewer-test-password-123", "role": "viewer"})
    token = client.post("/api/auth/login", json={"username": "policy-viewer", "password": "viewer-test-password-123"}).json()["access_token"]
    viewer = {"Authorization": "Bearer " + token}
    assert client.get(path, headers=viewer).status_code == 403
    assert client.put(path, headers=viewer, json=desired()).status_code == 403
    assert client.post("/api/agent/device-policy/result", headers=headers, json=report(0)).status_code == 401
    assert client.put(path, headers=headers, json=desired()).status_code == 200
    assert client.get("/api/agent/device-policy", headers=other_device).json()["revision"] == 0
    assert client.get(f"/api/endpoints/{other}/device-policy", headers=headers).json()["result"] is None
    client.post(f"/api/endpoints/{identifier}/revoke", headers=headers)
    assert client.put(path, headers=headers, json=desired(1)).status_code == 409
    assert client.get("/api/agent/device-policy", headers=device).status_code == 401
    assert client.post("/api/agent/device-policy/result", headers=device, json=report(1)).status_code == 401
    assert client.get("/api/endpoints/missing/device-policy", headers=headers).status_code == 404


def test_reports_never_claim_effectiveness_and_delayed_results_do_not_regress(system):
    app, client, headers = system
    identifier, device, _ = enroll(client, headers)
    path = f"/api/endpoints/{identifier}/device-policy"
    client.put(path, headers=headers, json=desired())
    result_path = "/api/agent/device-policy/result"
    assert client.post(result_path, headers=device, json=report(2)).status_code == 409
    assert client.post(result_path, headers=device, json=report(1, usb_write="administrator_required")).status_code == 200
    result = client.get(path, headers=headers).json()
    assert not result["pending"]
    assert result["result"]["usb_write"] == "administrator_required"
    assert result["result"]["reported_at"]
    assert client.post(result_path, headers=device, json=report(1)).status_code == 200
    assert client.post(result_path, headers=device, json=report(1)).status_code == 200
    assert client.post(result_path, headers=device, json=report(0)).json()["stale"] is True
    assert client.get(path, headers=headers).json()["result"]["revision"] == 1
    client.put(path, headers=headers, json=desired(1, usb_write="restore"))
    assert client.get(path, headers=headers).json()["pending"]
    assert client.post(result_path, headers=device, json=report(1)).status_code == 200
    assert client.get(path, headers=headers).json()["pending"]
    assert client.post(result_path, headers=device, json=report(2, usb_write="restored_pending_verification")).status_code == 200
    assert not client.get(path, headers=headers).json()["pending"]
    with app.state.factory() as db:
        audits = list(db.scalars(select(Audit).where(Audit.action == "endpoint.device_policy_reported")))
        assert len(audits) == 3


def test_strict_allowlisted_policy_and_result_payloads(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    path = f"/api/endpoints/{identifier}/device-policy"
    for payload in [desired(command="evil"), desired(usb_write="allow"), desired(revision=True), desired(inventory_enabled="true"), desired(-1)]:
        assert client.put(path, headers=headers, json=payload).status_code == 422
    for payload in [report(0, command="evil"), report(0, usb_write="blocked"), report(-1), report(True)]:
        assert client.post("/api/agent/device-policy/result", headers=device, json=payload).status_code == 422


def test_service_runtime_attribution_is_explicit_and_allowlisted(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    path = f"/api/endpoints/{identifier}/device-policy"
    client.put(path, headers=headers, json=desired())
    endpoint = "/api/agent/device-policy/result"
    assert client.post(endpoint, headers=device, json=report(1)).status_code == 200
    assert client.get(path, headers=headers).json()["result"]["runtime"] == "portable"
    assert client.post(endpoint, headers=device, json=report(1, runtime="service")).status_code == 200
    assert client.get(path, headers=headers).json()["result"]["runtime"] == "service"
    assert client.post(endpoint, headers=device, json=report(1, runtime="raw-command-output")).status_code == 422
