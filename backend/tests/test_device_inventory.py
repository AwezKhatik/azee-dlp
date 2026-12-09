import pytest
from sqlalchemy import select

from azee.db import Audit, Config
from test_platform import system, enroll


def snapshot(**updates):
    return {"status": "ready", "devices": [{"id": "a" * 64, "kind": "disk", "name": "Synthetic USB", "vendor_id": "123a", "product_id": "456b", "serial_hash": "b" * 64}], "controls": {"usb_write": "configured_deny_write", "wpd_write": "unconfigured", "source": "local_policy"}, **updates}


def test_snapshot_authentication_revocation_and_endpoint_isolation(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    other, other_device, _ = enroll(client, headers)
    path = f"/api/endpoints/{identifier}/devices"
    assert client.post("/api/agent/devices", json=snapshot()).status_code == 401
    assert client.post("/api/agent/devices", headers=headers, json=snapshot()).status_code == 401
    assert client.get(path, headers=device).status_code == 401
    assert client.get(path).status_code == 401
    assert client.get(path, headers=headers).json()["status"] == "not_reported"
    assert client.post("/api/agent/devices", headers=device, json=snapshot()).status_code == 200
    assert client.get(f"/api/endpoints/{other}/devices", headers=headers).json()["status"] == "not_reported"
    assert client.post("/api/agent/devices", headers=other_device, json=snapshot(status="failed", devices=[], error_code="inventory_timeout")).status_code == 200
    assert client.get(path, headers=headers).json()["status"] == "ready"
    assert client.post(f"/api/endpoints/{identifier}/revoke", headers=headers).status_code == 200
    assert client.post("/api/agent/devices", headers=device, json=snapshot()).status_code == 401
    assert client.get("/api/endpoints/missing/devices", headers=headers).status_code == 404


def test_only_changed_snapshots_advance_revision_and_audit(system):
    app, client, headers = system
    identifier, device, _ = enroll(client, headers)
    report = snapshot()
    report["devices"].append({"id": "c" * 64, "kind": "wpd", "name": "Synthetic phone"})
    first = client.post("/api/agent/devices", headers=device, json=report)
    assert first.json() == {"ok": True, "revision": 1, "changed": True}
    report["devices"].reverse()
    assert client.post("/api/agent/devices", headers=device, json=report).json() == {"ok": True, "revision": 1, "changed": False}
    report["devices"] = []
    assert client.post("/api/agent/devices", headers=device, json=report).json()["revision"] == 2
    response = client.get(f"/api/endpoints/{identifier}/devices", headers=headers).json()
    assert response["reported_at"] and response["revision"] == 2
    assert response["attribution"] == "endpoint-reported"
    assert response["devices"] == []
    with app.state.factory() as db:
        rows = list(db.scalars(select(Audit).where(Audit.action == "endpoint.device_inventory_changed")))
        assert len(rows) == 2
        assert all("Synthetic" not in row.resource and "b" * 64 not in row.resource for row in rows)
    assert client.get("/api/audit/verify", headers=headers).json()["valid"]


@pytest.mark.parametrize("change", [
    {"serial": "raw-private-serial"},
    {"devices": [{"id": "a" * 64, "kind": "disk", "serial": "raw-private-serial"}]},
    {"devices": [{"id": "raw-private-serial", "kind": "disk"}]},
    {"devices": [{"id": "a" * 64, "kind": "disk", "serial_hash": "raw-private-serial"}]},
    {"devices": [{"id": "a" * 64, "kind": "disk", "name": "raw-private-serial\n"}]},
    {"devices": [{"id": "a" * 64, "kind": "disk"}] * 257},
    {"devices": [{"id": "a" * 64, "kind": "disk"}] * 2},
    {"controls": {"usb_write": "blocked", "wpd_write": "unconfigured"}},
    {"status": "ready", "truncated": True},
    {"error_code": "raw-private-serial"},
])
def test_reject_unbounded_raw_or_misleading_device_reports(system, change):
    app, client, headers = system
    identifier, device, _ = enroll(client, headers)
    response = client.post("/api/agent/devices", headers=device, json=snapshot(**change))
    assert response.status_code == 422
    assert "raw-private-serial" not in response.text
    with app.state.factory() as db:
        assert db.get(Config, "device_inventory:" + identifier) is None


def test_incomplete_inventory_is_explicit_and_cannot_appear_clean(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    response = client.post("/api/agent/devices", headers=device, json=snapshot(status="partial", truncated=True, error_code="inventory_timeout"))
    assert response.status_code == 200
    result = client.get(f"/api/endpoints/{identifier}/devices", headers=headers).json()
    assert result["status"] == "partial" and result["truncated"]
    assert result["error_code"] == "inventory_timeout"
    assert result["controls"]["usb_write"] == "configured_deny_write"
