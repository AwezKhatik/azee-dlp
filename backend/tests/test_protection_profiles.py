import pytest
from sqlalchemy import select

from azee.db import Audit, Config
from azee.protection_profiles import PROFILE, GROUP, ASSIGNMENT, history_key
from test_platform import system, enroll


def profile_body(**kw):
    return {"name": "USB read only", "description": "Synthetic test controls", "inventory_enabled": True,
            "usb_write": "deny_write", "wpd_write": "unmanaged", **kw}


def make_profile(client, headers, **kw):
    response = client.post("/api/protection-profiles", headers=headers, json=profile_body(**kw))
    assert response.status_code == 201, response.text
    return response.json()


def make_group(client, headers, endpoints, profile=None, name="Synthetic group"):
    response = client.post("/api/endpoint-groups", headers=headers, json={"name": name, "endpoint_ids": endpoints, "profile_id": profile["id"] if profile else None})
    assert response.status_code == 201, response.text
    return response.json()


def device(client, headers, identifier):
    return client.get(f"/api/endpoints/{identifier}/device-policy", headers=headers).json()


def edit_profile(client, headers, profile, **kw):
    body = {key: profile[key] for key in ("revision", "name", "description", "inventory_enabled", "usb_write", "wpd_write")}
    return client.put("/api/protection-profiles/" + profile["id"], headers=headers, json=body | kw)


def edit_group(client, headers, group, **kw):
    body = {key: group[key] for key in ("revision", "name", "endpoint_ids", "profile_id")}
    return client.put("/api/endpoint-groups/" + group["id"], headers=headers, json=body | kw)


def test_profile_creation_does_not_change_existing_devices_until_assignment(system):
    _, client, headers = system
    endpoint, auth, _ = enroll(client, headers)
    profile = make_profile(client, headers)
    assert device(client, headers, endpoint)["desired"]["revision"] == 0
    group = make_group(client, headers, [endpoint])
    assert device(client, headers, endpoint)["desired"]["revision"] == 0
    response = edit_group(client, headers, group, profile_id=profile["id"])
    assert response.status_code == 200
    policy = device(client, headers, endpoint)
    assert policy["desired"]["usb_write"] == "deny_write" and policy["pending"]
    assert policy["assignment"] == {"group_id": group["id"], "profile_id": profile["id"], "profile_revision": 1, "override": False}
    assert client.get("/api/agent/device-policy", headers=auth).json() == policy["desired"]


def test_profile_versions_propagate_and_rollback_retains_links(system):
    app, client, headers = system
    first, _, _ = enroll(client, headers)
    second, _, _ = enroll(client, headers)
    profile = make_profile(client, headers)
    group = make_group(client, headers, [first, second], profile)
    updated = edit_profile(client, headers, profile, wpd_write="deny_write").json()
    assert updated["revision"] == 2
    for identifier in (first, second):
        policy = device(client, headers, identifier)
        assert policy["desired"]["wpd_write"] == "deny_write"
        assert policy["assignment"]["profile_revision"] == 2
    assert edit_profile(client, headers, profile, wpd_write="restore").status_code == 409
    history = client.get(f"/api/protection-profiles/{profile['id']}/history", headers=headers).json()
    assert [row["revision"] for row in history["items"]] == [2, 1]
    rolled = client.post(f"/api/protection-profiles/{profile['id']}/rollback", headers=headers, json={"revision": 2, "target_revision": 1})
    assert rolled.status_code == 200 and rolled.json()["revision"] == 3
    for identifier in (first, second):
        policy = device(client, headers, identifier)
        assert policy["desired"]["wpd_write"] == "unmanaged"
        assert policy["assignment"]["group_id"] == group["id"]
        assert policy["assignment"]["profile_revision"] == 3
    with app.state.factory() as db:
        assert db.get(Config, history_key(PROFILE, profile["id"], 1)).body == profile
    assert client.get("/api/audit/verify", headers=headers).json()["valid"]


def test_individual_override_survives_profile_edit_and_group_rename_until_explicit_reapply(system):
    app, client, headers = system
    endpoint, _, _ = enroll(client, headers)
    profile = make_profile(client, headers)
    group = make_group(client, headers, [endpoint], profile)
    desired = device(client, headers, endpoint)["desired"]
    response = client.put(f"/api/endpoints/{endpoint}/device-policy", headers=headers,
                          json={key: desired[key] for key in ("revision", "inventory_enabled", "usb_write", "wpd_write")})
    assert response.status_code == 200 and response.json()["assignment"]["override"]
    with app.state.factory() as db:
        assert db.get(Config, history_key(GROUP, group["id"], 2)).body["overridden_endpoint_ids"] == [endpoint]
    updated = edit_profile(client, headers, profile, usb_write="restore")
    assert updated.status_code == 200
    assert device(client, headers, endpoint)["desired"]["usb_write"] == "deny_write"
    assert edit_group(client, headers, group, name="Stale override edit").status_code == 409
    group = client.get(f"/api/endpoint-groups/{group['id']}", headers=headers).json()
    assert client.post(f"/api/endpoint-groups/{group['id']}/apply", headers=headers,
                       json={"revision": group["revision"], "include_overrides": False}).json()["overridden_endpoint_ids"] == [endpoint]
    group = client.get(f"/api/endpoint-groups/{group['id']}", headers=headers).json()
    group = edit_group(client, headers, group, name="Renamed group").json()
    assert group["overridden_endpoint_ids"] == [endpoint]
    applied = client.post(f"/api/endpoint-groups/{group['id']}/apply", headers=headers,
                          json={"revision": group["revision"], "include_overrides": True})
    assert applied.status_code == 200
    assert applied.json()["overridden_endpoint_ids"] == []
    assert device(client, headers, endpoint)["desired"]["usb_write"] == "restore"
    assert device(client, headers, endpoint)["assignment"]["override"] is False
    assert client.post(f"/api/endpoint-groups/{group['id']}/apply", headers=headers,
                       json={"revision": group["revision"], "include_overrides": True}).status_code == 409


def test_profile_reassignment_is_explicit_and_reattaches_overrides(system):
    _, client, headers = system
    endpoint, _, _ = enroll(client, headers)
    first = make_profile(client, headers)
    second = make_profile(client, headers, name="Restore USB", usb_write="restore")
    group = make_group(client, headers, [endpoint], first)
    desired = device(client, headers, endpoint)["desired"]
    client.put(f"/api/endpoints/{endpoint}/device-policy", headers=headers,
               json={key: desired[key] for key in ("revision", "inventory_enabled", "usb_write", "wpd_write")})
    group = client.get(f"/api/endpoint-groups/{group['id']}", headers=headers).json()
    changed = edit_group(client, headers, group, profile_id=second["id"])
    assert changed.status_code == 200 and changed.json()["overridden_endpoint_ids"] == []
    assert device(client, headers, endpoint)["desired"]["usb_write"] == "restore"


def test_single_group_membership_and_removed_member_retains_controls(system):
    _, client, headers = system
    endpoint, _, _ = enroll(client, headers)
    profile = make_profile(client, headers)
    group = make_group(client, headers, [endpoint], profile)
    conflict = client.post("/api/endpoint-groups", headers=headers, json={"name": "Conflict", "endpoint_ids": [endpoint]})
    assert conflict.status_code == 409
    before = device(client, headers, endpoint)["desired"]
    group = edit_group(client, headers, group, endpoint_ids=[]).json()
    assert device(client, headers, endpoint)["desired"] == before
    assert device(client, headers, endpoint)["assignment"] is None
    replacement = make_group(client, headers, [endpoint], profile, name="Replacement")
    assert client.delete(f"/api/protection-profiles/{profile['id']}?revision=1", headers=headers).status_code == 409
    deleted = client.delete(f"/api/endpoint-groups/{replacement['id']}?revision=1", headers=headers)
    assert deleted.json()["existing_controls_retained"]
    assert device(client, headers, endpoint)["desired"] == before
    assert device(client, headers, endpoint)["assignment"] is None
    client.delete(f"/api/endpoint-groups/{group['id']}?revision={group['revision']}", headers=headers)
    assert client.delete(f"/api/protection-profiles/{profile['id']}?revision=1", headers=headers).status_code == 200
    assert client.get("/api/protection-profiles", headers=headers).json()["total"] == 0


def test_revoked_member_blocks_propagation_atomically(system):
    app, client, headers = system
    first, _, _ = enroll(client, headers)
    second, _, _ = enroll(client, headers)
    profile = make_profile(client, headers)
    group = make_group(client, headers, [first, second], profile)
    before = {identifier: device(client, headers, identifier) for identifier in (first, second)}
    client.post(f"/api/endpoints/{second}/revoke", headers=headers)
    assert edit_profile(client, headers, profile, usb_write="restore").status_code == 409
    for identifier in (first, second):
        assert device(client, headers, identifier) == before[identifier]
    assert client.get(f"/api/protection-profiles/{profile['id']}", headers=headers).json()["revision"] == 1
    with app.state.factory() as db:
        assert db.get(Config, history_key(PROFILE, profile["id"], 2)) is None
    repaired = edit_group(client, headers, group, endpoint_ids=[first])
    assert repaired.status_code == 200
    assert edit_profile(client, headers, profile, usb_write="restore").status_code == 200


def test_no_classification_or_arbitrary_execution_payload_and_bounded_schemas(system):
    _, client, headers = system
    for values in [profile_body(detectors=["credit_card"]), profile_body(command="evil"), profile_body(inventory_enabled="true"), profile_body(name=" \n "), profile_body(usb_write="allow")]:
        assert client.post("/api/protection-profiles", headers=headers, json=values).status_code == 422
    for group in [{"name": "Group", "endpoint_ids": ["x"] * 501}, {"name": "Group", "endpoint_ids": ["x", "x"]}, {"name": "Group", "endpoint_ids": ["../escape"]}, {"name": "Group", "profile_id": ""}]:
        assert client.post("/api/endpoint-groups", headers=headers, json=group).status_code == 422
    assert client.post("/api/endpoint-groups", headers=headers, json={"name": "Unknown endpoint", "endpoint_ids": ["missing"]}).status_code == 409
    assert client.post("/api/endpoint-groups", headers=headers, json={"name": "Unknown profile", "profile_id": "missing"}).status_code == 404
    assert client.get("/api/endpoint-groups", headers=headers).json()["total"] == 0


def test_admin_authentication_for_all_profile_and_group_routes(system):
    _, client, headers = system
    _, auth, _ = enroll(client, headers)
    client.post("/api/users", headers=headers, json={"username": "profile-viewer", "password": "viewer-test-password-123", "role": "viewer"})
    token = client.post("/api/auth/login", json={"username": "profile-viewer", "password": "viewer-test-password-123"}).json()["access_token"]
    viewer = {"Authorization": "Bearer " + token}
    for collection in ("protection-profiles", "endpoint-groups"):
        assert client.get("/api/" + collection).status_code == 401
        assert client.get("/api/" + collection, headers=auth).status_code == 401
        for method, path, payload in [("get", "/api/" + collection, None), ("post", "/api/" + collection, profile_body() if collection == "protection-profiles" else {"name": "Group"}), ("put", "/api/" + collection + "/missing", profile_body(revision=1) if collection == "protection-profiles" else {"name": "Group", "revision": 1}), ("delete", "/api/" + collection + "/missing?revision=1", None)]:
            kwargs = {"headers": viewer}
            if payload is not None:
                kwargs["json"] = payload
            assert getattr(client, method)(path, **kwargs).status_code == 403


def test_stale_edits_unique_names_history_pagination_and_limits(system, monkeypatch):
    app, client, headers = system
    profile = make_profile(client, headers)
    assert client.post("/api/protection-profiles", headers=headers, json=profile_body(name="USB READ ONLY")).status_code == 409
    changed = edit_profile(client, headers, profile, description="Updated").json()
    assert edit_profile(client, headers, profile, description="Stale").status_code == 409
    assert edit_profile(client, headers, changed, description="Updated").json()["revision"] == 2
    history = client.get(f"/api/protection-profiles/{profile['id']}/history?limit=1&offset=1", headers=headers).json()
    assert history["total"] == 2 and history["items"][0]["revision"] == 1
    assert client.post(f"/api/protection-profiles/{profile['id']}/rollback", headers=headers, json={"revision": 1, "target_revision": 1}).status_code == 409
    assert client.post(f"/api/protection-profiles/{profile['id']}/rollback", headers=headers, json={"revision": 2, "target_revision": 99}).status_code == 404
    assert client.delete(f"/api/protection-profiles/{profile['id']}?revision=1", headers=headers).status_code == 409
    monkeypatch.setattr("azee.protection_profiles.MAX_PROFILES", 1)
    assert client.post("/api/protection-profiles", headers=headers, json=profile_body(name="Another")).status_code == 409
    group = make_group(client, headers, [])
    assert edit_group(client, headers, group, name="New name").status_code == 200
    assert edit_group(client, headers, group, name="Stale name").status_code == 409
    monkeypatch.setattr("azee.protection_profiles.MAX_GROUPS", 1)
    assert client.post("/api/endpoint-groups", headers=headers, json={"name": "Another group"}).status_code == 409
    with app.state.factory() as db:
        assert db.get(Config, history_key(GROUP, group["id"], 1)).body["name"] == group["name"]
        assert len(list(db.scalars(select(Audit).where(Audit.action == "protection_profile.updated")))) == 1
