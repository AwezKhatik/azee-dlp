import pytest

from azee_agent import device_policy as p


class API:
    def __init__(self, **changes):
        self.policy = dict(revision=1, inventory_enabled=True, usb_write="unmanaged", wpd_write="unmanaged", updated_at=None, **changes)
        self.calls = []

    def call(self, path, body=None):
        self.calls.append((path, body))
        return self.policy if body is None else {"ok": True}


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.setattr(p.platform, "system", lambda: "Windows")
    monkeypatch.setattr(p, "_administrator", lambda: True)
    monkeypatch.setattr(p, "_owned", lambda _: False)
    monkeypatch.setattr(p.devices, "control_status", lambda: {"usb_write": "unconfigured", "wpd_write": "unconfigured"})
    monkeypatch.setattr(p.devices, "apply_control", lambda _: pytest.fail("unexpected policy mutation"))
    monkeypatch.setattr(p.devices, "rollback_control", lambda _: pytest.fail("unexpected policy mutation"))


def test_unmanaged_never_mutates_and_reports():
    api = API()
    result = p.synchronize(api)
    assert result["result"] == {"revision": 1, "usb_write": "unchanged", "wpd_write": "unchanged"}
    assert api.calls[-1][0] == "/agent/device-policy/result"


def test_watcher_only_fetches_no_status_or_report(monkeypatch):
    monkeypatch.setattr(p.devices, "control_status", lambda: pytest.fail("watcher must not reconcile"))
    api = API()
    api.policy["usb_write"] = "deny_write"
    assert p.synchronize(api, apply_changes=False)["result"] is None
    assert len(api.calls) == 1


def test_deny_admin_needed_without_uac(monkeypatch):
    monkeypatch.setattr(p, "_administrator", lambda: False)
    api = API()
    api.policy["usb_write"] = "deny_write"
    assert p.synchronize(api)["result"]["usb_write"] == "administrator_required"


def test_deny_applies_only_predefined_target(monkeypatch):
    calls = []
    monkeypatch.setattr(p.devices, "apply_control", lambda target: calls.append(target) or {"status": "configured_pending_verification"})
    api = API()
    api.policy["usb_write"] = "deny_write"
    assert p.synchronize(api)["result"]["usb_write"] == "configured_pending_verification"
    assert calls == ["usb"]


def test_owned_deny_idempotent(monkeypatch):
    monkeypatch.setattr(p, "_owned", lambda _: True)
    monkeypatch.setattr(p.devices, "control_status", lambda: {"usb_write": "configured_deny_write", "wpd_write": "unconfigured"})
    api = API()
    api.policy["usb_write"] = "deny_write"
    assert p.synchronize(api)["result"]["usb_write"] == "unchanged"


def test_external_deny_not_claimed(monkeypatch):
    monkeypatch.setattr(p.devices, "control_status", lambda: {"usb_write": "configured_deny_write", "wpd_write": "unconfigured"})
    api = API()
    api.policy["usb_write"] = "deny_write"
    assert p.synchronize(api)["result"]["usb_write"] == "conflict"


def test_restore_without_journal_preserves_admin_policy(monkeypatch):
    monkeypatch.setattr(p.devices, "control_status", lambda: {"usb_write": "configured_deny_write", "wpd_write": "unconfigured"})
    api = API()
    api.policy["usb_write"] = "restore"
    assert p.synchronize(api)["result"]["usb_write"] == "unchanged"


def test_restore_owned_setting(monkeypatch):
    monkeypatch.setattr(p, "_owned", lambda _: True)
    monkeypatch.setattr(p.devices, "control_status", lambda: {"usb_write": "configured_deny_write", "wpd_write": "unconfigured"})
    monkeypatch.setattr(p.devices, "rollback_control", lambda target: {"status": "restored_pending_verification"})
    api = API()
    api.policy["usb_write"] = "restore"
    assert p.synchronize(api)["result"]["usb_write"] == "restored_pending_verification"


def test_conflict_no_mutation(monkeypatch):
    monkeypatch.setattr(p, "_owned", lambda _: True)
    monkeypatch.setattr(p.devices, "control_status", lambda: {"usb_write": "conflict", "wpd_write": "unconfigured"})
    api = API()
    api.policy["usb_write"] = "restore"
    assert p.synchronize(api)["result"]["usb_write"] == "conflict"


@pytest.mark.parametrize("key,value", [("revision", True), ("revision", -1), ("inventory_enabled", 1), ("usb_write", "shell command"), ("unknown", "value"), ("updated_at", "x" * 65)])
def test_invalid_policy_cannot_mutate_or_report(key, value):
    api = API()
    api.policy[key] = value
    with pytest.raises(p.devices.DeviceControlError, match="server device policy is invalid"):
        p.synchronize(api)
    assert len(api.calls) == 1


def test_local_errors_do_not_leak(monkeypatch):
    def failed(_):
        raise OSError("secret raw device ID")
    monkeypatch.setattr(p.devices, "apply_control", failed)
    api = API()
    api.policy["usb_write"] = "deny_write"
    result = p.synchronize(api)
    assert result["result"]["usb_write"] == "failed"
    assert "secret" not in str(api.calls)


def test_unsupported_os_reported(monkeypatch):
    monkeypatch.setattr(p.platform, "system", lambda: "Linux")
    api = API()
    api.policy["usb_write"] = "deny_write"
    assert p.synchronize(api)["result"]["usb_write"] == "unsupported"
