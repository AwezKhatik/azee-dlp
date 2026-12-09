import copy
import json
import subprocess

import pytest

from azee_agent import devices as d


class Registry:
    def __init__(self):
        self.values = {}
        self.operations = []
        self.fail_policy_write = False

    def read(self, path, name):
        return copy.deepcopy(self.values.get((path, name)))

    def write(self, path, name, value, kind):
        if path in d.TARGETS.values() and self.fail_policy_write:
            raise OSError("synthetic failure")
        self.operations.append(("write", path, name))
        self.values[path, name] = {"type": kind, "value": value}

    def delete(self, path, name):
        self.operations.append(("delete", path, name))
        self.values.pop((path, name), None)


def test_inventory_hashes_raw_ids_and_serials(monkeypatch):
    monkeypatch.setattr(d.platform, "system", lambda: "Windows")
    monkeypatch.setattr(d, "control_status", lambda: {"usb_write": "unconfigured", "wpd_write": "unconfigured", "source": "local_policy"})
    raw = [{"instance": r"USB\VID_1234&PID_ABCD\private-serial", "serial": "private-serial", "kind": "usb", "name": "Phone\nname"}]
    monkeypatch.setattr(d, "_powershell", lambda _: json.dumps(raw))
    result = d.inventory(True)
    assert result["status"] == "ready"
    assert "private-serial" not in json.dumps(result)
    assert result["devices"][0]["vendor_id"] == "1234"
    assert result["devices"][0]["product_id"] == "ABCD"
    assert len(result["devices"][0]["serial_hash"]) == 64
    assert result["devices"][0]["name"] == "Phonename"


def test_inventory_disabled_does_not_enumerate(monkeypatch):
    monkeypatch.setattr(d, "_powershell", lambda _: pytest.fail("must not enumerate"))
    assert d.inventory()["status"] == "disabled"


def test_inventory_timeout_never_clean(monkeypatch):
    monkeypatch.setattr(d.platform, "system", lambda: "Windows")
    monkeypatch.setattr(d, "control_status", lambda: {})
    def timeout(_):
        raise subprocess.TimeoutExpired("powershell", 15)
    monkeypatch.setattr(d, "_powershell", timeout)
    assert d.inventory(True)["error_code"] == "inventory_timeout"
    assert d.inventory(True)["status"] == "failed"


def test_inventory_malformed_never_clean(monkeypatch):
    monkeypatch.setattr(d.platform, "system", lambda: "Windows")
    monkeypatch.setattr(d, "control_status", lambda: {})
    monkeypatch.setattr(d, "_powershell", lambda _: '{"private":"bad"}')
    assert d.inventory(True)["status"] == "failed"


def test_inventory_truncation_and_deduplication():
    row = {"instance": "USB\\VID_1234&PID_5678\\same", "serial": "", "kind": "usb", "name": "Test"}
    values, truncated = d._normalize_devices([row] * 257)
    assert truncated and len(values) == 1


@pytest.mark.parametrize("target", ["usb", "wpd"])
def test_apply_journals_before_write_and_rollback_preserves_other_values(target):
    store = Registry()
    store.write(d.TARGETS[target], "Deny_Read", 1, 4)
    result = d._change(store, target)
    assert result == {"target": target, "status": "configured_pending_verification", "effective": False}
    assert store.operations[1] == ("write", d.JOURNAL, target)
    assert store.operations[2] == ("write", d.TARGETS[target], "Deny_Write")
    assert d.control_status(store)[target + "_write"] == "configured_deny_write"
    assert d._change(store, target, rollback=True)["status"] == "restored_pending_verification"
    assert store.read(d.TARGETS[target], "Deny_Write") is None
    assert store.read(d.TARGETS[target], "Deny_Read")["value"] == 1
    assert store.read(d.JOURNAL, target) is None


@pytest.mark.parametrize("value,kind", [(0, 4), (1, 4), ("wrong", 1)])
def test_existing_admin_policies_are_never_taken_over(value, kind):
    store = Registry()
    store.write(d.TARGETS["usb"], "Deny_Write", value, kind)
    before = copy.deepcopy(store.values)
    with pytest.raises(d.DeviceControlError, match="existing storage policy"):
        d._change(store, "usb")
    with pytest.raises(d.DeviceControlError, match="No Azee-owned"):
        d._change(store, "usb", rollback=True)
    assert store.values == before


def test_external_change_refuses_rollback_and_apply():
    store = Registry()
    d._change(store, "usb")
    store.write(d.TARGETS["usb"], "Deny_Write", 0, 4)
    assert d.control_status(store)["usb_write"] == "conflict"
    with pytest.raises(d.DeviceControlError, match="changed outside"):
        d._change(store, "usb", rollback=True)
    with pytest.raises(d.DeviceControlError, match="changed outside"):
        d._change(store, "usb")
    assert store.read(d.TARGETS["usb"], "Deny_Write")["value"] == 0


def test_interrupted_write_retains_journal_and_can_recover():
    store = Registry()
    store.fail_policy_write = True
    with pytest.raises(OSError):
        d._change(store, "usb")
    assert d._journal(store, "usb")["stage"] == "pending"
    store.fail_policy_write = False
    d._change(store, "usb")
    assert d._journal(store, "usb")["stage"] == "applied"


def test_pending_journal_can_be_rolled_back_without_policy_write():
    store = Registry()
    store.write(d.JOURNAL, "usb", json.dumps({"version": 1, "target": "usb", "original": None, "stage": "pending"}), 1)
    d._change(store, "usb", rollback=True)
    assert not store.values


def test_invalid_journal_is_not_used_for_registry_mutations():
    store = Registry()
    store.write(d.JOURNAL, "usb", json.dumps({"target": "wpd", "path": "arbitrary"}), 1)
    assert d.control_status(store)["usb_write"] == "failed"
    with pytest.raises(d.DeviceControlError, match="journal is invalid"):
        d._change(store, "usb")
    assert len(store.operations) == 1


def test_invalid_target_cannot_write_arbitrary_registry_path():
    store = Registry()
    with pytest.raises(d.DeviceControlError):
        d._change(store, "arbitrary")
    assert not store.operations


def test_non_windows_mutation_requires_administrator(monkeypatch):
    monkeypatch.setattr(d.platform, "system", lambda: "Linux")
    with pytest.raises(d.DeviceControlError, match="elevated Windows"):
        d.apply_control("usb")
    assert d.control_status()["usb_write"] == "unsupported"


def test_official_policy_classes_are_used():
    assert "53f5630d" in d.TARGETS["usb"]
    assert "6AC27878" in d.TARGETS["wpd"]
    assert "53f56307" not in d.TARGETS["usb"]


def test_inventory_query_is_bounded_and_does_not_import_pnp_module():
    assert "Get-CimInstance" in d._INVENTORY_SCRIPT
    assert "-OperationTimeoutSec 10" in d._INVENTORY_SCRIPT
    assert "Select-Object -First 257" in d._INVENTORY_SCRIPT
    assert "Get-PnpDevice" not in d._INVENTORY_SCRIPT


def test_helper_ignores_user_interpreter_and_module_environment(monkeypatch):
    monkeypatch.setenv("SystemRoot", "untrusted")
    monkeypatch.setenv("PSModulePath", "untrusted")
    monkeypatch.setattr(d, "_system_directory", lambda: r"C:\Windows\System32")
    captured = []
    def run(args, **kwargs):
        captured.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, stdout=b"[]", stderr=b"")
    monkeypatch.setattr(d.subprocess, "run", run)
    assert d._powershell("trusted fixed script") == "[]"
    args, kwargs = captured[0]
    assert args[0].startswith(r"C:\Windows\System32")
    assert "-NoProfile" in args and "-NonInteractive" in args
    assert "untrusted" not in kwargs["env"]["PSModulePath"]
    assert kwargs["env"]["SystemRoot"] != "untrusted"
