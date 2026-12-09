import ctypes
import json
import struct
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from azee_agent import device_service as s
from azee_agent import device_policy
from azee_agent.core import AgentError


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    folder = tmp_path / "Azee-DLP"
    folder.mkdir()
    path = folder / "device-service.json"
    path.write_text(json.dumps({"server": "https://example.invalid", "token": "x" * 48}), encoding="utf-8")
    monkeypatch.setattr(s, "service_directory", lambda: folder)
    monkeypatch.setattr(s, "_assert_protected", Mock())
    return path


def test_config_fixed_location_and_pinned_in_memory(config_file):
    api = s.load_service_config()
    assert api.server == "https://example.invalid/api"
    assert api.token == "x" * 48
    config_file.write_text('{}', encoding="utf-8")
    assert api.token == "x" * 48
    assert s._assert_protected.call_args_list[0].args == (config_file.parent,)
    assert s._assert_protected.call_args_list[1].kwargs == {"sensitive": True}


@pytest.mark.parametrize("value", [
    {"server": "https://example.invalid", "token": "short"},
    {"server": "https://example.invalid", "token": "x" * 48, "command": "arbitrary"},
    {"server": "https://example.invalid", "token": "x" * 48, "ca_certificate": 12},
    {"server": "http://other.invalid", "token": "x" * 48},
    {"server": "https://", "token": "x" * 48},
    [], None,
])
def test_bad_config_safe_failure(config_file, value):
    config_file.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(s.ServiceError) as error:
        s.load_service_config()
    assert "x" * 48 not in str(error.value)
    assert "other.invalid" not in str(error.value)


def test_oversized_config_bounded(config_file):
    config_file.write_bytes(b" " * (s.MAX_CONFIG_BYTES + 1))
    with pytest.raises(s.ServiceError):
        s.load_service_config()


def test_unprotected_config_refused_before_read(config_file, monkeypatch):
    def denied(*args, **kwargs):
        raise s.ServiceError("permissions unsafe")
    monkeypatch.setattr(s, "_assert_protected", denied)
    with pytest.raises(s.ServiceError, match="permissions unsafe"):
        s.load_service_config()


def test_reparse_config_refused(config_file, monkeypatch):
    monkeypatch.setattr(s, "reject_links", Mock(side_effect=AgentError("synthetic reparse")))
    with pytest.raises(s.ServiceError, match="invalid or unavailable"):
        s.load_service_config()


def test_loop_online_service_report_and_interrupt(monkeypatch):
    stop = threading.Event()
    reports = []
    api = SimpleNamespace(call=Mock())
    def synchronized(*args, **kwargs):
        stop.set()
        return {"policy": {"inventory_enabled": True}}
    sync = Mock(side_effect=synchronized)
    monkeypatch.setattr(s, "synchronize", sync)
    monkeypatch.setattr(s.devices, "inventory", Mock(return_value={"status": "ready", "devices": []}))
    assert s.loop(api, stop, reports.append) == 0
    sync.assert_called_once_with(api, runtime="service")
    s.devices.inventory.assert_called_once_with(enabled=True)
    api.call.assert_called_once_with("/agent/devices", {"status": "ready", "devices": []})
    assert reports == ["synchronized"]


def test_loop_failures_preserve_settings_without_raw_details(monkeypatch):
    stop = threading.Event()
    reports = []
    def failed(*args, **kwargs):
        stop.set()
        raise AgentError("private credential")
    monkeypatch.setattr(s, "synchronize", failed)
    assert s.loop(object(), stop, reports.append) == 0
    assert reports == ["sync_failed"]


def test_stopped_loop_makes_no_request(monkeypatch):
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(s, "synchronize", lambda *a, **k: pytest.fail("must not request"))
    assert s.loop(object(), stop) == 0


def test_loop_wait_can_be_interrupted(monkeypatch):
    stop = SimpleNamespace(is_set=lambda: False, wait=Mock(return_value=True))
    monkeypatch.setattr(s, "synchronize", Mock(return_value={"policy": {"inventory_enabled": False}}))
    monkeypatch.setattr(s.devices, "inventory", Mock(return_value={"status": "disabled", "devices": []}))
    assert s.loop(SimpleNamespace(call=Mock()), stop) == 0
    s.devices.inventory.assert_called_once_with(enabled=False)
    stop.wait.assert_called_once_with(30)


def _host(monkeypatch):
    monkeypatch.setattr(ctypes, "WINFUNCTYPE", getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE), raising=False)
    statuses = []
    def set_status(handle, state):
        current = state._obj
        statuses.append((current.dwCurrentState, current.dwControlsAccepted, current.dwWin32ExitCode, current.dwServiceSpecificExitCode))
        return True
    api = SimpleNamespace(RegisterServiceCtrlHandlerExW=Mock(return_value=42), SetServiceStatus=Mock(side_effect=set_status))
    return s._ServiceHost(api), statuses


def test_scm_lifecycle_and_stop_callback(monkeypatch):
    host, statuses = _host(monkeypatch)
    monkeypatch.setattr(s, "load_service_config", lambda: object())
    def run(api, stop):
        assert not stop.is_set()
        assert host.control(s.SERVICE_CONTROL_STOP, 0, None, None) == 0
        assert stop.is_set()
        return 0
    monkeypatch.setattr(s, "loop", run)
    host.main(0, None)
    assert [row[0] for row in statuses] == [2, 4, 3, 1]
    assert statuses[1][1] == s.SERVICE_ACCEPT_STOP | s.SERVICE_ACCEPT_SHUTDOWN
    assert statuses[-1][1:] == (0, 0, 0)


def test_scm_config_failure_stops_with_safe_code(monkeypatch):
    host, statuses = _host(monkeypatch)
    monkeypatch.setattr(s, "load_service_config", Mock(side_effect=ValueError("private token")))
    monkeypatch.setattr(s, "loop", lambda *args: pytest.fail("must not reconcile"))
    host.main(0, None)
    assert statuses[-1] == (s.SERVICE_STOPPED, 0, 1066, 1)
    assert host.exit_code == 1


def test_stop_pending_cannot_transition_back_to_running(monkeypatch):
    host, statuses = _host(monkeypatch)
    host.handle = 42
    host.control(s.SERVICE_CONTROL_SHUTDOWN, 0, None, None)
    host.status(s.SERVICE_RUNNING)
    assert [row[0] for row in statuses] == [s.SERVICE_STOP_PENDING]


def test_interrogate_reports_current_status_unknown_control_refused(monkeypatch):
    host, statuses = _host(monkeypatch)
    host.handle = 42
    host.status(s.SERVICE_RUNNING)
    assert host.control(s.SERVICE_CONTROL_INTERROGATE, 0, None, None) == 0
    assert statuses[0] == statuses[1]
    assert host.control(999, 0, None, None) == 120


def test_dispatcher_failure_never_installs_service(monkeypatch):
    monkeypatch.setattr(s.platform, "system", lambda: "Windows")
    api = SimpleNamespace(RegisterServiceCtrlHandlerExW=Mock(), SetServiceStatus=Mock(), StartServiceCtrlDispatcherW=Mock(return_value=False))
    monkeypatch.setattr(s.ctypes, "WinDLL", lambda *a, **k: api)
    with pytest.raises(s.ServiceError, match="Windows Services"):
        s.run_service()
    api.StartServiceCtrlDispatcherW.assert_called_once()


def _fake_acl(monkeypatch, owner="S-1-5-32-544", rows=None, null_dacl=False):
    rows = rows if rows is not None else [(0, 0x1F01FF, "S-1-5-18"), (0, 0x1F01FF, "S-1-5-32-544")]
    buffers, strings, sid_names = [], [], {1: owner}
    for kind, mask, name in rows:
        buffer = ctypes.create_string_buffer(struct.pack("<BBHI", kind, 0, 20, mask) + b"\x01\x01" + b"\0" * 10)
        buffers.append(buffer)
        sid_names[ctypes.addressof(buffer) + 8] = name
    def get_security(path, objtype, flags, out_owner, group, out_dacl, sacl, out_descriptor):
        ctypes.cast(out_owner, ctypes.POINTER(ctypes.c_void_p))[0] = 1
        ctypes.cast(out_dacl, ctypes.POINTER(ctypes.c_void_p))[0] = 0 if null_dacl else 2
        ctypes.cast(out_descriptor, ctypes.POINTER(ctypes.c_void_p))[0] = 3
        return 0
    def sid_string(sid, out):
        buffer = ctypes.create_unicode_buffer(sid_names[sid.value])
        strings.append(buffer)
        ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buffer)
        return True
    def acl_info(dacl, out, size, kind):
        ctypes.cast(out, ctypes.POINTER(s.wintypes.DWORD))[0] = len(rows)
        return True
    def get_ace(dacl, index, out):
        ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buffers[index])
        return True
    advapi = SimpleNamespace(GetNamedSecurityInfoW=Mock(side_effect=get_security), ConvertSidToStringSidW=Mock(side_effect=sid_string),
        GetAclInformation=Mock(side_effect=acl_info), GetAce=Mock(side_effect=get_ace), IsValidSid=Mock(return_value=True), GetLengthSid=Mock(return_value=12))
    kernel = SimpleNamespace(LocalFree=Mock())
    monkeypatch.setattr(s.ctypes, "WinDLL", lambda name, **kwargs: advapi if name == "advapi32" else kernel)
    return buffers, strings


def test_admin_system_acl_accepted(monkeypatch):
    keepalive = _fake_acl(monkeypatch)
    s._assert_protected("fixed-config", sensitive=True)


@pytest.mark.parametrize("owner,rows,null_dacl,sensitive", [
    ("S-1-5-21-123", None, False, False),
    ("S-1-5-32-544", None, True, False),
    ("S-1-5-32-544", [(0, 2, "S-1-5-32-545")], False, False),
    ("S-1-5-32-544", [(0, 0x120089, "S-1-5-32-545")], False, True),
    ("S-1-5-32-544", [(5, 2, "S-1-5-18")], False, False),
])
def test_unsafe_or_unrecognized_acl_refused(monkeypatch, owner, rows, null_dacl, sensitive):
    keepalive = _fake_acl(monkeypatch, owner, rows, null_dacl)
    with pytest.raises(s.ServiceError):
        s._assert_protected("fixed-config", sensitive=sensitive)


def test_read_only_user_access_permitted_on_directory(monkeypatch):
    keepalive = _fake_acl(monkeypatch, rows=[(0, 0x120089, "S-1-5-32-545")])
    s._assert_protected("fixed-directory")


def test_wait_stopped_queries_without_mutation(monkeypatch):
    monkeypatch.setattr(s.platform, "system", lambda: "Windows")
    def query(handle, kind, status, size, needed):
        ctypes.cast(status, ctypes.POINTER(s.wintypes.DWORD))[1] = s.SERVICE_STOPPED
        return True
    api = SimpleNamespace(OpenSCManagerW=Mock(return_value=10), OpenServiceW=Mock(return_value=20),
        CloseServiceHandle=Mock(), QueryServiceStatusEx=Mock(side_effect=query))
    monkeypatch.setattr(s.ctypes, "WinDLL", lambda *a, **k: api)
    assert s.wait_stopped(timeout=0)
    assert api.CloseServiceHandle.call_count == 2


def test_wait_absent_service_is_stopped(monkeypatch):
    monkeypatch.setattr(s.platform, "system", lambda: "Windows")
    monkeypatch.setattr(s.ctypes, "get_last_error", lambda: 1060)
    api = SimpleNamespace(OpenSCManagerW=Mock(return_value=10), OpenServiceW=Mock(return_value=0), CloseServiceHandle=Mock(), QueryServiceStatusEx=Mock())
    monkeypatch.setattr(s.ctypes, "WinDLL", lambda *a, **k: api)
    assert s.wait_stopped(timeout=0)
    api.QueryServiceStatusEx.assert_not_called()
    api.CloseServiceHandle.assert_called_once_with(10)


def test_wait_running_requires_running_not_just_registered(monkeypatch):
    monkeypatch.setattr(s.platform, "system", lambda: "Windows")
    states = [s.SERVICE_STOPPED, s.SERVICE_RUNNING]
    def query(handle, kind, status, size, needed):
        ctypes.cast(status, ctypes.POINTER(s.wintypes.DWORD))[1] = states.pop(0)
        return True
    api = SimpleNamespace(OpenSCManagerW=Mock(return_value=10), OpenServiceW=Mock(return_value=20), CloseServiceHandle=Mock(), QueryServiceStatusEx=Mock(side_effect=query))
    monkeypatch.setattr(s.ctypes, "WinDLL", lambda *a, **k: api)
    assert not s.wait_running(timeout=0)
    assert s.wait_running(timeout=0)


def test_loop_reports_incomplete_inventory(monkeypatch):
    stop = SimpleNamespace(is_set=lambda: False, wait=lambda _: True)
    monkeypatch.setattr(s, "synchronize", Mock(return_value={"policy": {"inventory_enabled": True}}))
    monkeypatch.setattr(s.devices, "inventory", Mock(return_value={"status": "failed", "error_code": "inventory_timeout", "devices": []}))
    api, states = SimpleNamespace(call=Mock()), []
    s.loop(api, stop, states.append)
    assert states == ["inventory_incomplete"]
    assert api.call.call_args.args[1]["error_code"] == "inventory_timeout"


def test_policy_result_identifies_service_runtime(monkeypatch):
    monkeypatch.setattr(device_policy.devices, "control_status", lambda: {})
    api = SimpleNamespace(call=Mock(side_effect=[{"revision": 0, "inventory_enabled": False, "usb_write": "unmanaged", "wpd_write": "unmanaged"}, {}]))
    result = device_policy.synchronize(api, runtime="service")
    assert result["result"]["runtime"] == "service"
    assert api.call.call_args.args[1]["runtime"] == "service"
