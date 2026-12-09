"""Windows SCM host for the two fixed, online device-control policies only.

No OCR, folder watcher, user plugins, remote commands or cached-policy replay.
Installation and credential provisioning belong to the elevated installer.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import platform
import re
import threading
import time
import urllib.parse
import uuid

from .core import API, AgentError, reject_links, validate_server
from .device_policy import synchronize
from . import devices


SERVICE_NAME = "AzeeDLPDeviceControl"
SERVICE_STOPPED = 1
SERVICE_START_PENDING = 2
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
SERVICE_ACCEPT_STOP = 1
SERVICE_ACCEPT_SHUTDOWN = 4
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_INTERROGATE = 4
SERVICE_CONTROL_SHUTDOWN = 5
MAX_CONFIG_BYTES = 65536


class ServiceError(AgentError):
    """Safe startup error: never include OS messages or configuration values."""


def service_directory():
    """Resolve machine ProgramData through the native known-folder API, not env."""
    if platform.system() != "Windows":
        raise ServiceError("The device-control service requires Windows.")
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    ole = ctypes.WinDLL("ole32", use_last_error=True)
    shell.SHGetKnownFolderPath.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
    shell.SHGetKnownFolderPath.restype = ctypes.c_long
    ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    folder = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID("62AB5D82-FDC1-4DC3-A9DD-070D1D495D97").bytes_le)
    output = ctypes.c_void_p()
    if shell.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(output)) != 0 or not output:
        raise ServiceError("The machine service directory is unavailable.")
    try:
        return Path(ctypes.wstring_at(output)) / "Azee-DLP"
    finally:
        ole.CoTaskMemFree(output)


def service_config_path():
    return service_directory() / "device-service.json"


def _assert_protected(path, sensitive=False):
    """Reject untrusted owners, null DACLs and non-admin modification grants.

    The credential file additionally disallows non-admin allow entries. Azee's
    installer uses simple SID-based ACLs; unfamiliar object/callback ACEs are
    refused rather than guessed safe by the privileged loader.
    """
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.c_void_p
    advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(pointer), ctypes.POINTER(pointer), ctypes.POINTER(pointer), ctypes.POINTER(pointer), ctypes.POINTER(pointer)]
    advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(pointer)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.GetAclInformation.argtypes = [pointer, pointer, wintypes.DWORD, wintypes.DWORD]
    advapi.GetAclInformation.restype = wintypes.BOOL
    advapi.GetAce.argtypes = [pointer, wintypes.DWORD, ctypes.POINTER(pointer)]
    advapi.GetAce.restype = wintypes.BOOL
    advapi.IsValidSid.argtypes = [pointer]
    advapi.IsValidSid.restype = wintypes.BOOL
    advapi.GetLengthSid.argtypes = [pointer]
    advapi.GetLengthSid.restype = wintypes.DWORD
    kernel.LocalFree.argtypes = [pointer]
    kernel.LocalFree.restype = pointer
    owner, dacl, descriptor = pointer(), pointer(), pointer()
    if advapi.GetNamedSecurityInfoW(str(path), 1, 5, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor)):
        raise ServiceError("Service configuration permissions could not be verified.")
    trusted = {"S-1-5-18", "S-1-5-32-544"}

    def sid_text(sid):
        output = pointer()
        if not advapi.IsValidSid(sid) or not advapi.ConvertSidToStringSidW(sid, ctypes.byref(output)):
            raise ServiceError("Service configuration permissions are invalid.")
        try:
            return ctypes.wstring_at(output)
        finally:
            kernel.LocalFree(output)

    class ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [("AceCount", wintypes.DWORD), ("AclBytesInUse", wintypes.DWORD), ("AclBytesFree", wintypes.DWORD)]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", ctypes.c_ushort)]

    # Set/append data, write extended attributes, delete child, write attributes,
    # DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE and GENERIC_ALL.
    modification = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
    try:
        if not owner or not dacl or sid_text(owner) not in trusted:
            raise ServiceError("Service configuration must be owned and protected by administrators.")
        info = ACL_SIZE_INFORMATION()
        if not advapi.GetAclInformation(dacl, ctypes.byref(info), ctypes.sizeof(info), 2) or info.AceCount > 128:
            raise ServiceError("Service configuration permissions are invalid.")
        for index in range(info.AceCount):
            ace = pointer()
            if not advapi.GetAce(dacl, index, ctypes.byref(ace)) or not ace:
                raise ServiceError("Service configuration permissions are invalid.")
            header = ctypes.cast(ace, ctypes.POINTER(ACE_HEADER)).contents
            if header.AceType == 1:  # ACCESS_DENIED_ACE cannot grant access.
                continue
            if header.AceType != 0 or header.AceSize < 16:
                raise ServiceError("Service configuration permissions require administrator repair.")
            mask = ctypes.c_uint32.from_address(ace.value + 4).value
            sid = pointer(ace.value + 8)
            if not advapi.IsValidSid(sid) or advapi.GetLengthSid(sid) > header.AceSize - 8:
                raise ServiceError("Service configuration permissions are invalid.")
            if sid_text(sid) not in trusted and (sensitive or mask & modification):
                raise ServiceError("Service configuration grants access to an untrusted account.")
    finally:
        kernel.LocalFree(descriptor)


def load_service_config():
    """Read only the fixed protected machine configuration; retain creds in RAM."""
    try:
        path = reject_links(service_config_path())
        _assert_protected(path.parent)
        _assert_protected(path, sensitive=True)
        with path.open("rb") as source:
            data = source.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ValueError()
        value = json.loads(data.decode("utf-8"))
        if not isinstance(value, dict) or set(value) - {"server", "token", "ca_certificate"} or not {"server", "token"}.issubset(value):
            raise ValueError()
        if not isinstance(value["server"], str) or len(value["server"]) > 2048:
            raise ValueError()
        server = validate_server(value["server"])
        if not urllib.parse.urlsplit(server).hostname:
            raise ValueError()
        if not isinstance(value["token"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", value["token"]):
            raise ValueError()
        ca = value.get("ca_certificate")
        if ca is not None and (not isinstance(ca, str) or len(ca) > 32768):
            raise ValueError()
        return API(server, value["token"], ca)
    except ServiceError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AgentError):
        raise ServiceError("The protected device-control service configuration is invalid or unavailable.") from None


def loop(api, stop_event, report=None, interval=30):
    """Policy-only loop, interruptible between bounded online reconciliations."""
    if not 1 <= interval <= 300:
        raise ServiceError("The device-control service interval is invalid.")
    report = report or (lambda state: None)
    while not stop_event.is_set():
        try:
            result = synchronize(api, runtime="service")
            snapshot = devices.inventory(enabled=result["policy"]["inventory_enabled"])
            api.call("/agent/devices", snapshot)
            report("synchronized" if snapshot["status"] in {"ready", "disabled"} else "inventory_incomplete")
        except (AgentError, OSError, ValueError):
            # Offline/unavailable never replays cached policy and never clears
            # an existing restriction. No raw API, OS or content error is logged.
            report("sync_failed")
        if stop_event.wait(interval):
            break
    return 0


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [(name, wintypes.DWORD) for name in ("dwServiceType", "dwCurrentState", "dwControlsAccepted",
        "dwWin32ExitCode", "dwServiceSpecificExitCode", "dwCheckPoint", "dwWaitHint")]


class _ServiceHost:
    def __init__(self, advapi):
        self.api = advapi
        self.stop = threading.Event()
        self.lock = threading.RLock()
        self.handle = None
        self.current = SERVICE_STATUS()
        self.exit_code = 0
        self.main_callback = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))(self.main)
        self.handler_callback = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p)(self.control)

    def status(self, state, error=0):
        with self.lock:
            if state == SERVICE_RUNNING and self.stop.is_set():
                return
            pending = state in {SERVICE_START_PENDING, SERVICE_STOP_PENDING}
            self.current = SERVICE_STATUS(0x10, state, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN if state == SERVICE_RUNNING else 0,
                1066 if error else 0, error, 1 if pending else 0, 120000 if state == SERVICE_STOP_PENDING else 30000 if pending else 0)
            if self.handle and not self.api.SetServiceStatus(self.handle, ctypes.byref(self.current)):
                self.stop.set()
                self.exit_code = 1

    def control(self, control, event_type, event_data, context):
        if control in {SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN}:
            self.stop.set()
            self.status(SERVICE_STOP_PENDING)
            return 0
        if control == SERVICE_CONTROL_INTERROGATE:
            with self.lock:
                if self.handle:
                    self.api.SetServiceStatus(self.handle, ctypes.byref(self.current))
            return 0
        return 120  # ERROR_CALL_NOT_IMPLEMENTED

    def main(self, argc, argv):
        # SCM arguments are deliberately ignored; they cannot select paths or
        # code. The only configuration source is the fixed protected location.
        try:
            self.handle = self.api.RegisterServiceCtrlHandlerExW(SERVICE_NAME, self.handler_callback, None)
            if not self.handle:
                self.exit_code = 1
                return
            self.status(SERVICE_START_PENDING)
            api = load_service_config()
            if not self.stop.is_set():
                self.status(SERVICE_RUNNING)
                loop(api, self.stop)
        except Exception:
            # Exceptions cannot cross ctypes callbacks or expose credentials to
            # event logs. SCM receives a stable service-specific failure code.
            self.exit_code = 1
        finally:
            if self.handle:
                self.status(SERVICE_STOPPED, self.exit_code)


def run_service():
    """Attach to SCM. Calling directly never installs or starts a service."""
    if platform.system() != "Windows":
        raise ServiceError("The device-control service requires Windows.")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
    advapi.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
    advapi.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
    advapi.SetServiceStatus.restype = wintypes.BOOL
    host = _ServiceHost(advapi)

    class SERVICE_TABLE_ENTRY(ctypes.Structure):
        _fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", ctypes.c_void_p)]

    table = (SERVICE_TABLE_ENTRY * 2)()
    table[0].lpServiceName = SERVICE_NAME
    table[0].lpServiceProc = ctypes.cast(host.main_callback, ctypes.c_void_p)
    advapi.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRY)]
    advapi.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
    if not advapi.StartServiceCtrlDispatcherW(table):
        raise ServiceError("Start the installed Azee-DLP device-control service through Windows Services.")
    return host.exit_code


def _wait_for_state(expected, timeout):
    """Query SCM only; callers decide when to request installation/start/stop."""
    if platform.system() != "Windows" or not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 <= timeout <= 120:
        raise ServiceError("Windows service status could not be checked.")
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    api.OpenSCManagerW.restype = wintypes.HANDLE
    api.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    api.OpenServiceW.restype = wintypes.HANDLE
    api.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    api.CloseServiceHandle.restype = wintypes.BOOL
    api.QueryServiceStatusEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    api.QueryServiceStatusEx.restype = wintypes.BOOL
    manager = api.OpenSCManagerW(None, None, 1)
    if not manager:
        return False
    service = None
    try:
        service = api.OpenServiceW(manager, SERVICE_NAME, 4)
        if not service:
            return expected == SERVICE_STOPPED and ctypes.get_last_error() == 1060
        status = (wintypes.DWORD * 9)()
        needed = wintypes.DWORD()
        deadline = time.monotonic() + timeout
        while True:
            if not api.QueryServiceStatusEx(service, 0, ctypes.byref(status), ctypes.sizeof(status), ctypes.byref(needed)):
                return False
            if status[1] == expected:
                return True
            if expected == SERVICE_RUNNING and status[1] == SERVICE_STOPPED:
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.25, remaining))
    finally:
        if service:
            api.CloseServiceHandle(service)
        api.CloseServiceHandle(manager)


def wait_stopped(timeout=30):
    """Wait for stopped or absent; never issue stop or modify SCM."""
    return _wait_for_state(SERVICE_STOPPED, timeout)


def wait_running(timeout=30):
    """Wait for SCM running state; fail if startup stops or service is absent."""
    return _wait_for_state(SERVICE_RUNNING, timeout)
