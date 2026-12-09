"""Opt-in Windows device inventory and explicit, coarse local policy controls.

Inventory is reconciled by the caller, not an interception hook. Registry state
is configuration evidence only: it does not attest effective write blocking.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import hashlib
import json
import os
import platform
import re
import subprocess


POLICY_ROOT = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
# Microsoft Storage CSP / ADMX mappings. The disk interface GUID ending 07 is
# NOT the removable-storage policy class, which ends 0d.
TARGETS = {
    "usb": POLICY_ROOT + r"\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}",
    "wpd": POLICY_ROOT + r"\{6AC27878-A6FA-4155-BA85-F98F491D4F33}",
}
JOURNAL = r"SOFTWARE\Azee-DLP\DeviceControl"
MAX_DEVICES = 256


class DeviceControlError(ValueError):
    """A safe administrative error, containing no raw OS exception or device ID."""


def _system_directory():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel.GetSystemDirectoryW.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise DeviceControlError("The trusted Windows system directory is unavailable.")
    return buffer.value


def _powershell(script, timeout=15):
    system = _system_directory()
    executable = os.path.join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
    environment = os.environ.copy()
    # An elevated worker inherits the launching user's environment. Do not let
    # that select an interpreter or an automatically imported PowerShell module.
    environment["PSModulePath"] = os.path.join(system, "WindowsPowerShell", "v1.0", "Modules")
    environment["SystemRoot"] = environment["windir"] = os.path.dirname(system)
    environment["PATH"] = system
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run([executable, "-NoLogo", "-NoProfile", "-NonInteractive",
                             "-EncodedCommand", encoded], capture_output=True,
                            timeout=timeout, env=environment,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
        raise DeviceControlError("Windows device information is unavailable.")
    return result.stdout.decode("utf-8-sig")


_INVENTORY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$items = @(Get-CimInstance -Query "SELECT PNPDeviceID,Name,PNPClass FROM Win32_PnPEntity WHERE Present=TRUE AND (PNPClass='WPD' OR PNPClass='DiskDrive' OR PNPClass='USB')" -OperationTimeoutSec 10 | Where-Object {
    $_.PNPClass -eq 'WPD' -or ($_.PNPClass -eq 'DiskDrive' -and $_.PNPDeviceID -match '^USB') -or
    ($_.PNPClass -eq 'USB' -and $_.PNPDeviceID -match '^USB\\VID_')
} | Select-Object -First 257)
$rows = @($items | ForEach-Object {
    [ordered]@{ instance = ([string]$_.PNPDeviceID).Substring(0, [Math]::Min(512, ([string]$_.PNPDeviceID).Length));
      name = ([string]$_.Name).Substring(0, [Math]::Min(180, ([string]$_.Name).Length));
      kind = $(if ($_.PNPClass -eq 'WPD') {'wpd'} elseif ($_.PNPClass -eq 'DiskDrive') {'disk'} else {'usb'});
      serial = '' }
})
ConvertTo-Json -InputObject $rows -Depth 3 -Compress
"""


def _normalize_devices(rows):
    if not isinstance(rows, list) or len(rows) > MAX_DEVICES + 1:
        raise DeviceControlError("Windows device inventory returned an invalid result.")
    devices = {}
    for row in rows[:MAX_DEVICES]:
        if not isinstance(row, dict) or row.get("kind") not in {"disk", "wpd", "usb"}:
            raise DeviceControlError("Windows device inventory returned an invalid result.")
        instance, serial = row.get("instance"), row.get("serial", "")
        if not isinstance(instance, str) or not instance or len(instance) > 512 or not isinstance(serial, str) or len(serial) > 512:
            raise DeviceControlError("Windows device inventory returned an invalid result.")
        name = row.get("name", "")
        if not isinstance(name, str):
            raise DeviceControlError("Windows device inventory returned an invalid result.")
        identity = hashlib.sha256(instance.upper().encode("utf-8")).hexdigest()
        vendor = re.search(r"VID_([0-9A-F]{4})", instance.upper())
        product = re.search(r"PID_([0-9A-F]{4})", instance.upper())
        devices[identity] = {"id": identity, "kind": row["kind"],
            "name": "".join(c for c in name if c.isprintable())[:180] or "Connected device",
            "vendor_id": vendor[1] if vendor else "", "product_id": product[1] if product else "",
            "serial_hash": hashlib.sha256(serial.encode("utf-8")).hexdigest() if serial else "",
            "connected": True}
    return sorted(devices.values(), key=lambda d: d["id"]), len(rows) > MAX_DEVICES


def inventory(enabled=False):
    controls = control_status()
    snapshot = {"status": "disabled", "devices": [], "controls": controls, "error_code": "", "truncated": False}
    if not enabled:
        return snapshot
    if platform.system() != "Windows":
        return dict(snapshot, status="unsupported", error_code="platform_unsupported")
    try:
        devices, truncated = _normalize_devices(json.loads(_powershell(_INVENTORY_SCRIPT)))
        return dict(snapshot, status="partial" if truncated else "ready", devices=devices, truncated=truncated)
    except subprocess.TimeoutExpired:
        return dict(snapshot, status="failed", error_code="inventory_timeout")
    except (json.JSONDecodeError, UnicodeError, DeviceControlError):
        return dict(snapshot, status="failed", error_code="inventory_invalid")
    except (OSError, ValueError):
        return dict(snapshot, status="failed", error_code="inventory_unavailable")


class _Registry:
    def __init__(self):
        import winreg
        self.reg = winreg

    def read(self, path, name):
        r = self.reg
        try:
            with r.OpenKey(r.HKEY_LOCAL_MACHINE, path, 0, r.KEY_READ | r.KEY_WOW64_64KEY) as key:
                value, kind = r.QueryValueEx(key, name)
                return {"type": kind, "value": value}
        except FileNotFoundError:
            return None

    def write(self, path, name, value, kind):
        r = self.reg
        with r.CreateKeyEx(r.HKEY_LOCAL_MACHINE, path, 0, r.KEY_SET_VALUE | r.KEY_WOW64_64KEY) as key:
            r.SetValueEx(key, name, 0, kind, value)
            r.FlushKey(key)

    def delete(self, path, name):
        r = self.reg
        with r.OpenKey(r.HKEY_LOCAL_MACHINE, path, 0, r.KEY_SET_VALUE | r.KEY_WOW64_64KEY) as key:
            try:
                r.DeleteValue(key, name)
            except FileNotFoundError:
                pass
            r.FlushKey(key)


def _journal(store, target):
    raw = store.read(JOURNAL, target)
    if raw is None:
        return None
    if raw["type"] != 1 or not isinstance(raw["value"], str) or len(raw["value"]) > 2048:
        raise DeviceControlError("Device control journal is invalid; administrator recovery is required.")
    try:
        row = json.loads(raw["value"])
        if set(row) != {"version", "target", "original", "stage"} or row["version"] != 1 or row["target"] != target or row["stage"] not in {"pending", "applied"} or row["original"] is not None:
            raise ValueError()
        return row
    except (ValueError, TypeError):
        raise DeviceControlError("Device control journal is invalid; administrator recovery is required.") from None


def control_status(_store=None):
    if platform.system() != "Windows" and _store is None:
        return {"usb_write": "unsupported", "wpd_write": "unsupported", "source": "none"}
    controls = {"source": "local_policy"}
    try:
        store = _store or _Registry()
        for target, path in TARGETS.items():
            try:
                value, journal = store.read(path, "Deny_Write"), _journal(store, target)
                if journal and value != {"type": 4, "value": 1}:
                    state = "conflict"
                elif value == {"type": 4, "value": 1}:
                    state = "configured_deny_write"
                elif value is None or value == {"type": 4, "value": 0}:
                    state = "unconfigured"
                else:
                    state = "conflict"
            except (OSError, DeviceControlError):
                state = "failed"
            controls[target + "_write"] = state
    except (ImportError, OSError):
        return {"usb_write": "failed", "wpd_write": "failed", "source": "none"}
    return controls


# Create machine-local state with an explicit protected DACL. Reject an existing
# root with an unexpected owner or any non-admin write grant instead of trusting
# a journal an ordinary user may have populated. No filesystem state is executed.
_SECURE_JOURNAL = r"""
$ErrorActionPreference = 'Stop'
$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$acl = New-Object System.Security.AccessControl.RegistrySecurity
$acl.SetAccessRuleProtection($true, $false)
$acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
 $rule = New-Object System.Security.AccessControl.RegistryAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit', 'None', 'Allow')
 $acl.AddAccessRule($rule)
}
$acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'ReadKey', 'ContainerInherit', 'None', 'Allow')))
foreach ($path in @('SOFTWARE\Azee-DLP', 'SOFTWARE\Azee-DLP\DeviceControl')) {
 $key = $base.OpenSubKey($path, $true)
 if ($null -eq $key) { $key = $base.CreateSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $acl) }
 try {
  $actual = $key.GetAccessControl()
  $owner = $actual.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Untrusted journal owner' }
  $write = [int][System.Security.AccessControl.RegistryRights]::SetValue -bor [int][System.Security.AccessControl.RegistryRights]::CreateSubKey -bor [int][System.Security.AccessControl.RegistryRights]::ChangePermissions -bor [int][System.Security.AccessControl.RegistryRights]::TakeOwnership -bor [int][System.Security.AccessControl.RegistryRights]::Delete
  foreach ($rule in $actual.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
   if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and (([int]$rule.RegistryRights -band $write) -ne 0)) { throw 'Untrusted journal permissions' }
  }
 } finally { $key.Dispose() }
}
$base.Dispose()
"""


@contextlib.contextmanager
def _administrative_session():
    if platform.system() != "Windows" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise DeviceControlError("Run this command in an elevated Windows administrator terminal.")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel.ReleaseMutex.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.CreateMutexW(None, False, r"Global\Azee-DLP-DeviceControl")
    if not handle:
        raise DeviceControlError("Device control administrative lock is unavailable.")
    acquired = False
    try:
        result = kernel.WaitForSingleObject(handle, 5000)
        if result not in (0, 0x80):
            raise DeviceControlError("Another device control operation is active; retry later.")
        acquired = True
        _powershell(_SECURE_JOURNAL)
        yield _Registry()
    except (OSError, subprocess.TimeoutExpired):
        raise DeviceControlError("Device control could not be completed; check status before retrying.") from None
    finally:
        if acquired:
            kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)


def _change(store, target, rollback=False):
    if target not in TARGETS:
        raise DeviceControlError("Choose usb or wpd as the device control target.")
    path = TARGETS[target]
    value, journal = store.read(path, "Deny_Write"), _journal(store, target)
    expected = {"type": 4, "value": 1}
    if rollback:
        if journal is None:
            raise DeviceControlError("No Azee-owned setting exists; existing administrator policies were preserved.")
        if value not in (expected, None):
            raise DeviceControlError("Policy changed outside Azee-DLP; rollback refused to preserve the administrator setting.")
        if value is not None:
            store.delete(path, "Deny_Write")
        if store.read(path, "Deny_Write") is not None:
            raise DeviceControlError("Rollback verification failed; inspect the machine policy.")
        store.delete(JOURNAL, target)
        return {"target": target, "status": "restored_pending_verification", "effective": False}
    if journal is None:
        # An existing value may belong to GPO/MDM or another administrator. Never
        # claim or overwrite it, even when it already requests deny-write.
        if value is not None:
            raise DeviceControlError("An existing storage policy is present; use its GPO/MDM administrator to manage it.")
        journal = {"version": 1, "target": target, "original": None, "stage": "pending"}
        store.write(JOURNAL, target, json.dumps(journal), 1)
    elif value not in (None, expected):
        raise DeviceControlError("Policy changed outside Azee-DLP; apply refused to preserve the administrator setting.")
    # Recover a journal persisted before a previous interrupted write. Check for
    # policy conflicts again immediately before modifying the value.
    current = store.read(path, "Deny_Write")
    if current not in (None, expected):
        raise DeviceControlError("Storage policy conflict; no setting was overwritten.")
    store.write(path, "Deny_Write", 1, 4)
    if store.read(path, "Deny_Write") != expected:
        raise DeviceControlError("Policy configuration verification failed; inspect the machine policy.")
    journal["stage"] = "applied"
    store.write(JOURNAL, target, json.dumps(journal), 1)
    return {"target": target, "status": "configured_pending_verification", "effective": False}


def apply_control(target):
    with _administrative_session() as store:
        return _change(store, target)


def rollback_control(target):
    with _administrative_session() as store:
        return _change(store, target, rollback=True)
