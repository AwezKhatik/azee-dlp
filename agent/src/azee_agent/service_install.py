"""Explicit one-time elevated installation of the policy-only Windows service."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from .core import AgentError, reject_links, validate_server
from .device_worker import worker_api
from . import devices

NAME = "AzeeDLPDeviceControl"


def machine_paths():
    if os.name != "nt":
        raise AgentError("Windows service installation requires Windows")
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.SHGetFolderPathW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p]
    def folder(identifier):
        buffer = ctypes.create_unicode_buffer(32768)
        if shell.SHGetFolderPathW(None, identifier, None, 0, buffer):
            raise AgentError("Windows installation folders are unavailable")
        return Path(buffer.value) / "Azee-DLP"
    return folder(0x26), folder(0x23)


def elevate(arguments):
    if os.name != "nt" or not getattr(sys, "frozen", False):
        raise AgentError("Use the downloaded Windows connector for installation")
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
    shell.ShellExecuteW.restype = ctypes.c_ssize_t
    if shell.ShellExecuteW(None, "runas", sys.executable, subprocess.list2cmdline(arguments), None, 1) <= 32:
        raise AgentError("Windows administrator approval was not completed")


def _admin():
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise AgentError("Windows administrator approval is required")


def _secure_directories(binary_root, state_root):
    # Fixed script, native machine paths encoded as data. Existing untrusted
    # directories are refused rather than adopting a user-controlled tree.
    data = json.dumps([str(binary_root), str(state_root)]).encode('utf-8')
    import base64
    encoded = base64.b64encode(data).decode('ascii')
    script = "$paths = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "')))\n" + r'''
$ErrorActionPreference='Stop'
for ($i=0; $i -lt $paths.Count; $i++) {
 $path=$paths[$i]
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true,$false)
 $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
 foreach($sid in @('S-1-5-18','S-1-5-32-544')) {
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
 }
 if($i -eq 0) {$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))}
 $directory=New-Object IO.DirectoryInfo($path)
 if (!$directory.Exists) {$directory.Create($acl)}
 if($directory.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Untrusted installation directory'}
 $actual=$directory.GetAccessControl()
 if($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Untrusted owner'}
 $write=[int][Security.AccessControl.FileSystemRights]::Write -bor [int][Security.AccessControl.FileSystemRights]::Delete -bor [int][Security.AccessControl.FileSystemRights]::ChangePermissions -bor [int][Security.AccessControl.FileSystemRights]::TakeOwnership -bor [int][Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
 foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
  if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and (([int]$rule.FileSystemRights -band $write) -ne 0)){throw 'Untrusted directory permissions'}
  if($i -eq 1 -and $rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Service credential permissions are too broad'}
 }
}
'''
    devices._powershell(script)


def _sc(*arguments, allowed=(0,)):
    executable = str(Path(devices._system_directory()) / 'sc.exe')
    result = subprocess.run([executable, *arguments], capture_output=True, timeout=30, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode not in allowed:
        raise AgentError("Windows service operation failed; check the installed service before retrying")
    return result.returncode


def _existing(binary):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services' + '\\' + NAME) as key:
            image, _ = winreg.QueryValueEx(key, 'ImagePath')
        if image.strip('"').casefold() != str(binary).casefold():
            raise AgentError("A service with this name belongs to another installation")
        return True
    except FileNotFoundError:
        return False


def _stop():
    _sc('stop', NAME, allowed=(0, 1062))
    # Native SCM status avoids parsing localized sc.exe output.
    from .device_service import wait_stopped
    if not wait_stopped(30):
        raise AgentError("Device-control service did not stop; no files were replaced")


def _atomic(path, content):
    reject_links(path)
    descriptor, temporary = tempfile.mkstemp(prefix='.azee-install-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        import base64
        encoded = base64.b64encode(str(temporary).encode('utf-8')).decode('ascii')
        script = "$path=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'))\n" + r'''
$ErrorActionPreference='Stop'
$acl=New-Object Security.AccessControl.FileSecurity
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
foreach($sid in @('S-1-5-18','S-1-5-32-544')) {$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow')))}
(New-Object IO.FileInfo($path)).SetAccessControl($acl)
'''
        devices._powershell(script)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def install(config, payload, connector):
    _admin()
    api = worker_api(config, payload)
    # Verify the enrolled credential before making persistent changes.
    from .device_policy import validate_policy
    validate_policy(api.call('/agent/device-policy'))
    source = reject_links(Path(connector).parent / 'Azee-DLP-Device-Service.exe')
    if not source.is_file() or not 1024 <= source.stat().st_size <= 100*1024*1024:
        raise AgentError("The bundled device-control service is missing")
    content = source.read_bytes()
    if hashlib.sha256(content).hexdigest() != payload.get('service_sha256'):
        raise AgentError("The bundled service failed its integrity check; download again")
    binary_root, state_root = machine_paths()
    reject_links(binary_root); reject_links(state_root)
    _secure_directories(binary_root, state_root)
    binary = binary_root / 'Azee-DLP-Device-Service.exe'
    exists = _existing(binary)
    if exists:
        _stop()
    _atomic(binary, content)
    settings = {'server': api.server, 'token': api.token}
    if payload.get('ca_certificate'):
        settings['ca_certificate'] = payload['ca_certificate']
    _atomic(state_root / 'device-service.json', json.dumps(settings).encode())
    if not exists:
        _sc('create', NAME, 'binPath=', '"'+str(binary)+'"', 'start=', 'auto', 'obj=', 'LocalSystem', 'DisplayName=', 'Azee-DLP Device Control')
    else:
        _sc('config', NAME, 'start=', 'auto', 'obj=', 'LocalSystem')
    _sc('description', NAME, 'Synchronizes administrator-assigned USB/WPD restrictions. Does not process documents or OCR.')
    # Standard users may query status, but cannot stop, reconfigure or delete it.
    # Administrators retain recovery/uninstall rights; this is not admin-proof.
    _sc('sdset', NAME, 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;BU)')
    _sc('failure', NAME, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
    _sc('failureflag', NAME, '1')
    _sc('start', NAME)
    from .device_service import wait_running
    if not wait_running(30):
        raise AgentError("The device-control service did not reach running state; check Windows Services")
    return {'installed': True, 'service': NAME}


def uninstall(restore):
    _admin()
    binary_root, state_root = machine_paths()
    reject_links(binary_root); reject_links(state_root)
    _secure_directories(binary_root, state_root)
    binary = binary_root / 'Azee-DLP-Device-Service.exe'
    if _existing(binary):
        _stop()
    if restore:
        store = devices._Registry()
        for target in ('usb', 'wpd'):
            if devices._journal(store, target) is not None:
                devices.rollback_control(target)
    if _existing(binary):
        _sc('delete', NAME)
    # Only known artifacts; never recursively delete administrator data.
    for path in (state_root / 'device-service.json', binary):
        reject_links(path)
        path.unlink(missing_ok=True)
    return {'uninstalled': True, 'restrictions': 'restored' if restore else 'preserved'}
