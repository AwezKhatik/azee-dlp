"""Visible elevated policy-only worker: no OCR, plugins, file monitoring or shell commands."""
import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from .core import API, AgentError, reject_links, validate_server


def worker_api(config, payload):
    path = reject_links(Path(config))
    if path.stat().st_size > 65536:
        raise AgentError("Endpoint configuration is invalid")
    settings = json.loads(path.read_text(encoding="utf-8"))
    if validate_server(settings["server"]) != validate_server(payload["server_url"]):
        raise AgentError("Device controls require the enrolled server from this connector")
    if settings.get("ca_certificate") != payload.get("ca_certificate"):
        raise AgentError("Device controls require the connector's approved certificate")
    if not isinstance(settings.get("token"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", settings["token"]):
        raise AgentError("Endpoint credential is invalid")
    # Capture once: later edits to user configuration cannot redirect this
    # elevated worker or change the certificate/credentials it trusts.
    return API(settings["server"], settings["token"], settings.get("ca_certificate"))


def launch(config):
    if os.name != "nt" or not getattr(sys, "frozen", False):
        raise AgentError("Use the downloaded Windows connector to start managed device controls")
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
    shell.ShellExecuteW.restype = ctypes.c_ssize_t
    arguments = subprocess.list2cmdline(["--device-policy-worker", str(config), str(os.getpid())])
    result = shell.ShellExecuteW(None, "runas", sys.executable, arguments, None, 1)
    if result <= 32:
        raise AgentError("Administrator approval was not completed; device policy changes remain pending")


def run(config, payload, parent_pid):
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise AgentError("Managed device controls require Windows administrator approval")
    api = worker_api(config, payload)
    from .device_policy import synchronize
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x00100000, False, int(parent_pid))
    if not handle:
        raise AgentError("The endpoint monitoring process is no longer running")
    print("Azee-DLP organization device controls are ACTIVE. Keep this window open. Ctrl+C stops synchronization.", flush=True)
    print("Existing Windows restrictions remain until the administrator restores them. No file contents are inspected here.", flush=True)
    try:
        while kernel.WaitForSingleObject(handle, 0) == 258:
            try:
                synchronize(api)
                print("Device policy synchronized; see dashboard for configuration results.", flush=True)
            except (AgentError, OSError, ValueError):
                print("Device policy unavailable; existing restrictions preserved. Retrying.", flush=True)
            if kernel.WaitForSingleObject(handle, 30000) != 258:
                break
    except KeyboardInterrupt:
        pass
    finally:
        kernel.CloseHandle(handle)
    return 0
