"""Bounded online reconciliation of administrator-assigned device policies.

Only two predefined machine policies are supported. No executable, path,
registry key or command is accepted from the server. A normal user can fetch
inventory preferences without trying to elevate or overwriting worker results.
"""
from __future__ import annotations

import ctypes
import platform

from . import devices


def validate_policy(value):
    allowed = {"revision", "inventory_enabled", "usb_write", "wpd_write", "updated_at"}
    required = allowed - {"updated_at"}
    if not isinstance(value, dict) or set(value) - allowed or not required.issubset(value):
        raise devices.DeviceControlError("The server device policy is invalid; no settings were changed.")
    if type(value["revision"]) is not int or not 0 <= value["revision"] <= 2_147_483_647 or type(value["inventory_enabled"]) is not bool:
        raise devices.DeviceControlError("The server device policy is invalid; no settings were changed.")
    if any(type(value[key]) is not str or value[key] not in {"unmanaged", "deny_write", "restore"} for key in ("usb_write", "wpd_write")):
        raise devices.DeviceControlError("The server device policy is invalid; no settings were changed.")
    stamp = value.get("updated_at")
    if stamp is not None and (not isinstance(stamp, str) or len(stamp) > 64):
        raise devices.DeviceControlError("The server device policy is invalid; no settings were changed.")
    return {key: value[key] for key in ("revision", "inventory_enabled", "usb_write", "wpd_write")}


def _administrator():
    return platform.system() == "Windows" and bool(ctypes.windll.shell32.IsUserAnAdmin())


def _owned(target):
    # The machine registry journal, not a remotely reported flag, is the sole
    # source of ownership. Malformed/unreadable journals fail without mutation.
    return devices._journal(devices._Registry(), target) is not None


def _reconcile(target, desired, state):
    if desired == "unmanaged":
        return "unchanged"
    if platform.system() != "Windows":
        return "unsupported"
    if state in {"failed", "unsupported"}:
        return state
    try:
        owned = _owned(target)
        if desired == "restore" and not owned:
            return "unchanged"
        if state == "conflict":
            return "conflict"
        if desired == "deny_write" and state == "configured_deny_write":
            return "unchanged" if owned else "conflict"
        if not _administrator():
            return "administrator_required"
        result = devices.rollback_control(target) if desired == "restore" else devices.apply_control(target)
        expected = "restored_pending_verification" if desired == "restore" else "configured_pending_verification"
        return expected if isinstance(result, dict) and result.get("status") == expected else "failed"
    except devices.DeviceControlError:
        # The local manager refuses existing administrator settings and changes
        # made outside Azee. Do not send its text or raw OS details to the server.
        return "conflict"
    except (OSError, ValueError, ImportError):
        return "failed"


def synchronize(api, apply_changes=True, runtime=None):
    """Fetch authenticated desired state and optionally reconcile/report it.

    `apply_changes=False` is the normal watcher path: it returns preferences
    without attempting elevation or posting results over an elevated worker's
    result. The caller owns connection authentication and the visible worker's
    lifetime. This function never prompts UAC, installs a service, or persists
    device credentials.
    """
    if runtime not in (None, "service"):
        raise devices.DeviceControlError("The device policy runtime is invalid.")
    policy = validate_policy(api.call("/agent/device-policy"))
    if not apply_changes:
        return {"policy": policy, "result": None}
    states = devices.control_status()
    result = {"revision": policy["revision"]}
    if runtime is not None:
        result["runtime"] = runtime
    for target in ("usb", "wpd"):
        key = target + "_write"
        result[key] = _reconcile(target, policy[key], states.get(key, "failed"))
    api.call("/agent/device-policy/result", result)
    return {"policy": policy, "result": result}
