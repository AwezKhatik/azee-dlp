"""Bounded inventory and versioned, allowlisted device configuration intents."""
from typing import Literal

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator
from sqlalchemy import text

from .db import Config, Endpoint, now


ControlState = Literal["unconfigured", "configured_deny_write", "conflict", "failed", "unsupported"]


class DeviceControls(BaseModel):
    model_config = ConfigDict(extra="forbid")
    usb_write: ControlState = "unconfigured"
    wpd_write: ControlState = "unconfigured"
    source: Literal["local_policy", "none"] = "none"


class DeviceIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-f0-9]{64}$")
    kind: Literal["disk", "wpd", "usb"]
    name: str = Field(default="", max_length=180)
    vendor_id: str = Field(default="", pattern=r"^(?:[A-Fa-f0-9]{4})?$")
    product_id: str = Field(default="", pattern=r"^(?:[A-Fa-f0-9]{4})?$")
    serial_hash: str = Field(default="", pattern=r"^(?:[a-f0-9]{64})?$")
    connected: StrictBool = True

    @field_validator("name")
    @classmethod
    def safe_display(cls, value):
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Device name cannot contain control characters")
        return value.strip()

    @field_validator("vendor_id", "product_id")
    @classmethod
    def uppercase_ids(cls, value):
        return value.upper()


class DeviceSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["ready", "partial", "failed", "unsupported", "disabled"]
    devices: list[DeviceIdentity] = Field(default_factory=list, max_length=256)
    controls: DeviceControls = Field(default_factory=DeviceControls)
    error_code: Literal["", "inventory_unavailable", "inventory_timeout", "inventory_invalid", "platform_unsupported", "authorization_required"] = ""
    truncated: StrictBool = False

    @model_validator(mode="after")
    def valid_coverage(self):
        if len({device.id for device in self.devices}) != len(self.devices):
            raise ValueError("Duplicate device identities")
        if self.status == "ready" and (self.truncated or self.error_code):
            raise ValueError("Ready inventory cannot have incomplete coverage")
        self.devices.sort(key=lambda device: device.id)
        return self


def empty_snapshot():
    return {"reported_at": None, "revision": 0, "attribution": "endpoint-reported", "status": "not_reported", "devices": [], "controls": DeviceControls().model_dump(), "error_code": "", "truncated": False}


DesiredState = Literal["unmanaged", "deny_write", "restore"]
ResultState = Literal["unchanged", "configured_pending_verification", "restored_pending_verification", "administrator_required", "conflict", "failed", "unsupported"]


class DevicePolicyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0, le=2147483647, strict=True)
    inventory_enabled: StrictBool
    usb_write: DesiredState
    wpd_write: DesiredState


class DevicePolicyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0, le=2147483647, strict=True)
    usb_write: ResultState
    wpd_write: ResultState
    runtime: Literal["portable", "service"] = "portable"


def default_policy():
    return {"revision": 0, "inventory_enabled": False, "usb_write": "unmanaged", "wpd_write": "unmanaged", "updated_at": None}


def policy_view(db, identifier):
    desired = db.get(Config, "device_policy:" + identifier)
    result = db.get(Config, "device_policy_result:" + identifier)
    desired = desired.body if desired else default_policy()
    result = result.body if result else None
    assignment = db.get(Config, "device_policy_assignment:" + identifier)
    return {"desired": desired, "result": result, "pending": desired["revision"] > (result["revision"] if result else 0), "assignment": assignment.body if assignment else None}


def lock_policy_transaction(db):
    # Serialize compare-and-swap even across PostgreSQL API workers and initial
    # creation, when no endpoint policy row exists yet. Use the audit lock order.
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(1667380581)"))
    elif db.bind.dialect.name == "sqlite":
        db.execute(text("UPDATE configuration SET key=key WHERE key='settings'"))


def register(app, factory, transaction, security, require_endpoint, require_user, admin):
    @app.get("/api/endpoints/{identifier}/device-policy")
    def read_policy(identifier: str, user=Depends(admin)):
        with factory() as db:
            if not db.get(Endpoint, identifier):
                raise HTTPException(404, "Endpoint not found")
            return policy_view(db, identifier)

    @app.put("/api/endpoints/{identifier}/device-policy")
    def update_policy(identifier: str, body: DevicePolicyInput, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            endpoint = db.get(Endpoint, identifier)
            if not endpoint:
                raise HTTPException(404, "Endpoint not found")
            if endpoint.revoked:
                raise HTTPException(409, "Endpoint revoked")
            current = policy_view(db, identifier)["desired"]
            if current["revision"] != body.revision:
                raise HTTPException(409, "Device policy changed; reload before saving")
            # Saving an individual intent explicitly opts this member out of
            # profile propagation, even if its present settings are identical.
            from .protection_profiles import mark_individual_override
            mark_individual_override(db, security, user["username"], identifier)
            incoming = body.model_dump(exclude={"revision"})
            if any(current[key] != value for key, value in incoming.items()):
                revision = current["revision"] + 1
                desired = incoming | {"revision": revision, "updated_at": now()}
                key = "device_policy:" + identifier
                row = db.get(Config, key)
                if row:
                    row.body = desired
                else:
                    db.add(Config(key=key, body=desired))
                db.add(Config(key=key + ":v" + str(revision), body=desired))
                security.audit(db, user["username"], "endpoint.device_policy_updated", identifier + ";revision:" + str(revision))
                db.flush()
            return policy_view(db, identifier)

    @app.get("/api/agent/device-policy")
    def agent_policy(identifier=Depends(require_endpoint)):
        with factory() as db:
            return policy_view(db, identifier)["desired"]

    @app.post("/api/agent/device-policy/result")
    def policy_result(body: DevicePolicyResult, identifier=Depends(require_endpoint)):
        with transaction() as db:
            lock_policy_transaction(db)
            endpoint = db.get(Endpoint, identifier)
            if not endpoint or endpoint.revoked:
                raise HTTPException(401, "Endpoint revoked or token invalid")
            current = policy_view(db, identifier)
            if body.revision > current["desired"]["revision"]:
                raise HTTPException(409, "Unknown future device policy revision")
            # A delayed older response is acknowledged but never replaces a newer
            # report. Retry results for the same revision can update failure state.
            if current["result"] and body.revision < current["result"]["revision"]:
                return {"ok": True, "stale": True}
            result = body.model_dump()
            changed = current["result"] is None or any(current["result"].get(key) != value for key, value in result.items())
            key = "device_policy_result:" + identifier
            row = db.get(Config, key)
            stored = result | {"reported_at": now()}
            if row:
                row.body = stored
            else:
                db.add(Config(key=key, body=stored))
            if changed:
                security.audit(db, "endpoint:" + identifier, "endpoint.device_policy_reported", identifier + ";revision:" + str(body.revision))
        return {"ok": True, "stale": False}

    @app.post("/api/agent/devices")
    def report_devices(body: DeviceSnapshot, identifier=Depends(require_endpoint)):
        snapshot = body.model_dump()
        with transaction() as db:
            endpoint = db.get(Endpoint, identifier)
            if not endpoint or endpoint.revoked:
                raise HTTPException(401, "Endpoint revoked or token invalid")
            row = db.get(Config, "device_inventory:" + identifier)
            previous = row.body if row else empty_snapshot()
            changed = any(previous.get(key) != value for key, value in snapshot.items())
            revision = previous["revision"] + int(changed)
            stored = snapshot | {"reported_at": now(), "revision": revision, "attribution": "endpoint-reported"}
            if row:
                row.body = stored
            else:
                db.add(Config(key="device_inventory:" + identifier, body=stored))
            if changed:
                # The audit chain records change/revision only, never device identifiers,
                # display names, serials, removable-file contents or command output.
                security.audit(db, "endpoint:" + identifier, "endpoint.device_inventory_changed", identifier + ";revision:" + str(revision))
        return {"ok": True, "revision": revision, "changed": changed}

    @app.get("/api/endpoints/{identifier}/devices")
    def device_inventory(identifier: str, user=Depends(require_user)):
        with factory() as db:
            if not db.get(Endpoint, identifier):
                raise HTTPException(404, "Endpoint not found")
            row = db.get(Config, "device_inventory:" + identifier)
            return row.body if row else empty_snapshot()
