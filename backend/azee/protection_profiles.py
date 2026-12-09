"""Reusable device-control intents. Classification remains in the policy engine."""
from typing import Annotated

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator
from sqlalchemy import select, func

from .db import Config, Endpoint, now, uid
from .device_inventory import DesiredState, lock_policy_transaction, policy_view


PROFILE = "protection_profile:"
GROUP = "endpoint_group:"
ASSIGNMENT = "device_policy_assignment:"
MAX_PROFILES = 100
MAX_GROUPS = 200
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9-]{1,64}$")]
Revision = Annotated[int, Field(ge=1, le=2147483647, strict=True)]


class NamedInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def display_name(cls, value):
        if not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Use a nonempty name without control characters")
        return value.strip()


class ProfileInput(NamedInput):
    description: str = Field(default="", max_length=2000)
    inventory_enabled: StrictBool
    usb_write: DesiredState
    wpd_write: DesiredState


class ProfileUpdate(ProfileInput):
    revision: Revision


class GroupInput(NamedInput):
    endpoint_ids: list[Identifier] = Field(default_factory=list, max_length=500)
    profile_id: Identifier | None = None

    @field_validator("endpoint_ids")
    @classmethod
    def unique_members(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("Duplicate endpoints are not allowed")
        return sorted(value)


class GroupUpdate(GroupInput):
    revision: Revision


class RollbackInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: Revision
    target_revision: Revision


class ApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: Revision
    include_overrides: StrictBool = False


def rows(db, prefix):
    return [row for row in db.scalars(select(Config).where(Config.key.startswith(prefix))) if not row.body.get("deleted")]


def get_row(db, prefix, identifier):
    row = db.get(Config, prefix + identifier)
    if not row or row.body.get("deleted"):
        raise HTTPException(404, "Protection profile not found" if prefix == PROFILE else "Endpoint group not found")
    return row


def same_revision(current, revision):
    if current["revision"] != revision:
        raise HTTPException(409, "Configuration changed; reload before saving")


def unique_name(db, prefix, name, identifier=None):
    if any(row.body["id"] != identifier and row.body["name"].casefold() == name.casefold() for row in rows(db, prefix)):
        raise HTTPException(409, "An item with this name already exists")


def history_key(prefix, identifier, revision):
    return prefix.rstrip(":") + "_history:" + identifier + ":" + f"{revision:010d}"


def save_version(db, prefix, body):
    if prefix == GROUP:
        body = group_view(db, body)
    row = db.get(Config, prefix + body["id"])
    if row:
        row.body = body
    else:
        db.add(Config(key=prefix + body["id"], body=body))
    db.add(Config(key=history_key(prefix, body["id"], body["revision"]), body=body))
    db.flush()


def group_view(db, body):
    keys = [ASSIGNMENT + identifier for identifier in body["endpoint_ids"]]
    assignments = db.scalars(select(Config).where(Config.key.in_(keys))) if keys else ()
    overridden = sorted(row.key.removeprefix(ASSIGNMENT) for row in assignments
                        if row.body.get("group_id") == body["id"] and row.body.get("override"))
    return body | {"overridden_endpoint_ids": overridden}


def set_assignment(db, identifier, group, profile, override=False):
    key = ASSIGNMENT + identifier
    row = db.get(Config, key)
    body = {"group_id": group["id"], "profile_id": profile["id"] if profile else None,
            "profile_revision": profile["revision"] if profile else None, "override": override}
    if row:
        row.body = body
    else:
        db.add(Config(key=key, body=body))


def mark_individual_override(db, security, actor, identifier):
    assignment = db.get(Config, ASSIGNMENT + identifier)
    if not assignment or not assignment.body.get("profile_id") or assignment.body.get("override"):
        return
    assignment.body = assignment.body | {"override": True}
    group = get_row(db, GROUP, assignment.body["group_id"]).body
    # Membership configuration includes the override state. Advance its version
    # before a stale administrator can explicitly reapply over a new override.
    group = group | {"revision": group["revision"] + 1, "updated_at": now()}
    save_version(db, GROUP, group)
    security.audit(db, actor, "endpoint.device_policy_overridden", identifier + ";group:" + group["id"] + ";group_revision:" + str(group["revision"]))


def write_device_policy(db, security, actor, identifier, profile):
    endpoint = db.get(Endpoint, identifier)
    if not endpoint or endpoint.revoked:
        raise HTTPException(409, "An endpoint is missing or revoked; update group membership before applying")
    current = policy_view(db, identifier)["desired"]
    settings = {key: profile[key] for key in ("inventory_enabled", "usb_write", "wpd_write")}
    if all(current[key] == value for key, value in settings.items()):
        return
    revision = current["revision"] + 1
    desired = settings | {"revision": revision, "updated_at": now()}
    key = "device_policy:" + identifier
    row = db.get(Config, key)
    if row:
        row.body = desired
    else:
        db.add(Config(key=key, body=desired))
    db.add(Config(key=key + ":v" + str(revision), body=desired))
    security.audit(db, actor, "endpoint.device_policy_updated", identifier + ";revision:" + str(revision) + ";profile:" + profile["id"] + ";profile_revision:" + str(profile["revision"]))


def propagate_group(db, security, actor, group, profile, include_overrides=False, fresh_members=()):
    for identifier in group["endpoint_ids"]:
        assignment = db.get(Config, ASSIGNMENT + identifier)
        overridden = bool(assignment and assignment.body.get("override"))
        if overridden and not include_overrides and identifier not in fresh_members:
            continue
        if profile:
            write_device_policy(db, security, actor, identifier, profile)
        set_assignment(db, identifier, group, profile)
    db.flush()


def propagate_profile(db, security, actor, profile):
    for row in rows(db, GROUP):
        if row.body["profile_id"] == profile["id"]:
            propagate_group(db, security, actor, row.body, profile)


def register(app, factory, transaction, security, admin):
    @app.get("/api/protection-profiles")
    def list_profiles(user=Depends(admin)):
        with factory() as db:
            items = sorted((row.body for row in rows(db, PROFILE)), key=lambda body: body["name"].casefold())
            return {"items": items, "total": len(items)}

    @app.post("/api/protection-profiles", status_code=201)
    def create_profile(body: ProfileInput, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            if len(rows(db, PROFILE)) >= MAX_PROFILES:
                raise HTTPException(409, "Protection profile limit reached")
            unique_name(db, PROFILE, body.name)
            stored = body.model_dump() | {"id": uid(), "revision": 1, "updated_at": now()}
            save_version(db, PROFILE, stored)
            security.audit(db, user["username"], "protection_profile.created", stored["id"] + ";revision:1")
            return stored

    @app.get("/api/protection-profiles/{identifier}")
    def read_profile(identifier: Identifier, user=Depends(admin)):
        with factory() as db:
            return get_row(db, PROFILE, identifier).body

    @app.put("/api/protection-profiles/{identifier}")
    def update_profile(identifier: Identifier, body: ProfileUpdate, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            current = get_row(db, PROFILE, identifier).body
            same_revision(current, body.revision)
            incoming = body.model_dump(exclude={"revision"})
            if all(current[key] == value for key, value in incoming.items()):
                return current
            unique_name(db, PROFILE, body.name, identifier)
            stored = incoming | {"id": identifier, "revision": current["revision"] + 1, "updated_at": now()}
            save_version(db, PROFILE, stored)
            propagate_profile(db, security, user["username"], stored)
            security.audit(db, user["username"], "protection_profile.updated", identifier + ";revision:" + str(stored["revision"]))
            return stored

    @app.post("/api/protection-profiles/{identifier}/rollback")
    def rollback_profile(identifier: Identifier, body: RollbackInput, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            current = get_row(db, PROFILE, identifier).body
            same_revision(current, body.revision)
            historical = db.get(Config, history_key(PROFILE, identifier, body.target_revision))
            if not historical or historical.body.get("deleted"):
                raise HTTPException(404, "Profile revision not found")
            unique_name(db, PROFILE, historical.body["name"], identifier)
            stored = historical.body | {"revision": current["revision"] + 1, "updated_at": now()}
            save_version(db, PROFILE, stored)
            propagate_profile(db, security, user["username"], stored)
            security.audit(db, user["username"], "protection_profile.rolled_back", identifier + ";revision:" + str(stored["revision"]) + ";target:" + str(body.target_revision))
            return stored

    @app.get("/api/protection-profiles/{identifier}/history")
    def profile_history(identifier: Identifier, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=Depends(admin)):
        with factory() as db:
            get_row(db, PROFILE, identifier)
            prefix = PROFILE.rstrip(":") + "_history:" + identifier + ":"
            query = select(Config).where(Config.key.startswith(prefix))
            total = db.scalar(select(func.count()).select_from(query.subquery()))
            items = [row.body for row in db.scalars(query.order_by(Config.key.desc()).limit(limit).offset(offset))]
            return {"items": items, "total": total}

    @app.delete("/api/protection-profiles/{identifier}")
    def delete_profile(identifier: Identifier, revision: int = Query(ge=1), user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            current = get_row(db, PROFILE, identifier).body
            same_revision(current, revision)
            if any(row.body["profile_id"] == identifier for row in rows(db, GROUP)):
                raise HTTPException(409, "Profile is assigned to an endpoint group")
            stored = current | {"revision": revision + 1, "updated_at": now(), "deleted": True}
            save_version(db, PROFILE, stored)
            security.audit(db, user["username"], "protection_profile.deleted", identifier + ";revision:" + str(stored["revision"]))
            return {"ok": True, "revision": stored["revision"]}

    @app.get("/api/endpoint-groups")
    def list_groups(user=Depends(admin)):
        with factory() as db:
            items = [group_view(db, row.body) for row in rows(db, GROUP)]
            items.sort(key=lambda body: body["name"].casefold())
            return {"items": items, "total": len(items)}

    def validate_members(db, body, identifier=None):
        for endpoint_id in body.endpoint_ids:
            endpoint = db.get(Endpoint, endpoint_id)
            if not endpoint or endpoint.revoked:
                raise HTTPException(409, "An endpoint is missing or revoked")
            assignment = db.get(Config, ASSIGNMENT + endpoint_id)
            if assignment and assignment.body["group_id"] != identifier:
                raise HTTPException(409, "An endpoint already belongs to another group")
        return get_row(db, PROFILE, body.profile_id).body if body.profile_id else None

    @app.post("/api/endpoint-groups", status_code=201)
    def create_group(body: GroupInput, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            if len(rows(db, GROUP)) >= MAX_GROUPS:
                raise HTTPException(409, "Endpoint group limit reached")
            unique_name(db, GROUP, body.name)
            profile = validate_members(db, body)
            stored = body.model_dump() | {"id": uid(), "revision": 1, "updated_at": now()}
            propagate_group(db, security, user["username"], stored, profile, include_overrides=True)
            save_version(db, GROUP, stored)
            security.audit(db, user["username"], "endpoint_group.created", stored["id"] + ";revision:1")
            return group_view(db, stored)

    @app.get("/api/endpoint-groups/{identifier}")
    def read_group(identifier: Identifier, user=Depends(admin)):
        with factory() as db:
            return group_view(db, get_row(db, GROUP, identifier).body)

    @app.put("/api/endpoint-groups/{identifier}")
    def update_group(identifier: Identifier, body: GroupUpdate, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            current = get_row(db, GROUP, identifier).body
            same_revision(current, body.revision)
            incoming = body.model_dump(exclude={"revision"})
            if all(current[key] == value for key, value in incoming.items()):
                return group_view(db, current)
            unique_name(db, GROUP, body.name, identifier)
            profile = validate_members(db, body, identifier)
            removed = set(current["endpoint_ids"]) - set(body.endpoint_ids)
            for endpoint_id in removed:
                assignment = db.get(Config, ASSIGNMENT + endpoint_id)
                if assignment:
                    db.delete(assignment)
            stored = incoming | {"id": identifier, "revision": current["revision"] + 1, "updated_at": now()}
            # An explicit profile reassignment reattaches the group; ordinary
            # membership/name edits preserve existing individual overrides.
            propagate_group(db, security, user["username"], stored, profile,
                            include_overrides=current["profile_id"] != body.profile_id,
                            fresh_members=set(body.endpoint_ids) - set(current["endpoint_ids"]))
            save_version(db, GROUP, stored)
            security.audit(db, user["username"], "endpoint_group.updated", identifier + ";revision:" + str(stored["revision"]))
            return group_view(db, stored)

    @app.post("/api/endpoint-groups/{identifier}/apply")
    def apply_group(identifier: Identifier, body: ApplyInput, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            current = get_row(db, GROUP, identifier).body
            same_revision(current, body.revision)
            if not current["profile_id"]:
                raise HTTPException(409, "Assign a protection profile before applying")
            profile = get_row(db, PROFILE, current["profile_id"]).body
            propagate_group(db, security, user["username"], current, profile, include_overrides=body.include_overrides)
            # Reapply is versioned even when values are unchanged, so concurrent
            # administrators cannot accidentally reattach a newly overridden member.
            stored = current | {"revision": current["revision"] + 1, "updated_at": now()}
            save_version(db, GROUP, stored)
            security.audit(db, user["username"], "endpoint_group.applied", identifier + ";revision:" + str(stored["revision"]) + ";include_overrides:" + str(body.include_overrides).lower())
            return group_view(db, stored)

    @app.delete("/api/endpoint-groups/{identifier}")
    def delete_group(identifier: Identifier, revision: int = Query(ge=1), user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            current = get_row(db, GROUP, identifier).body
            same_revision(current, revision)
            for endpoint_id in current["endpoint_ids"]:
                row = db.get(Config, ASSIGNMENT + endpoint_id)
                if row:
                    db.delete(row)
            db.flush()
            stored = current | {"revision": revision + 1, "updated_at": now(), "deleted": True}
            save_version(db, GROUP, stored)
            security.audit(db, user["username"], "endpoint_group.deleted", identifier + ";revision:" + str(stored["revision"]))
            return {"ok": True, "revision": stored["revision"], "existing_controls_retained": True}
