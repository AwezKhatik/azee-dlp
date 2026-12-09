"""Versioned global IDM exclusions and conservative private-index retention."""
from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from .db import Config, Policy, PolicyRevision, ProtectedDocument, ProtectedDocumentRevision, Incident, Event, Discovery, Evidence, now
from .idm import build_index, IDMError

KEY = "idm_controls"


class Exclusion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    text: str = Field(min_length=80, max_length=50000)


class ControlsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=0)
    exclusions: list[Exclusion] = Field(default_factory=list, max_length=20)
    retain_names: list[str] = Field(default_factory=list, max_length=20)


class RetentionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    apply: bool = False
    keep_versions: int = Field(default=3, ge=1, le=1000)


def controls(db):
    row = db.get(Config, KEY)
    return row.body if row else {"version": 0, "exclusions": []}


def view(body):
    return {"version": body["version"], "scope": "all_protected_documents", "exclusions": [{"name": e["name"], "normalized_length": e["normalized_length"], "fingerprint_count": len(e["fingerprints"])} for e in body["exclusions"]]}


def configure_policy(db, body):
    configured = controls(db)
    return dict(body, _idm_controls=configured, idm_controls_version=configured["version"])


def save_controls(db, security, actor, request):
    db.get(Config, "policy_version", with_for_update=True)
    current = controls(db)
    if request.version != current["version"]:
        raise HTTPException(409, "IDM controls changed; refresh before saving")
    try:
        entries = [dict(build_index(e.text, security.match_key), id="exclusion-"+str(i), name=e.name, version=current["version"]+1) for i, e in enumerate(request.exclusions)]
    except IDMError as error:
        raise HTTPException(422, str(error)) from error
    known = {e["name"]: e for e in current["exclusions"]}
    if any(name not in known for name in request.retain_names):
        raise HTTPException(422, "Unknown retained exclusion")
    entries = [known[name] for name in request.retain_names] + entries
    if len(entries) > 20 or len({e["name"] for e in entries}) != len(entries):
        raise HTTPException(422, "Use at most 20 uniquely named exclusions")
    body = {"version": current["version"]+1, "exclusions": entries}
    db.add(Config(key=KEY+":v"+str(body["version"]), body=body))
    row = db.get(Config, KEY)
    if row:
        row.body = body
    else:
        db.add(Config(key=KEY, body=body))
    affected = False
    for policy in db.scalars(select(Policy)):
        if policy.body.get("protected_document_ids"):
            affected = True
            policy.body = policy.body | {"idm_controls_version": body["version"]}
            policy.version += 1
            policy.updated_at = now()
            db.add(PolicyRevision(policy_id=policy.id, version=policy.version, body=policy.body))
            security.audit(db, actor, "policy.idm_controls_updated", policy.id+":v"+str(policy.version))
    if affected:
        version_row = db.scalar(select(Config).where(Config.key == "policy_version").with_for_update())
        if version_row:
            version_row.body = {"version": version_row.body["version"]+1}
    security.audit(db, actor, "idm_controls.updated", "v"+str(body["version"]))
    return view(body)


def retention(db, keep_versions=3, apply=False):
    """Never prune current or historically referenced indexes.

    Encrypted evidence is opaque here. If present, retain all references rather
    than guessing whether an index is needed to explain that evidence.
    """
    db.get(Config, "policy_version", with_for_update=True)
    protected = set()
    def collect(value):
        if isinstance(value, dict):
            versions = value.get("protected_document_versions", {})
            if isinstance(versions, dict):
                protected.update((str(k), int(v)) for k, v in versions.items() if isinstance(v, int))
            if value.get("detector") == "idm" and isinstance(value.get("document_version"), int):
                protected.add((value.get("document_id"), value["document_version"]))
            for item in value.values():
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)
    for model in (Policy, PolicyRevision, Incident, Event, Discovery):
        for row in db.scalars(select(model)):
            collect(row.body)
    opaque_evidence = db.scalar(select(Evidence.id).limit(1)) is not None
    candidates, retained = [], 0
    for doc in db.scalars(select(ProtectedDocument)):
        revisions = list(db.scalars(select(ProtectedDocumentRevision).where(ProtectedDocumentRevision.document_id == doc.id).order_by(ProtectedDocumentRevision.version.desc())))
        keep = {r.version for r in revisions[:keep_versions]} | {doc.version}
        for revision in revisions:
            if opaque_evidence or revision.version in keep or (doc.id, revision.version) in protected:
                retained += 1
            else:
                candidates.append(revision)
    result = {"applied": apply, "keep_versions": keep_versions, "eligible_count": len(candidates), "retained_count": retained, "opaque_evidence_preserved": opaque_evidence,
              "revisions": [{"document_id": r.document_id, "version": r.version} for r in candidates]}
    if apply:
        for revision in candidates:
            db.delete(revision)
    return result


def register(app, factory, transaction, security, admin, analyst):
    @app.get("/api/idm-controls")
    def read_controls(user=Depends(analyst)):
        with factory() as db:
            return view(controls(db))

    @app.put("/api/idm-controls")
    def update_controls(body: ControlsUpdate, user=Depends(admin)):
        with transaction() as db:
            return save_controls(db, security, user["username"], body)

    @app.post("/api/idm-controls/retention")
    def prune(body: RetentionRequest, user=Depends(admin)):
        with transaction() as db:
            result = retention(db, body.keep_versions, body.apply)
            if body.apply:
                security.audit(db, user["username"], "idm_controls.retention_applied", "removed:"+str(result["eligible_count"]))
            return result
