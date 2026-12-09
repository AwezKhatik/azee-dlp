"""Protected references: private indexes never enter public policy contracts."""
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from .db import ProtectedDocument, ProtectedDocumentRevision, Policy, PolicyRevision, now


class DocumentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=1)
    name: str = Field(min_length=1, max_length=180)
    classification: str = Field(min_length=1, max_length=120)
    owner: str = Field(default="", max_length=180)
    enabled: bool = True


def linked_policies(db, identifier):
    return [p for p in db.scalars(select(Policy)) if identifier in p.body.get("protected_document_ids", [])]


def current_revision(db, document):
    return db.scalar(select(ProtectedDocumentRevision).where(ProtectedDocumentRevision.document_id == document.id, ProtectedDocumentRevision.version == document.version))


def document_view(db, row):
    revision = current_revision(db, row)
    body = revision.body
    return {"id": row.id, "name": row.name, "classification": row.classification, "owner": row.owner,
            "enabled": row.enabled, "version": row.version, "updated_at": row.updated_at,
            "algorithm": body["algorithm"], "normalized_length": body["normalized_length"],
            "fingerprint_count": len(body["fingerprints"]), "filename": body["filename"],
            "file_sha256": body["file_sha256"], "created_at": revision.created_at,
            "linked_policy_count": len(linked_policies(db, row.id))}


def resolve_documents(db, body):
    body = dict(body)
    versions = {}
    for identifier in body.get("protected_document_ids", []):
        row = db.get(ProtectedDocument, identifier)
        if not row or not row.enabled:
            raise HTTPException(409, "Protected document unavailable; refresh the document library")
        versions[identifier] = row.version
    body["protected_document_versions"] = versions
    return body


def hydrate_policy(db, body):
    result = dict(body)
    refs = []
    for identifier in body.get("protected_document_ids", []):
        row = db.get(ProtectedDocument, identifier)
        if not row or not row.enabled:
            # An unavailable configured reference must never silently become a clean scan.
            raise ValueError("Protected document unavailable")
        revision = current_revision(db, row)
        refs.append(revision.body | {"id": row.id, "name": row.name, "classification": row.classification, "version": row.version})
    result["_protected_documents"] = refs
    result["protected_document_versions"] = {ref["id"]: ref["version"] for ref in refs}
    return result


def propagate(db, security, actor, document):
    # Revision metadata records the exact reference version without exposing private hashes.
    affected = linked_policies(db, document.id)
    for policy in affected:
        versions = dict(policy.body.get("protected_document_versions", {}))
        versions[document.id] = document.version
        policy.body = policy.body | {"protected_document_versions": versions}
        policy.version += 1
        policy.updated_at = now()
        db.add(PolicyRevision(policy_id=policy.id, version=policy.version, body=policy.body))
        security.audit(db, actor, "policy.protected_document_updated", policy.id + ":v" + str(policy.version))
    return bool(affected)
