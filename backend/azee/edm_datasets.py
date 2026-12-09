"""Versioned structured EDM datasets; private indexes never enter API contracts."""
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from .db import EDMDataset, EDMDatasetRevision, Policy, PolicyRevision, now
from .edm import validate_rules

class DatasetUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=1)
    name: str = Field(min_length=1,max_length=180)
    classification: str = Field(min_length=1,max_length=120)
    owner: str = Field(default="",max_length=180)
    enabled: bool = True

def linked_policies(db, identifier):
    return [p for p in db.scalars(select(Policy)) if any(r.get("dataset_id")==identifier for r in p.body.get("edm_rules",[]))]

def current_revision(db,row):
    return db.scalar(select(EDMDatasetRevision).where(EDMDatasetRevision.dataset_id==row.id,EDMDatasetRevision.version==row.version))

def revision_view(revision):
    body=revision.body
    return {k:body[k] for k in ("name","classification","owner","enabled","filename","row_count") if k in body} | {"version":revision.version,"created_at":revision.created_at,"schema":body["fields"]}

def dataset_view(db,row):
    return revision_view(current_revision(db,row)) | {"id":row.id,"name":row.name,"classification":row.classification,"owner":row.owner,"enabled":row.enabled,"updated_at":row.updated_at,"linked_policy_count":len(linked_policies(db,row.id))}

def hydrate_policy(db,body):
    result=dict(body);datasets=[]
    for identifier in dict.fromkeys(r["dataset_id"] for r in body.get("edm_rules",[])):
        row=db.get(EDMDataset,identifier)
        if not row or not row.enabled: raise ValueError("EDM dataset unavailable")
        revision=current_revision(db,row)
        if not revision: raise ValueError("EDM dataset revision unavailable")
        datasets.append(revision.body | {"id":row.id,"name":row.name,"classification":row.classification,"version":row.version})
    validate_rules(body.get("edm_rules",[]),datasets)
    result["_edm_datasets"]=datasets
    result["edm_dataset_versions"]={r["id"]:r["version"] for r in datasets}
    return result

def resolve_datasets(db,body):
    try: hydrated=hydrate_policy(db,body)
    except ValueError as exc: raise HTTPException(409,str(exc)) from None
    return dict(body) | {"edm_dataset_versions":hydrated["edm_dataset_versions"]}

def propagate(db,security,actor,row):
    affected=linked_policies(db,row.id)
    for policy in affected:
        policy.body=resolve_datasets(db,policy.body)
        policy.version+=1;policy.updated_at=now()
        db.add(PolicyRevision(policy_id=policy.id,version=policy.version,body=policy.body))
        security.audit(db,actor,"policy.edm_dataset_updated",policy.id+":v"+str(policy.version))
    return bool(affected)
