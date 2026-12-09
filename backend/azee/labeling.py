"""Versioned mappings for untrusted embedded classification label claims."""
from typing import Literal
import uuid

from fastapi import Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from .db import Config, Policy, PolicyRevision, now, uid
from .device_inventory import lock_policy_transaction
from .label_metadata import run_inspection, MAX_FILE_BYTES

PREFIX = 'classification_label:'


class Property(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=128)
    value: str = Field(min_length=1, max_length=256)

    @field_validator('name', 'value')
    @classmethod
    def text(cls, value):
        if not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError('Use a nonempty literal without control characters')
        return value.strip()


class LabelInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=120)
    level: Literal['public', 'internal', 'confidential', 'restricted']
    external_ids: list[str] = Field(default_factory=list, max_length=30)
    property_matches: list[Property] = Field(default_factory=list, max_length=30)

    @field_validator('name')
    @classmethod
    def name_text(cls, value):
        return Property.text(value)

    @field_validator('external_ids')
    @classmethod
    def ids(cls, values):
        try:
            return sorted({str(uuid.UUID(value)) for value in values})
        except (ValueError, TypeError, AttributeError):
            raise ValueError('External label IDs must be UUIDs') from None


class LabelUpdate(LabelInput):
    revision: int = Field(ge=1, le=2147483647, strict=True)


def labels(db):
    return [row.body for row in db.scalars(select(Config).where(Config.key.startswith(PREFIX))) if not row.body.get('deleted')]


def get_label(db, identifier):
    try:
        identifier = str(uuid.UUID(identifier))
    except (ValueError, TypeError):
        raise HTTPException(404, 'Label not found') from None
    row = db.get(Config, PREFIX+identifier)
    if not row or row.body.get('deleted'):
        raise HTTPException(404, 'Label not found')
    return row


def save(db, security, actor, body):
    row = db.get(Config, PREFIX+body['id'])
    if row:
        row.body = body
    else:
        db.add(Config(key=PREFIX+body['id'], body=body))
    db.add(Config(key='classification_label_history:'+body['id']+':'+f'{body["revision"]:010d}', body=body))
    security.audit(db, actor, 'classification_label.updated', body['id']+';revision:'+str(body['revision']))
    linked = list(db.scalars(select(Policy)))
    changed = False
    for policy in linked:
        if body['id'] in policy.body.get('conditions', {}).get('classification_label_ids', []) or policy.body.get('conditions', {}).get('classification_levels'):
            policy.body = policy.body | {'label_catalog_versions': dict(policy.body.get('label_catalog_versions', {}), **{body['id']: body['revision']})}
            policy.version += 1
            policy.updated_at = now()
            db.add(PolicyRevision(policy_id=policy.id, version=policy.version, body=policy.body))
            security.audit(db, actor, 'policy.label_mapping_updated', policy.id+';version:'+str(policy.version))
            changed = True
    if changed:
        from .services import bump_policy_version
        bump_policy_version(db)


def reconcile_snapshot(db, event):
    if '_label_catalog_snapshot' in event and event['_label_catalog_snapshot'] != sorted((item['id'], item['revision']) for item in labels(db)):
        event = dict(event, classification_label_ids=[], classification_label_status='partial')
    return event


def unique(db, body, identifier=None):
    for item in labels(db):
        if item['id'] == identifier:
            continue
        if item['name'].casefold() == body['name'].casefold():
            raise HTTPException(409, 'A label with this name already exists')
        if set(item['external_ids']).intersection(body['external_ids']):
            raise HTTPException(409, 'An external ID is already assigned to another label')


def register(app, factory, transaction, security, admin, analyst, max_upload_bytes):
    @app.get('/api/classification-labels')
    def catalog(user=Depends(admin)):
        with factory() as db:
            items = sorted(labels(db), key=lambda item: item['name'].casefold())
            return {'items': items, 'total': len(items)}

    @app.post('/api/classification-labels', status_code=201)
    def create(body: LabelInput, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            if len(labels(db)) >= 200:
                raise HTTPException(409, 'Label catalog limit reached')
            incoming = body.model_dump()
            unique(db, incoming)
            stored = incoming | {'id': uid(), 'revision': 1, 'updated_at': now()}
            save(db, security, user['username'], stored)
            return stored

    @app.put('/api/classification-labels/{identifier}')
    def update(identifier: str, body: LabelUpdate, user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            row = get_label(db, identifier)
            if row.body['revision'] != body.revision:
                raise HTTPException(409, 'Label changed; reload before saving')
            incoming = body.model_dump(exclude={'revision'})
            unique(db, incoming, row.body['id'])
            if all(row.body[key] == value for key, value in incoming.items()):
                return row.body
            stored = incoming | {'id': row.body['id'], 'revision': body.revision+1, 'updated_at': now()}
            save(db, security, user['username'], stored)
            return stored

    @app.get('/api/classification-labels/{identifier}/history')
    def history(identifier: str, user=Depends(admin)):
        with factory() as db:
            row = get_label(db, identifier)
            prefix = 'classification_label_history:'+row.body['id']+':'
            items = [item.body for item in db.scalars(select(Config).where(Config.key.startswith(prefix)).order_by(Config.key.desc()).limit(100))]
            return {'items': items, 'total': len(items)}

    @app.delete('/api/classification-labels/{identifier}')
    def delete(identifier: str, revision: int = Query(ge=1), user=Depends(admin)):
        with transaction() as db:
            lock_policy_transaction(db)
            row = get_label(db, identifier)
            if row.body['revision'] != revision:
                raise HTTPException(409, 'Label changed; reload before deleting')
            if any(row.body['id'] in policy.body.get('conditions', {}).get('classification_label_ids', []) for policy in db.scalars(select(Policy))):
                raise HTTPException(409, 'Remove this label from linked policies before deleting')
            save(db, security, user['username'], row.body | {'revision': revision+1, 'deleted': True, 'updated_at': now()})
        return {'deleted': True}

    @app.post('/api/classification-labels/inspect')
    async def inspect(file: UploadFile = File(...), user=Depends(analyst)):
        try:
            data = await file.read(min(MAX_FILE_BYTES, max_upload_bytes)+1)
            if not data or len(data) > min(MAX_FILE_BYTES, max_upload_bytes):
                raise HTTPException(413, 'Document is empty or exceeds the inspection limit')
            filename = (file.filename or 'document').replace('\\', '/').rsplit('/', 1)[-1][:256]
        finally:
            await file.close()
        with factory() as db:
            definitions = labels(db)
        report = await run_in_threadpool(run_inspection, data, filename, definitions)
        with transaction() as db:
            security.audit(db, user['username'], 'classification_labels.inspected', 'status:'+report['status']+';claims:'+str(len(report['claims'])))
        return report
