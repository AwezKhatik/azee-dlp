import base64
import csv
import hashlib
import hmac
import io
import json
import secrets
import time
from collections import Counter, defaultdict
from contextlib import contextmanager, asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from typing import Annotated
import jwt
from cryptography.exceptions import InvalidTag
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from fastapi import FastAPI, Depends, HTTPException, Request, UploadFile, File, Form, Query
from fastapi.responses import JSONResponse, Response, FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.exceptions import RequestValidationError
from starlette.concurrency import run_in_threadpool
from sqlalchemy import select, func, delete, or_, update
from .config import Settings
from .db import *
from .schemas import *
from .security import Security, hash_token, canonical, validate_webhook
from .detection import DETECTORS, InspectionError, evaluate, prepare_policy, public_policy, extract, extraction_failure_code
from .classification_library import classification_library, managed_library
from .services import *
from .protected_documents import DocumentUpdate, document_view, resolve_documents, hydrate_policy, linked_policies, current_revision, propagate
from .idm import build_index
from . import edm_datasets as datasets
from .edm import build_dataset, preview_csv, EDMError
from . import idm_controls, ocr_health, ml_evaluation, device_inventory, protection_profiles
from .installer import template_path, trailer, stream_bundle, stream_ocr_bundle, ocr_package, service_package, setup_assets, server_origin, is_loopback_origin, configured_ca, BundleDownloadResponse
from . import endpoint_health
from . import labeling


class BodyLimit:
    def __init__(self, app, maximum=7 * 1024 * 1024):
        self.app, self.maximum = app, maximum

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        size = 0
        async def bounded():
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > self.maximum:
                raise HTTPException(413, "Request exceeds inspection size limit")
            return message
        await self.app(scope, bounded, send)


def create_app(settings=None):
    settings = (settings or Settings()).prepare()
    engine, factory = database(settings.database_url)
    security = Security(settings.secret_key)
    passwords = PasswordHasher()
    dummy_password = passwords.hash(secrets.token_urlsafe(24))
    login_attempts = defaultdict(list)

    @contextmanager
    def transaction():
        with security.lock, factory() as db, db.begin():
            yield db

    with transaction() as db:
        if not db.scalar(select(User).where(User.username == settings.admin_username)) and settings.admin_password:
            db.add(User(username=settings.admin_username, password_hash=passwords.hash(settings.admin_password), role="admin"))
        initialize(db, security)
        if not db.scalar(select(Audit.id).limit(1)):
            security.audit(db, "system", "installation.initialized", "Azee-DLP")

    @asynccontextmanager
    async def lifespan(app):
        ocr_health.start_background_check(app)
        yield

    app = FastAPI(title="Azee-DLP", version="0.1.0", description="Managed DLP inspection and evidence APIs. Interception coverage is explicit.", lifespan=lifespan)
    app.state.factory, app.state.security, app.state.settings, app.state.engine = factory, security, settings, engine
    app.add_middleware(BodyLimit)
    bearer = HTTPBearer(auto_error=False)

    @app.middleware("http")
    async def headers(request, call_next):
        if settings.environment == "production" and request.url.scheme != "https":
            return JSONResponse({"detail": "TLS is required"}, status_code=400)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(InspectionError)
    async def inspection_error(_, exc):
        return JSONResponse({"detail": str(exc), "action": "block", "inspection_complete": False}, 422)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_, exc):
        # Pydantic's default response echoes input, which can contain secrets.
        errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return JSONResponse({"detail": errors}, 422)

    def require_user(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        if credentials is None:
            raise HTTPException(401, "Authentication required")
        with factory() as db:
            session = db.get(Session, hash_token(credentials.credentials))
            if not session or session.expires_at < now():
                raise HTTPException(401, "Session expired or invalid")
            user = db.get(User, session.user_id)
            if not user:
                raise HTTPException(401, "User not available")
            return {"id": user.id, "username": user.username, "role": user.role, "token_hash": session.token_hash}

    def analyst(user=Depends(require_user)):
        if user["role"] not in ("admin", "analyst"):
            raise HTTPException(403, "Analyst role required")
        return user

    def admin(user=Depends(require_user)):
        if user["role"] != "admin":
            raise HTTPException(403, "Administrator role required")
        return user

    idm_controls.register(app, factory, transaction, security, admin, analyst)
    ocr_health.register(app, transaction, security, admin)
    ml_evaluation.register(app, transaction, security, admin)

    def require_endpoint(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        if credentials is None:
            raise HTTPException(401, "Endpoint authentication required")
        with factory() as db:
            endpoint = db.scalar(select(Endpoint).where(Endpoint.token_hash == hash_token(credentials.credentials), Endpoint.revoked.is_(False)))
            if not endpoint:
                raise HTTPException(401, "Endpoint revoked or token invalid")
            return endpoint.id

    device_inventory.register(app, factory, transaction, security, require_endpoint, require_user, admin)
    protection_profiles.register(app, factory, transaction, security, admin)
    endpoint_health.register(app, factory, require_user)
    labeling.register(app, factory, transaction, security, admin, analyst, settings.max_upload_bytes)

    def pagination(items, limit, offset):
        return {"items": items[offset:offset + limit], "total": len(items)}

    def new_session(db, user):
        token = secrets.token_urlsafe(40)
        expiry = (datetime.now(timezone.utc) + timedelta(hours=settings.session_hours)).isoformat()
        db.add(Session(token_hash=hash_token(token), user_id=user.id, expires_at=expiry))
        return {"access_token": token, "user": {"id": user.id, "username": user.username, "role": user.role}, "expires_at": expiry}

    @app.get("/api/health")
    def health():
        with factory() as db:
            db.execute(select(1))
        return {"status": "ok", "version": "0.1.0"}

    @app.post("/api/auth/login")
    def login(body: LoginInput, request: Request):
        ip = request.client.host if request.client else "unknown"
        with security.lock:
            attempts = [x for x in login_attempts[ip] if time.monotonic() - x < 60]
            if len(attempts) >= 10:
                raise HTTPException(429, "Too many login attempts; retry after one minute")
            login_attempts[ip] = attempts + [time.monotonic()]
            if len(login_attempts) > 10000:
                login_attempts.clear()
        with transaction() as db:
            user = db.scalar(select(User).where(User.username == body.username))
            try:
                valid = passwords.verify(user.password_hash if user else dummy_password, body.password)
            except (VerifyMismatchError, InvalidHashError):
                valid = False
            if not user or not valid:
                raise HTTPException(401, "Invalid username or password")
            result = new_session(db, user)
            security.audit(db, user.username, "auth.login", user.id)
            return result

    @app.post("/api/auth/oidc")
    def oidc(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        if not all((settings.oidc_issuer, settings.oidc_audience, settings.oidc_jwks_url)) or credentials is None:
            raise HTTPException(400, "Enterprise OIDC bearer verification is not configured")
        if not settings.oidc_jwks_url.startswith("https://"):
            raise HTTPException(400, "OIDC JWKS must use HTTPS")
        try:
            key = jwt.PyJWKClient(settings.oidc_jwks_url, timeout=5).get_signing_key_from_jwt(credentials.credentials).key
            claims = jwt.decode(credentials.credentials, key, algorithms=["RS256"], issuer=settings.oidc_issuer, audience=settings.oidc_audience, options={"require": ["exp", "iss", "aud", "sub"]})
            subject = claims["sub"]
            if not isinstance(subject, str) or not subject or len(subject) > 200:
                raise ValueError("Invalid subject")
            # Map exact configured provider role claim; unrecognized claims are viewers.
            roles = claims.get(settings.oidc_role_claim, [])
            roles = roles if isinstance(roles, list) else []
            role = next((r for r in ("admin", "analyst", "viewer") if r in roles), "viewer")
        except Exception:
            raise HTTPException(401, "OIDC token verification failed")
        username = "oidc:" + hashlib.sha256((settings.oidc_issuer + "|" + subject).encode()).hexdigest()
        with transaction() as db:
            user = db.scalar(select(User).where(User.username == username))
            if not user:
                user = User(id=uid(), username=username, password_hash="!oidc-only", role=role)
                db.add(user)
            user.role = role
            security.audit(db, username, "auth.oidc_login", user.id)
            return new_session(db, user)

    @app.get("/api/auth/me")
    def me(user=Depends(require_user)):
        return {k: user[k] for k in ("id", "username", "role")}

    @app.post("/api/auth/logout")
    def logout(user=Depends(require_user)):
        with transaction() as db:
            db.execute(delete(Session).where(Session.token_hash == user["token_hash"]))
            security.audit(db, user["username"], "auth.logout", user["id"])
        return {"ok": True}

    @app.get("/api/users")
    def users(user=Depends(admin)):
        with factory() as db:
            items = [{"id": x.id, "username": x.username, "role": x.role} for x in db.scalars(select(User))]
            return {"items": items, "total": len(items)}

    @app.post("/api/users", status_code=201)
    def add_user(body: UserInput, actor=Depends(admin)):
        with transaction() as db:
            if db.scalar(select(User.id).where(User.username == body.username)):
                raise HTTPException(409, "Username already exists")
            user = User(id=uid(), username=body.username, role=body.role, password_hash=passwords.hash(body.password))
            db.add(user)
            security.audit(db, actor["username"], "user.created", user.id)
            return {"id": user.id, "username": user.username, "role": user.role}

    @app.get("/api/detectors")
    def detectors(user=Depends(require_user)):
        return {"items": DETECTORS}

    @app.get("/api/classification-library")
    def get_classification_library(user=Depends(require_user)):
        with factory() as db:
            return managed_library(db)

    def save_library(db, revision, section, identifier, value, user):
        # An existing row serializes first-write creation across server processes.
        db.get(Config, "policy_version", with_for_update=True)
        row = db.get(Config, "classification_library", with_for_update=True)
        state = dict(row.body) if row else {"revision": 0, "definitions": {}, "categories": {}}
        if state["revision"] != revision:
            raise HTTPException(409, "Classification library changed; refresh and retry")
        state[section] = dict(state.get(section, {})) | {identifier: value}
        state["revision"] += 1
        if section in {'definitions', 'custom_definitions'}:
            state["definition_revisions"] = dict(state.get("definition_revisions", {})) | {identifier: state["revision"]}
        if row:
            row.body = state
        else:
            db.add(Config(key="classification_library", body=state))
        security.audit(db, user["username"], "classification." + section + ".updated", identifier + ":v" + str(state["revision"]))
        db.flush()
        if section == "definitions":
            changed = False
            for policy in db.scalars(select(Policy).with_for_update()):
                if not any(p.get("source_definition_id") == identifier for p in policy.body.get("custom_patterns", [])):
                    continue
                replacement = {k: value[k] for k in CustomPattern.model_fields if k in value and not k.startswith("source_")}
                replacement |= {"source_definition_id": identifier, "source_revision": state["revision"]}
                policy.body = policy.body | {"custom_patterns": [replacement if p.get("source_definition_id") == identifier else p for p in policy.body["custom_patterns"]]}
                policy.version += 1
                policy.updated_at = now()
                db.add(PolicyRevision(policy_id=policy.id, version=policy.version, body=policy.body))
                security.audit(db, user["username"], "policy.classification_updated", policy.id + ":v" + str(policy.version))
                changed = True
            if changed:
                bump_policy_version(db)
            db.flush()
        return managed_library(db)

    def resolve_classifications(db, value):
        label_definitions = {item['id']: item for item in labeling.labels(db)}
        label_ids = value['conditions'].get('classification_label_ids', [])
        if any(identifier not in label_definitions for identifier in label_ids):
            raise HTTPException(422, 'Unknown classification label')
        if label_ids:
            value['label_catalog_versions'] = {identifier: label_definitions[identifier]['revision'] for identifier in label_ids}
        library = {item["id"]: item for group in managed_library(db)["categories"] for item in group["definitions"]}
        for pattern in value["custom_patterns"]:
            identifier = pattern.get("source_definition_id")
            if not identifier:
                pattern.pop("source_definition_id", None)
                pattern.pop("source_revision", None)
                continue
            definition = library.get(identifier)
            if not definition:
                raise HTTPException(422, "Unknown source classification")
            if pattern.get("source_revision") != definition["source_revision"]:
                raise HTTPException(409, "Source classification changed; refresh and reimport the definition")
            pattern.update({key: definition[key] for key in CustomPattern.model_fields if key in definition and not key.startswith("source_")})
        return value

    @app.put("/api/classification-library/definitions/{identifier}")
    def edit_classification_definition(identifier: str, body: ClassificationDefinitionUpdate, user=Depends(admin)):
        with transaction() as db:
            if not any(item['id'] == identifier for group in managed_library(db)['categories'] for item in group['definitions']):
                raise HTTPException(404, 'Classification definition not found')
            return save_library(db, body.revision, "definitions", identifier, body.definition.model_dump(exclude={"source_definition_id", "source_revision"}) | {'updated_at': now()}, user)

    @app.post('/api/classification-library/definitions', status_code=201)
    def create_classification_definition(body: ClassificationDefinitionCreate, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, 'policy_version', with_for_update=True)
            catalog = managed_library(db)
            group = next((g for g in catalog['categories'] if g['id'] == body.category_id and g.get('enabled', True)), None)
            if not group:
                raise HTTPException(422, 'Choose an enabled category')
            definitions = [d for g in catalog['categories'] for d in g['definitions']]
            if sum(d.get('is_custom', False) for d in definitions) >= 200:
                raise HTTPException(409, 'Custom classifier limit reached (200)')
            if any(d['name'].casefold() == body.definition.name.casefold() for d in definitions):
                raise HTTPException(409, 'A classifier with this name already exists')
            identifier = uid()
            value = body.definition.model_dump(exclude={'source_definition_id', 'source_revision'}) | {'category_id': group['id'], 'created_at': now(), 'updated_at': now()}
            return save_library(db, body.revision, 'custom_definitions', identifier, value, user)

    @app.post('/api/classification-library/categories', status_code=201)
    def create_classification_category(body: ClassificationCategoryCreate, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, 'policy_version', with_for_update=True)
            groups = managed_library(db)['categories']
            if sum(g.get('is_custom', False) for g in groups) >= 100:
                raise HTTPException(409, 'Custom dictionary limit reached (100)')
            if any(g['name'].casefold() == body.name.casefold() for g in groups):
                raise HTTPException(409, 'A dictionary with this name already exists')
            return save_library(db, body.revision, 'custom_categories', uid(), body.model_dump(exclude={'revision'}) | {'created_at': now(), 'updated_at': now()}, user)

    @app.put("/api/classification-library/categories/{identifier}")
    def edit_classification_category(identifier: str, body: ClassificationCategoryUpdate, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, 'policy_version', with_for_update=True)
            groups = managed_library(db)['categories']
            group = next((g for g in groups if g['id'] == identifier), None)
            if not group:
                raise HTTPException(404, 'Classification category not found')
            updates = body.model_dump(exclude={'revision'}, exclude_none=True)
            if not group.get('is_custom') and set(updates) != {'keywords'}:
                raise HTTPException(422, 'Built-in dictionary metadata is read only')
            if any(not str(updates.get(k, 'valid')).strip() for k in ('name', 'category')):
                raise HTTPException(422, 'Use nonblank dictionary metadata')
            for key in ('name', 'category'):
                if key in updates:
                    updates[key] = updates[key].strip()
            if 'name' in updates and any(g['id'] != identifier and g['name'].casefold() == updates['name'].strip().casefold() for g in groups):
                raise HTTPException(409, 'A dictionary with this name already exists')
            previous = {k: group[k] for k in ('name', 'description', 'category', 'enabled') if k in group} if group.get('is_custom') else {}
            return save_library(db, body.revision, 'categories', identifier, previous | updates | {'updated_at': now()}, user)

    async def dataset_bytes(file):
        data = await file.read(5 * 1024 * 1024 + 1)
        await file.close()
        if len(data) > 5 * 1024 * 1024:
            raise HTTPException(413, "EDM CSV exceeds 5 MiB limit")
        return data

    def dataset_budget(db, index, replacing=None):
        rows = list(db.scalars(select(EDMDataset)))
        if replacing is None and len(rows) >= 50:
            raise HTTPException(409, "EDM dataset limit reached (50)")
        total = index["row_count"] + sum(datasets.current_revision(db,r).body["row_count"] for r in rows if r.id != replacing)
        if total > 50000:
            raise HTTPException(409, "EDM aggregate row budget exceeded (50000)")

    def parse_dataset(data, schema, identifier):
        try:
            fields = json.loads(schema)
            return build_dataset(data, fields, security.match_key, identifier)
        except (ValueError, TypeError, KeyError) as exc:
            msg = str(exc) if isinstance(exc, (EDMError, ValueError)) else "check unique headers, required cells, field normalizers, duplicate rows and row limits"
            raise HTTPException(422, f"Invalid EDM CSV or mapping: {msg}") from None

    @app.post("/api/edm-datasets/preview")
    async def preview_dataset(file: UploadFile = File(...), user=Depends(admin)):
        data = await dataset_bytes(file)
        try:
            return preview_csv(data)
        except (ValueError, TypeError) as exc:
            msg = str(exc) if isinstance(exc, (EDMError, ValueError)) else "check UTF-8 encoding, headers, row widths and limits"
            raise HTTPException(422, f"Invalid CSV: {msg}") from None

    @app.get("/api/edm-datasets")
    def list_datasets(user=Depends(require_user)):
        with factory() as db:
            items=[datasets.dataset_view(db,r) for r in db.scalars(select(EDMDataset).order_by(EDMDataset.updated_at.desc()))]
            return {"items":items,"total":len(items)}

    @app.get("/api/edm-datasets/{identifier}")
    def get_dataset(identifier: str, user=Depends(require_user)):
        with factory() as db:
            row=db.get(EDMDataset,identifier)
            if not row: raise HTTPException(404,"EDM dataset not found")
            result=datasets.dataset_view(db,row)
            result["versions"]=[datasets.revision_view(r) for r in db.scalars(select(EDMDatasetRevision).where(EDMDatasetRevision.dataset_id==identifier).order_by(EDMDatasetRevision.version.desc()))]
            return result

    @app.post("/api/edm-datasets",status_code=201)
    async def add_dataset(file: UploadFile=File(...), name: str=Form(...,min_length=1,max_length=180), classification: str=Form(...,min_length=1,max_length=120), owner: str=Form("",max_length=180), field_mapping: str=Form(..., alias="schema"), user=Depends(admin)):
        identifier=uid()
        index=parse_dataset(await dataset_bytes(file),field_mapping,identifier)
        filename=Path((file.filename or "dataset.csv").replace("\\","/")).name[:500]
        with transaction() as db:
            db.get(Config,"policy_version",with_for_update=True)
            dataset_budget(db,index)
            row=EDMDataset(id=identifier,name=name,classification=classification,owner=owner,enabled=True,version=1,updated_at=now())
            db.add(row)
            db.add(EDMDatasetRevision(dataset_id=identifier,version=1,body=index | {"name":name,"classification":classification,"owner":owner,"enabled":True,"filename":filename}))
            db.flush()
            security.audit(db,user["username"],"edm_dataset.created",identifier+":v1")
            return datasets.dataset_view(db,row)

    @app.post("/api/edm-datasets/{identifier}/versions")
    async def replace_dataset(identifier: str, version: int=Form(...,ge=1), file: UploadFile=File(...),
                              field_mapping: str | None=Form(None, alias="schema"), user=Depends(admin)):
        data=await dataset_bytes(file)
        with transaction() as db:
            db.get(Config,"policy_version",with_for_update=True)
            row=db.get(EDMDataset,identifier,with_for_update=True)
            if not row: raise HTTPException(404,"EDM dataset not found")
            if row.version != version: raise HTTPException(409,"EDM dataset changed; refresh before saving")
            current_fields = datasets.current_revision(db,row).body["fields"]
            index = parse_dataset(data, field_mapping if field_mapping is not None else json.dumps(current_fields), identifier)
            if {field["name"] for field in index["fields"]} != {field["name"] for field in current_fields}:
                raise HTTPException(422, "Replacement must preserve the existing protected columns")
            dataset_budget(db,index,identifier)
            row.version+=1;row.updated_at=now()
            db.add(EDMDatasetRevision(dataset_id=identifier,version=row.version,body=index | {"name":row.name,"classification":row.classification,"owner":row.owner,"enabled":row.enabled,"filename":Path((file.filename or "dataset.csv").replace("\\","/")).name[:500]}))
            db.flush()
            if datasets.propagate(db,security,user["username"],row): bump_policy_version(db)
            security.audit(db,user["username"],"edm_dataset.replaced",identifier+":v"+str(row.version))
            return datasets.dataset_view(db,row)

    def refresh_status(state):
        public = {key: state.get(key) for key in (
            "enabled", "minimum_rows", "max_drop_percent", "freshness_hours",
            "last_attempt", "last_success", "source_timestamp", "last_error", "active_version")}
        timestamp = state.get("source_timestamp")
        public["stale"] = bool(state.get("enabled") and (
            not timestamp or datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)
            > timedelta(hours=state["freshness_hours"])))
        return public

    @app.get("/api/edm-datasets/{identifier}/refresh")
    def get_edm_refresh(identifier: str, user=Depends(admin)):
        with factory() as db:
            row = db.get(EDMDataset, identifier)
            if not row:
                raise HTTPException(404, "EDM dataset not found")
            config = db.get(Config, "edm_refresh:" + identifier)
            return refresh_status(config.body if config else {}) | {"active_version": row.version}

    @app.put("/api/edm-datasets/{identifier}/refresh")
    def configure_edm_refresh(identifier: str, body: EDMRefreshSettings, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(EDMDataset, identifier)
            if not row:
                raise HTTPException(404, "EDM dataset not found")
            key = "edm_refresh:" + identifier
            config = db.get(Config, key)
            state = dict(config.body) if config else {}
            state.update(body.model_dump())
            token = secrets.token_urlsafe(32) if body.enabled else None
            state["token_hash"] = hash_token(token) if token else ""
            if config:
                config.body = state
            else:
                db.add(Config(key=key, body=state))
            security.audit(db, user["username"], "edm_refresh.configured", identifier)
            return refresh_status(state) | {"token": token, "active_version": row.version}

    @app.post("/api/edm-datasets/{identifier}/refresh")
    async def submit_edm_refresh(identifier: str, file: UploadFile=File(...),
                                 import_id: str=Form(..., min_length=1, max_length=100),
                                 source_timestamp: datetime=Form(...),
                                 credentials: HTTPAuthorizationCredentials | None=Depends(bearer)):
        def authorized(config):
            return bool(credentials and config and config.body.get("enabled") and
                        hmac.compare_digest(config.body["token_hash"], hash_token(credentials.credentials)))

        key = "edm_refresh:" + identifier
        with factory() as db:
            if not authorized(db.get(Config, key)):
                await file.close()
                raise HTTPException(401, "Invalid EDM refresh credential")
        data = await file.read(5 * 1024 * 1024 + 1)
        await file.close()
        if source_timestamp.utcoffset() is None:
            raise HTTPException(422, "Source timestamp must include a time zone")
        timestamp = source_timestamp.astimezone(timezone.utc)
        digest = hash_token(hashlib.sha256(data).hexdigest() + timestamp.isoformat())
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            config = db.get(Config, key)
            if not authorized(config):
                raise HTTPException(401, "Invalid EDM refresh credential")
            row = db.get(EDMDataset, identifier, with_for_update=True)
            if not row:
                raise HTTPException(404, "EDM dataset not found")
            state = dict(config.body)
            attempts = dict(state.get("attempts", {}))
            prior = attempts.get(import_id)
            if prior:
                if prior["digest"] != digest:
                    raise HTTPException(409, "Import ID already used for different input")
                return JSONResponse(prior["result"], status_code=prior["status"])
            status, reason = 200, None
            current = datasets.current_revision(db, row).body
            watermark = datetime.fromisoformat(state.get("source_timestamp") or row.updated_at)
            if state.get("active_version") != row.version:
                watermark = max(watermark, datetime.fromisoformat(row.updated_at))
            if len(data) > 5 * 1024 * 1024:
                status, reason = 413, "CSV exceeds 5 MiB"
            elif not row.enabled:
                status, reason = 409, "Dataset is disabled"
            elif timestamp > datetime.now(timezone.utc) + timedelta(minutes=5):
                status, reason = 422, "Source timestamp is in the future"
            elif timestamp <= watermark:
                status, reason = 409, "Snapshot predates the active dataset update"
            else:
                try:
                    index = parse_dataset(data, json.dumps(current["fields"]), identifier)
                    dataset_budget(db, index, identifier)
                except HTTPException as exc:
                    status, reason = exc.status_code, "CSV validation or dataset budget check failed"
                else:
                    count = index["row_count"]
                    if count < state["minimum_rows"] or count * 100 < current["row_count"] * (100 - state["max_drop_percent"]):
                        status, reason = 422, "Record count below the configured refresh guard"
            state["last_attempt"] = now()
            state["last_error"] = reason
            if reason is None:
                row.version += 1
                row.updated_at = now()
                db.add(EDMDatasetRevision(dataset_id=identifier, version=row.version, body=index | {
                    "name": row.name, "classification": row.classification, "owner": row.owner,
                    "enabled": row.enabled, "filename": "scheduled-refresh.csv"}))
                db.flush()
                if datasets.propagate(db, security, "edm-refresh", row):
                    bump_policy_version(db)
                state.update(last_success=now(), source_timestamp=timestamp.isoformat(), active_version=row.version)
            result = {"accepted": reason is None, "version": row.version, "detail": reason}
            attempts[import_id] = {"digest": digest, "status": status, "result": result}
            state["attempts"] = dict(list(attempts.items())[-100:])
            config.body = state
            security.audit(db, "edm-refresh", "edm_refresh.rejected" if reason else "edm_refresh.activated",
                           identifier + ":v" + str(row.version))
            return JSONResponse(result, status_code=status)

    @app.post("/api/edm-datasets/{identifier}/rollback")
    def rollback_edm_dataset(identifier: str, version: int=Form(..., ge=1),
                             expected_version: int=Form(..., ge=1), user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(EDMDataset, identifier, with_for_update=True)
            if not row:
                raise HTTPException(404, "EDM dataset not found")
            if row.version != expected_version:
                raise HTTPException(409, "Dataset changed. Reload before restoring.")
            revision = db.scalar(select(EDMDatasetRevision).where(
                EDMDatasetRevision.dataset_id == identifier, EDMDatasetRevision.version == version))
            if not revision or version >= row.version:
                raise HTTPException(422, "Select an earlier dataset version")
            index = revision.body
            dataset_budget(db, index, identifier)
            row.version += 1
            row.updated_at = now()
            db.add(EDMDatasetRevision(dataset_id=identifier, version=row.version, body=index | {
                "name": row.name, "classification": row.classification, "owner": row.owner, "enabled": row.enabled}))
            db.flush()
            if datasets.propagate(db, security, user["username"], row):
                bump_policy_version(db)
            security.audit(db, user["username"], "edm_refresh.restored", identifier + ":v" + str(version))
            return datasets.dataset_view(db, row)

    @app.put("/api/edm-datasets/{identifier}")
    def update_dataset(identifier: str, body: datasets.DatasetUpdate, user=Depends(admin)):
        with transaction() as db:
            db.get(Config,"policy_version",with_for_update=True)
            row=db.get(EDMDataset,identifier,with_for_update=True)
            if not row: raise HTTPException(404,"EDM dataset not found")
            if row.version != body.version: raise HTTPException(409,"EDM dataset changed; refresh before saving")
            if not body.enabled and datasets.linked_policies(db,identifier): raise HTTPException(409,"Unlink EDM dataset before disabling")
            index=dict(datasets.current_revision(db,row).body)
            row.name,row.classification,row.owner,row.enabled=body.name,body.classification,body.owner,body.enabled
            row.version+=1;row.updated_at=now()
            db.add(EDMDatasetRevision(dataset_id=identifier,version=row.version,body=index | body.model_dump(exclude={"version"})))
            db.flush()
            if datasets.propagate(db,security,user["username"],row): bump_policy_version(db)
            security.audit(db,user["username"],"edm_dataset.updated",identifier+":v"+str(row.version))
            return datasets.dataset_view(db,row)

    @app.delete("/api/edm-datasets/{identifier}")
    def delete_dataset(identifier: str, version: int=Query(...,ge=1), user=Depends(admin)):
        with transaction() as db:
            db.get(Config,"policy_version",with_for_update=True)
            row=db.get(EDMDataset,identifier,with_for_update=True)
            if not row: raise HTTPException(404,"EDM dataset not found")
            if row.version != version: raise HTTPException(409,"EDM dataset changed; refresh before deleting")
            if datasets.linked_policies(db,identifier): raise HTTPException(409,"Unlink EDM dataset before deleting")
            db.execute(delete(EDMDatasetRevision).where(EDMDatasetRevision.dataset_id == identifier))
            db.execute(delete(Config).where(Config.key == "edm_refresh:" + identifier))
            db.delete(row)
            security.audit(db,user["username"],"edm_dataset.deleted",identifier)
            return {"deleted":True}

    @app.get("/api/protected-documents")
    def protected_documents(user=Depends(require_user)):
        with factory() as db:
            items = [document_view(db, row) for row in db.scalars(select(ProtectedDocument).order_by(ProtectedDocument.updated_at.desc()))]
            return {"items": items, "total": len(items)}

    @app.get("/api/protected-documents/{identifier}")
    def protected_document(identifier: str, user=Depends(require_user)):
        with factory() as db:
            row = db.get(ProtectedDocument, identifier)
            if not row:
                raise HTTPException(404, "Protected document not found")
            result = document_view(db, row)
            result["versions"] = [{"version": r.version, "created_at": r.created_at, "fingerprint_count": len(r.body["fingerprints"]), **{k: v for k, v in r.body.items() if k in ("name", "classification", "owner", "enabled", "algorithm", "normalized_length", "filename", "file_sha256")}} for r in db.scalars(select(ProtectedDocumentRevision).where(ProtectedDocumentRevision.document_id == identifier).order_by(ProtectedDocumentRevision.version.desc()))]
            return result

    async def reference_index(file):
        data = await file.read(settings.max_upload_bytes + 1)
        await file.close()
        if len(data) > settings.max_upload_bytes:
            raise HTTPException(413, "Reference exceeds upload budget")
        filename = Path((file.filename or "reference").replace("\\", "/")).name[:500]
        with factory() as db:
            enabled = effective_ocr_state(db)["enabled"]
        try:
            metadata = {}
            text = await run_in_threadpool(extract, data, filename, metadata=metadata, ocr_enabled=enabled)
            if metadata and metadata.get("inspection_status") != "inspected":
                raise ValueError("incomplete")
            index = await run_in_threadpool(build_index, text, security.match_key)
        except Exception:
            raise HTTPException(422, "Reference could not be completely indexed; check format, OCR availability, content length and inspection limits") from None
        return index | {"filename": filename, "file_sha256": hashlib.sha256(data).hexdigest()}

    def reference_budget(db, index, replacing=None):
        rows = list(db.scalars(select(ProtectedDocument)))
        if replacing is None and len(rows) >= 100:
            raise HTTPException(409, "Protected document limit reached (100)")
        total = len(index["fingerprints"]) + sum(len(current_revision(db, row).body["fingerprints"]) for row in rows if row.id != replacing)
        if total > 500000:
            raise HTTPException(409, "Protected fingerprint index budget exceeded")

    @app.post("/api/protected-documents", status_code=201)
    async def add_reference(file: UploadFile = File(...), name: str = Form(..., min_length=1, max_length=180), classification: str = Form(..., min_length=1, max_length=120), owner: str = Form("", max_length=180), user=Depends(admin)):
        index = await reference_index(file)
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            reference_budget(db, index)
            row = ProtectedDocument(id=uid(), name=name, classification=classification, owner=owner, enabled=True, version=1, updated_at=now())
            db.add(row)
            db.add(ProtectedDocumentRevision(document_id=row.id, version=1, body=index | {"name": name, "classification": classification, "owner": owner, "enabled": True}))
            db.flush()
            security.audit(db, user["username"], "protected_document.created", row.id + ":v1")
            return document_view(db, row)

    @app.post("/api/protected-documents/{identifier}/versions")
    async def replace_reference(identifier: str, version: int = Form(..., ge=1), file: UploadFile = File(...), user=Depends(admin)):
        index = await reference_index(file)
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(ProtectedDocument, identifier, with_for_update=True)
            if not row:
                raise HTTPException(404, "Protected document not found")
            if row.version != version:
                raise HTTPException(409, "Protected document changed; refresh before saving")
            reference_budget(db, index, row.id)
            row.version += 1
            row.updated_at = now()
            db.add(ProtectedDocumentRevision(document_id=row.id, version=row.version, body=index | {"name": row.name, "classification": row.classification, "owner": row.owner, "enabled": row.enabled}))
            if propagate(db, security, user["username"], row):
                bump_policy_version(db)
            security.audit(db, user["username"], "protected_document.replaced", row.id + ":v" + str(row.version))
            db.flush()
            return document_view(db, row)

    @app.put("/api/protected-documents/{identifier}")
    def update_reference(identifier: str, body: DocumentUpdate, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(ProtectedDocument, identifier, with_for_update=True)
            if not row:
                raise HTTPException(404, "Protected document not found")
            if row.version != body.version:
                raise HTTPException(409, "Protected document changed; refresh before saving")
            if not body.enabled and linked_policies(db, identifier):
                raise HTTPException(409, "Unlink protected document from policies before disabling")
            index = dict(current_revision(db, row).body)
            row.name, row.classification, row.owner, row.enabled = body.name, body.classification, body.owner, body.enabled
            row.version += 1
            row.updated_at = now()
            db.add(ProtectedDocumentRevision(document_id=row.id, version=row.version, body=index | body.model_dump(exclude={"version"})))
            if propagate(db, security, user["username"], row):
                bump_policy_version(db)
            security.audit(db, user["username"], "protected_document.updated", row.id + ":v" + str(row.version))
            db.flush()
            return document_view(db, row)

    @app.delete("/api/protected-documents/{identifier}")
    def delete_reference(identifier: str, version: int = Query(..., ge=1), user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(ProtectedDocument, identifier, with_for_update=True)
            if not row:
                raise HTTPException(404, "Protected document not found")
            if row.version != version:
                raise HTTPException(409, "Protected document changed; refresh before deleting")
            if linked_policies(db, identifier):
                raise HTTPException(409, "Unlink protected document from policies before deleting")
            # Revisions are retained for history; no original text/files are stored.
            db.delete(row)
            security.audit(db, user["username"], "protected_document.deleted", identifier)
            return {"deleted": True}

    @app.get("/api/policy-templates")
    def policy_templates(user=Depends(require_user)):
        return {"items": templates(), "total": len(templates())}

    @app.get("/api/policies")
    def get_policies(user=Depends(require_user)):
        with factory() as db:
            items = sorted([policy_view(x) for x in db.scalars(select(Policy))], key=lambda x: x["priority"])
            return {"items": items, "total": len(items)}

    profile_prefix = 'classification_profile:'

    @app.get('/api/classification-library/profiles')
    def classification_profiles(user=Depends(require_user)):
        with factory() as db:
            counts = Counter(p.body.get('classification_source_id') for p in db.scalars(select(Policy)))
            items = [row.body | {'linked_policy_count': counts[row.body['id']]}
                     for row in db.scalars(select(Config).where(Config.key.startswith(profile_prefix)))]
            return {'items': items, 'total': len(items)}

    def save_classification_profile(body, user, identifier=None):
        with transaction() as db:
            db.get(Config, 'policy_version', with_for_update=True)
            existing = db.get(Config, profile_prefix + identifier) if identifier else None
            if identifier and not existing:
                raise HTTPException(404, 'Classification not found')
            if existing and body.revision != existing.body['revision']:
                raise HTTPException(409, 'Classification changed. Reopen it before editing.')
            if not existing and len(list(db.scalars(select(Config.key).where(Config.key.startswith(profile_prefix)).limit(200)))) >= 200:
                raise HTTPException(409, 'Classification limit reached')
            if not body.name.strip() or not body.category.strip():
                raise HTTPException(422, 'Enter a name and category')
            policy = body.policy.model_dump()
            if policy['exact_values']:
                raise HTTPException(422, 'Use EDM for protected exact values')
            # Store only detection fields. Policy scope and enforcement are set separately.
            conditions = policy['conditions']
            policy['conditions'] = {key: conditions[key] for key in ('match', 'detectors', 'classification_label_ids', 'classification_levels')}
            policy = PolicyInput.model_validate(policy | {'name': body.name.strip(), 'enabled': True, 'action': 'audit', 'mode': 'audit',
                                                           'classification_source_id': None, 'classification_source_revision': None}).model_dump()
            try:
                policy = resolve_classifications(db, policy)
                prepare_policy(datasets.resolve_datasets(db, resolve_documents(db, policy)), security.match_key)
            except ValueError:
                raise HTTPException(422, 'Check the detection conditions and selected resources') from None
            for pattern in policy['custom_patterns']:
                pattern.pop('source_definition_id', None)
                pattern.pop('source_revision', None)
            item = body.model_dump(exclude={'revision', 'policy'}) | {'id': identifier or uid(), 'name': body.name.strip(),
                    'category': body.category.strip(), 'policy': policy, 'updated_at': now(),
                    'revision': existing.body['revision'] + 1 if existing else 1}
            if existing:
                existing.body = item
            else:
                db.add(Config(key=profile_prefix + item['id'], body=item))
            security.audit(db, user['username'], 'classification.profile.saved', item['id'])
            return item

    @app.post('/api/classification-library/profiles', status_code=201)
    def create_classification_profile(body: ClassificationProfileInput, user=Depends(admin)):
        return save_classification_profile(body, user)

    @app.put('/api/classification-library/profiles/{identifier}')
    def update_classification_profile(identifier: str, body: ClassificationProfileInput, user=Depends(admin)):
        return save_classification_profile(body, user, identifier)

    @app.post("/api/policies/test")
    def simulate(body: SimulationInput, user=Depends(analyst)):
        try:
            with factory() as db:
                policy = prepare_policy(datasets.resolve_datasets(db, resolve_documents(db, resolve_classifications(db, body.policy.model_dump()))), security.match_key)
                policy = idm_controls.configure_policy(db, datasets.hydrate_policy(db, hydrate_policy(db, policy)))
            event = body.model_dump(exclude={"policy"}) | {"file_size": len(body.text.encode())}
            return evaluate([policy], event, security.match_key, include_sample_spans=True, include_edm_diagnostics=True)
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.post('/api/classification/test-file')
    async def test_classification_file(file: UploadFile = File(...), policy: str = Form(...), channel: str = Form('managed_transfer'), context: str = Form('{}'), user=Depends(analyst)):
        try:
            data = await file.read(min(settings.max_upload_bytes, 16 * 1024 * 1024) + 1)
            filename = Path((file.filename or 'sample').replace('\\', '/')).name[:500]
        finally:
            await file.close()
        if not data or len(data) > min(settings.max_upload_bytes, 16 * 1024 * 1024):
            raise HTTPException(413, 'Test document is empty or exceeds the inspection limit')
        try:
            draft = PolicyInput.model_validate_json(policy)
            supplied_context = json.loads(context)
            if not isinstance(supplied_context, dict):
                raise ValueError('Invalid context')
            simulated = SimulationInput.model_validate(supplied_context | {'policy': draft.model_dump(), 'channel': channel, 'text': ''})
        except ValueError:
            raise HTTPException(422, 'Invalid simulation policy configuration') from None
        with factory() as db:
            ocr_state = effective_ocr_state(db)
            definitions = labeling.labels(db)
        metadata = {}
        try:
            text = await run_in_threadpool(extract, data, filename, metadata=metadata, ocr_enabled=ocr_state['enabled'])
            if not metadata:
                metadata = {'inspection_status': 'inspected', 'method': 'native', 'ocr_attempted': False}
        except Exception as error:
            text = ''
            metadata = {'inspection_status': 'failed', 'failures': [{'code': extraction_failure_code(error), 'source': {}}], 'coverage': {}}
        event = simulated.model_dump(exclude={'policy'}) | {'text': text, 'filename': filename, 'file_size': len(data), 'file_sha256': hashlib.sha256(data).hexdigest(), 'channel': channel, 'extraction': metadata or None,
                 '_inspection_failure_mode': ocr_state['inspection_failure_mode'], '_inspection_failure_max_risk': ocr_state['inspection_failure_max_risk']}
        if definitions:
            report = await run_in_threadpool(labeling.run_inspection, data, filename, definitions)
            event.update(classification_label_ids=[item['id'] for item in report['mapped_labels']], classification_level=report['highest_level'], classification_label_status=report['status'])
            event['_label_catalog_snapshot'] = sorted((item['id'], item['revision']) for item in definitions)
        try:
            with factory() as db:
                prepared = prepare_policy(datasets.resolve_datasets(db, resolve_documents(db, resolve_classifications(db, draft.model_dump()))), security.match_key)
                prepared = idm_controls.configure_policy(db, datasets.hydrate_policy(db, hydrate_policy(db, prepared)))
                result = evaluate([prepared], labeling.reconcile_snapshot(db, event), security.match_key, include_edm_diagnostics=True)
        except ValueError:
            raise HTTPException(422, 'Unable to prepare simulation policy; refresh the selected definitions') from None
        with transaction() as db:
            security.audit(db, user['username'], 'classification.file_simulated', 'status:'+str(metadata.get('inspection_status', 'inspected')))
        return result | {'simulation': True, 'retained': False, 'forwarded': False, 'extraction_summary': {key: metadata[key] for key in ('inspection_status', 'coverage', 'failures', 'engine', 'engine_version', 'ocr_attempted', 'method', 'file_type') if key in metadata}}

    @app.post("/api/policies", status_code=201)
    def add_policy(body: PolicyInput, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            try:
                prepared = prepare_policy(datasets.resolve_datasets(db, resolve_documents(db, resolve_classifications(db, body.model_dump()))), security.match_key)
                prepared["idm_controls_version"] = idm_controls.controls(db)["version"]
            except ValueError as exc:
                raise HTTPException(422, str(exc))
            if db.scalar(select(func.count()).select_from(Policy)) >= 100:
                raise HTTPException(409, "This deployment supports at most 100 policies")
            row = Policy(id=uid(), body=prepared, version=1, updated_at=now())
            db.add(row)
            db.add(PolicyRevision(policy_id=row.id, version=1, body=prepared))
            bump_policy_version(db)
            security.audit(db, user["username"], "policy.created", row.id)
            return policy_view(row)

    @app.put("/api/policies/{identifier}")
    def edit_policy(identifier: str, body: PolicyInput, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(Policy, identifier, with_for_update=True)
            if not row:
                raise HTTPException(404, "Policy not found")
            try:
                row.body = prepare_policy(datasets.resolve_datasets(db, resolve_documents(db, resolve_classifications(db, body.model_dump()))), security.match_key, row.body)
                row.body = row.body | {"idm_controls_version": idm_controls.controls(db)["version"]}
            except ValueError as exc:
                raise HTTPException(422, str(exc))
            row.version += 1
            row.updated_at = now()
            db.add(PolicyRevision(policy_id=row.id, version=row.version, body=row.body))
            bump_policy_version(db)
            security.audit(db, user["username"], "policy.updated", row.id + ":v" + str(row.version))
            return policy_view(row)

    @app.get("/api/policies/{identifier}/history")
    def history(identifier: str, user=Depends(require_user)):
        with factory() as db:
            items = [public_policy(x.body) | {"version": x.version, "created_at": x.created_at} for x in db.scalars(select(PolicyRevision).where(PolicyRevision.policy_id == identifier).order_by(PolicyRevision.version.desc()))]
            return {"items": items, "total": len(items)}

    @app.post("/api/policies/{identifier}/rollback")
    def rollback(identifier: str, body: dict, user=Depends(admin)):
        if not isinstance(body.get("version"), int):
            raise HTTPException(422, "Integer version required")
        with transaction() as db:
            db.get(Config, "policy_version", with_for_update=True)
            row = db.get(Policy, identifier, with_for_update=True)
            revision = db.scalar(select(PolicyRevision).where(PolicyRevision.policy_id == identifier, PolicyRevision.version == body["version"]))
            if not row or not revision:
                raise HTTPException(404, "Policy revision not found")
            restored = dict(revision.body)
            current = {item["id"]: item for group in managed_library(db)["categories"] for item in group["definitions"]}
            restored_patterns, unlinked = [], 0
            for pattern in restored.get("custom_patterns", []):
                pattern = dict(pattern)
                source = current.get(pattern.get("source_definition_id"))
                if pattern.get("source_definition_id") and (not source or pattern.get("source_revision") != source["source_revision"]):
                    pattern.pop("source_definition_id", None)
                    pattern.pop("source_revision", None)
                    unlinked += 1
                restored_patterns.append(pattern)
            restored["custom_patterns"] = restored_patterns
            restored = datasets.resolve_datasets(db, resolve_documents(db, restored))
            restored["protected_document_versions"] = {i: db.get(ProtectedDocument, i).version for i in restored.get("protected_document_ids", [])}
            restored["idm_controls_version"] = idm_controls.controls(db)["version"]
            row.body = restored
            row.version += 1
            row.updated_at = now()
            db.add(PolicyRevision(policy_id=identifier, version=row.version, body=row.body))
            bump_policy_version(db)
            security.audit(db, user["username"], "policy.rollback", identifier + ":v" + str(body["version"]))
            if unlinked:
                security.audit(db, user["username"], "policy.classification_unlinked_on_rollback", identifier + ":count" + str(unlinked))
            return policy_view(row)

    @app.get("/api/endpoints")
    def endpoints(user=Depends(require_user)):
        with factory() as db:
            items = [endpoint_view(e) for e in db.scalars(select(Endpoint))]
            return {"items": items, "total": len(items)}

    @app.post("/api/endpoints/enrollment")
    def enroll_token(body: EnrollmentInput, user=Depends(admin)):
        token = secrets.token_urlsafe(32)
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=body.expires_minutes)).isoformat()
        with transaction() as db:
            db.add(Enrollment(token_hash=hash_token(token), expires_at=expiry))
            security.audit(db, user["username"], "endpoint.enrollment_issued", "expires:" + expiry)
        return {"token": token, "expires_at": expiry, "command_hint": "python -m azee_agent enroll --help (enter this single-use token locally; do not share it)"}

    @app.get("/api/endpoints/installer")
    def installer_available(user=Depends(admin)):
        package = ocr_package(settings.windows_agent_ocr_path, settings.windows_agent_ocr_sha256)
        try:
            origin = server_origin(settings.agent_server_url) if settings.agent_server_url else ""
            has_ca = bool(configured_ca(settings, origin)) if origin else False
        except ValueError:
            has_ca = False
        service = service_package(settings.windows_agent_service_path, settings.windows_agent_service_sha256)
        return {"available": template_path(settings.windows_agent_path) is not None, "platform": "windows-x64", "version": "0.1.0", "server_url": settings.agent_server_url, "connection_scope": "remote" if settings.agent_server_url and not is_loopback_origin(settings.agent_server_url) else "local", "ca_included": has_ca, "ocr_available": package is not None, "ocr_package_bytes": package.size if package else 0, "service_available": service is not None and setup_assets() is not None}

    @app.post("/api/endpoints/installer")
    def installer_download(body: InstallerInput, request: Request, user=Depends(admin)):
        path = template_path(settings.windows_agent_path)
        if path is None:
            raise HTTPException(503, "Windows agent package has not been built on this server")
        package = ocr_package(settings.windows_agent_ocr_path, settings.windows_agent_ocr_sha256) if body.include_ocr else None
        if body.include_ocr and package is None:
            raise HTTPException(503, "The included Windows OCR runtime is unavailable or invalid; ask the administrator to provision the reviewed offline OCR package")
        service = service_package(settings.windows_agent_service_path, settings.windows_agent_service_sha256) if body.include_ocr else None
        install_scripts = setup_assets() if body.include_ocr else None
        if body.include_ocr and (service is None or install_scripts is None):
            raise HTTPException(503, "The Windows device-policy service or one-time setup package is unavailable or invalid; ask the administrator to build the reviewed agent package")
        try:
            requested_origin = body.server_url or settings.agent_server_url
            if body.target == "remote" and not requested_origin:
                raise ValueError("Configure a reachable HTTPS agent server URL for another computer")
            origin = server_origin(requested_origin or str(request.base_url))
            if body.target == "remote" and (is_loopback_origin(origin) or urlsplit(origin).scheme != "https"):
                raise ValueError("Another computer requires a reachable non-loopback HTTPS server URL; localhost points to that computer")
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        try:
            ca_certificate = configured_ca(settings, origin)
        except ValueError as exc:
            raise HTTPException(503, str(exc))
        with transaction() as db:
            enrollment = db.get(Enrollment, hash_token(body.token))
            if not enrollment or enrollment.used or enrollment.expires_at < now():
                raise HTTPException(409, "Enrollment token expired, invalid or already used; generate a new token")
            payload = trailer(body.token, origin, enrollment.expires_at, body.name.strip() or "Authorized endpoint", ca_certificate, service.sha256 if service else "")
            security.audit(db, user["username"], "endpoint.installer_download_issued", ("windows-x64+ocr;expires:" if body.include_ocr else "windows-x64;expires:") + enrollment.expires_at)
        # Downloads do not consume enrollment. The atomic /agent/enroll operation does.
        if body.include_ocr:
            return BundleDownloadResponse(stream_ocr_bundle(path, payload, package, service, install_scripts), media_type="application/zip", headers={"Content-Disposition": 'attachment; filename="Azee-DLP-Windows-Agent-OCR.zip"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
        return StreamingResponse(stream_bundle(path, payload), media_type="application/vnd.microsoft.portable-executable", headers={"Content-Disposition": 'attachment; filename="Azee-DLP-Connect.exe"', "Content-Length": str(path.stat().st_size + len(payload)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.post("/api/agent/enroll")
    def enroll(body: EnrollInput):
        with transaction() as db:
            result = db.execute(update(Enrollment).where(Enrollment.token_hash == hash_token(body.token), Enrollment.used.is_(False), Enrollment.expires_at >= now()).values(used=True))
            if result.rowcount != 1:
                raise HTTPException(401, "Enrollment token expired, invalid or already used")
            token = secrets.token_urlsafe(40)
            row = Endpoint(id=uid(), token_hash=hash_token(token), name=body.name, platform=body.platform, username=body.username, agent_version=body.agent_version, capabilities=body.capabilities)
            db.add(row)
            security.audit(db, "enrollment", "endpoint.enrolled", row.id)
            return {"endpoint_id": row.id, "token": token, "policy_version": policy_version(db)}

    @app.post("/api/endpoints/{identifier}/revoke")
    def revoke(identifier: str, user=Depends(admin)):
        with transaction() as db:
            row = db.get(Endpoint, identifier)
            if not row:
                raise HTTPException(404, "Endpoint not found")
            row.revoked = True
            security.audit(db, user["username"], "endpoint.revoked", identifier)
        return {"ok": True}

    @app.post("/api/agent/heartbeat")
    def heartbeat(body: HeartbeatInput, identifier=Depends(require_endpoint)):
        with transaction() as db:
            endpoint = db.get(Endpoint, identifier)
            if endpoint.revoked:
                raise HTTPException(401, "Endpoint revoked")
            endpoint.last_seen, endpoint.policy_version = now(), body.policy_version
            endpoint.capabilities = body.capabilities
            return {"server_time": now(), "policy_version": policy_version(db)}

    @app.get("/api/agent/policies")
    def agent_policies(identifier=Depends(require_endpoint)):
        with factory() as db:
            return {"version": policy_version(db), "policies": [policy_view(x) for x in db.scalars(select(Policy))], "detectors": DETECTORS, "evaluation": "Server-authoritative; exact-value keys never leave the server"}

    @app.post("/api/agent/evaluate")
    def agent_evaluate(body: EventInput, identifier=Depends(require_endpoint)):
        with factory() as db:
            row = db.get(Config, "ocr_settings")
            failure = row.body if row else {}
            event = body.model_dump(mode="json")
            active_policies = policies(db)
            decision = evaluate(active_policies, event | {"endpoint_id": identifier,
                "_inspection_failure_mode": failure.get("inspection_failure_mode", "closed"),
                "_inspection_failure_max_risk": failure.get("inspection_failure_max_risk", 25)}, security.match_key)
            if body.channel == "managed_transfer":
                receipt = security.encrypt(decision, edm_receipt_context(identifier, event))
                if len(receipt) <= 1024 * 1024:
                    return decision | {"decision_receipt": receipt}
            return decision

    @app.post("/api/agent/events")
    def agent_event(body: EventInput, identifier=Depends(require_endpoint)):
        with transaction() as db:
            endpoint = db.get(Endpoint, identifier)
            if endpoint.revoked:
                raise HTTPException(401, "Endpoint revoked")
            event = body.model_dump(mode="json")
            decision = None
            if body.decision_receipt is not None:
                try:
                    decision = security.decrypt(body.decision_receipt, edm_receipt_context(identifier, event))
                except (ValueError, TypeError, InvalidTag):
                    raise HTTPException(422, "Invalid transfer decision receipt") from None
            return store_event(db, security, endpoint, event, enforced_decision=decision)

    def incident_query(db, search, severity, status, channel="", classification=""):
        query = select(Incident).order_by(Incident.created_at.desc())
        if severity:
            query = query.where(Incident.severity == severity)
        if status:
            query = query.where(Incident.status == status)
        rows = list(db.scalars(query))
        if channel:
            rows = [r for r in rows if r.body.get("channel") == channel]
        if classification:
            needle_c = classification.casefold()
            rows = [r for r in rows if any(needle_c in str(f.get("category", "")).casefold() for f in r.body.get("findings", []))]
        if search:
            needle = search.casefold()
            rows = [r for r in rows if needle in r.id.casefold() or any(needle in str(r.body.get(k, "")).casefold() for k in ("title", "username", "file_name", "endpoint_name", "policy_name", "destination"))]
        return rows

    @app.get("/api/incidents")
    def incidents(search: str = "", severity: str = "", status: str = "", channel: str = "", classification: str = "", limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=Depends(require_user)):
        with factory() as db:
            return pagination([incident_view(x) for x in incident_query(db, search, severity, status, channel, classification)], limit, offset)

    @app.get("/api/incidents/{identifier}")
    def incident_detail(identifier: str, user=Depends(require_user)):
        with transaction() as db:
            row = db.get(Incident, identifier)
            if not row:
                raise HTTPException(404, "Incident not found")
            events = []
            for e in db.scalars(select(Event).where(Event.incident_id == identifier).order_by(Event.created_at)):
                if user["role"] == "viewer" or "encrypted_details" not in e.body:
                    view = {k: e.body.get(k) for k in ("channel", "enforcement", "occurred_at", "received_at", "attribution", "edm_enforcement")}
                else:
                    try:
                        view = security.decrypt(e.body["encrypted_details"], "event:" + e.id)
                    except Exception:
                        raise HTTPException(409, "Event evidence integrity verification failed")
                events.append(view | {"id": e.id, "created_at": e.created_at})
            if user["role"] != "viewer":
                security.audit(db, user["username"], "incident.evidence_read", identifier)
            evidence = [{"id": e.id, "kind": e.kind, "sha256": e.sha256, "created_at": e.created_at, "size_bytes": e.size_bytes} for e in db.scalars(select(Evidence).where(Evidence.incident_id == identifier))] if user["role"] != "viewer" else []
            summary = f"{row.event_count} event(s) matched {row.body['policy_name']} on {row.body['endpoint_name']}. Policy decision: {row.body['action']}. Risk {row.body['risk_score']}/100. Inspect event enforcement and attribution before concluding a transfer was blocked. This is a deterministic summary, not an AI finding."
            return incident_view(row) | {"events": events, "evidence": evidence, "summary": summary}

    @app.patch("/api/incidents/{identifier}")
    def incident_update(identifier: str, body: IncidentUpdate, user=Depends(analyst)):
        with transaction() as db:
            row = db.get(Incident, identifier)
            if not row:
                raise HTTPException(404, "Incident not found")
            row.status, row.updated_at = body.status, now()
            row.body = row.body | {"note": body.note}
            security.audit(db, user["username"], "incident.status:" + body.status, identifier)
            return incident_view(row)

    @app.get("/api/evidence/{identifier}")
    def evidence(identifier: str, user=Depends(analyst)):
        with transaction() as db:
            row = db.get(Evidence, identifier)
            if not row:
                raise HTTPException(404, "Evidence not found")
            try:
                payload = security.decrypt(row.ciphertext, row.id + ":" + row.kind)
                if hashlib.sha256(canonical(payload)).hexdigest() != row.sha256:
                    raise ValueError("Digest mismatch")
            except Exception:
                raise HTTPException(409, "Evidence integrity verification failed")
            security.audit(db, user["username"], "evidence.read", identifier)
            return {"id": row.id, "kind": row.kind, "sha256": row.sha256, "verified": True, "data": payload}

    @app.get("/api/overview")
    def get_overview(user=Depends(require_user)):
        with factory() as db:
            return overview(db, list(db.scalars(select(Endpoint))))

    @app.get("/api/analytics")
    def analytics(user=Depends(require_user)):
        with factory() as db:
            rows = list(db.scalars(select(Incident)))
            result = overview(db, list(db.scalars(select(Endpoint))))
            for field, key in (("channels", "channel"), ("top_users", "username")):
                result[field] = [{"name": n, "count": c} for n, c in Counter(r.body.get(key, "unknown") for r in rows).most_common(10)]
            result["risk_distribution"] = [{"name": n, "count": sum(r.severity == n for r in rows)} for n in ("low", "medium", "high", "critical")]
            result["policy_effectiveness"] = [{"name": n, "count": sum(r.body["policy_name"] == n for r in rows), "blocked": sum(r.body["policy_name"] == n and r.body["action"] == "block" for r in rows), "false_positives": sum(r.body["policy_name"] == n and r.status == "false_positive" for r in rows)} for n in {r.body["policy_name"] for r in rows}]
            result["policy_effectiveness_note"] = "blocked is the policy block decision count, not verified OS prevention"
            return result

    @app.get("/api/discovery")
    def discovery(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=Depends(require_user)):
        with factory() as db:
            rows = list(db.scalars(select(Discovery).order_by(Discovery.last_seen.desc())))
            return pagination([r.body | {"id": r.id, "endpoint_id": r.endpoint_id, "path": r.path, "last_seen": r.last_seen} for r in rows], limit, offset)

    @app.get("/api/capabilities")
    def capabilities(user=Depends(require_user)):
        return {"items": CAPABILITIES}

    def runtime_ocr_state():
        try:
            from azee_ocr import availability
            return availability()
        except ImportError:
            return {"enabled": False, "configured": False, "status": "unavailable"}

    def effective_ocr_state(db, runtime=None):
        state = runtime if runtime is not None else runtime_ocr_state()
        row = db.get(Config, "ocr_settings")
        enabled = row.body["enabled"] if row else bool(state["enabled"])
        return {"enabled": enabled, "configured": bool(state["configured"]),
                "status": (("configured" if state["configured"] and state["enabled"] else "unavailable")
                           if enabled else "disabled" if row else state["status"]),
                "engine": "EasyOCR", "formats": ["PNG", "JPEG", "BMP", "WebP", "TIFF", "GIF", "PDF", "DOCX", "PPTX"],
                "inspection_failure_mode": row.body.get("inspection_failure_mode", "closed") if row else "closed",
                "inspection_failure_max_risk": row.body.get("inspection_failure_max_risk", 25) if row else 25}

    @app.get("/api/ocr/status")
    def ocr_status(user=Depends(require_user)):
        with factory() as db:
            return effective_ocr_state(db)

    @app.put("/api/ocr/settings")
    def update_ocr_settings(body: OCRSettings, user=Depends(admin)):
        runtime = runtime_ocr_state()
        if body.enabled and not (runtime["configured"] and runtime["enabled"]):
            raise HTTPException(409, "Enable and provision the OCR runtime locally first")
        with transaction() as db:
            previous = effective_ocr_state(db, runtime)["enabled"]
            security.audit(db, user["username"], "ocr.inspection_failure_settings.updated", body.inspection_failure_mode + ":" + str(body.inspection_failure_max_risk))
            row = db.get(Config, "ocr_settings", with_for_update=True)
            if row:
                row.body = body.model_dump()
            else:
                db.add(Config(key="ocr_settings", body=body.model_dump()))
            if previous != body.enabled:
                security.audit(db, user["username"], "ocr.settings.updated", "server-image-ocr:" + ("enabled" if body.enabled else "disabled"))
            db.flush()
            return effective_ocr_state(db, runtime)

    @app.get("/api/notifications")
    def notifications(since: str = "", user=Depends(require_user)):
        with factory() as db:
            query = select(Incident).where(Incident.created_at > since).order_by(Incident.created_at.desc()).limit(20)
            return {"items": [incident_view(r) for r in db.scalars(query)], "server_time": now()}

    @app.get("/api/reports/incidents.csv")
    def report(user=Depends(require_user)):
        def cell(value):
            value = str(value)
            return "'" + value if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else value
        with factory() as db:
            rows = db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(10000))
            output = io.StringIO()
            writer = csv.writer(output)
            columns = ["id", "created_at", "severity", "status", "username", "endpoint_name", "policy_name", "action", "risk_score", "file_name", "is_demo"]
            writer.writerow(columns)
            for row in rows:
                view = incident_view(row)
                writer.writerow([cell(view.get(k, "")) for k in columns])
        return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="azee-incidents.csv"'})

    @app.get("/api/settings")
    def get_settings(user=Depends(require_user)):
        with factory() as db:
            return db.get(Config, "settings").body | {"ai_enabled": False, "environment": settings.environment, "auth_mode": "local + OIDC bearer" if settings.oidc_issuer else "local", "database": engine.dialect.name}

    @app.put("/api/settings")
    def put_settings(body: SettingsInput, user=Depends(admin)):
        with transaction() as db:
            db.get(Config, "settings").body = body.model_dump()
            security.audit(db, user["username"], "settings.updated", "retention-and-evidence")
        return body.model_dump()

    @app.get("/api/audit")
    def audit_rows(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=Depends(admin)):
        with factory() as db:
            total = db.scalar(select(func.count()).select_from(Audit))
            rows = db.scalars(select(Audit).order_by(Audit.id.desc()).limit(limit).offset(offset))
            return {"items": [{k: getattr(x, k) for k in ("id", "created_at", "actor", "action", "resource", "hash")} for x in rows], "total": total}

    @app.get("/api/audit/verify")
    def audit_verify(user=Depends(admin)):
        with factory() as db:
            return security.verify(db.scalars(select(Audit).order_by(Audit.id)))

    @app.post("/api/retention")
    def retention(body: dict, user=Depends(admin)):
        if not isinstance(body.get("dry_run"), bool):
            raise HTTPException(422, "Explicit dry_run boolean is required")
        with transaction() as db:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=db.get(Config, "settings").body["retention_days"])).isoformat()
            # Keep open investigations and all audit records. Resolved incidents only.
            ids = list(db.scalars(select(Incident.id).where(Incident.updated_at < cutoff, Incident.status.in_(["resolved", "false_positive"]))))
            counts = {"incidents": len(ids), "evidence": db.scalar(select(func.count()).select_from(Evidence).where(Evidence.incident_id.in_(ids))), "events": db.scalar(select(func.count()).select_from(Event).where(Event.incident_id.in_(ids)))}
            expired_uploads = UploadObject.expires_at < now()
            old_observations = (Event.incident_id.is_(None)) & (Event.created_at < cutoff)
            counts["uploads"] = db.scalar(select(func.count()).select_from(UploadObject).where(expired_uploads))
            counts["unmatched_events"] = db.scalar(select(func.count()).select_from(Event).where(old_observations))
            counts["discovery"] = db.scalar(select(func.count()).select_from(Discovery).where(Discovery.last_seen < cutoff))
            if not body["dry_run"]:
                db.execute(delete(Evidence).where(Evidence.incident_id.in_(ids)))
                db.execute(delete(Event).where(Event.incident_id.in_(ids)))
                db.execute(delete(Delivery).where(Delivery.incident_id.in_(ids)))
                db.execute(delete(Incident).where(Incident.id.in_(ids)))
                db.execute(delete(UploadObject).where(expired_uploads))
                db.execute(delete(Event).where(old_observations))
                db.execute(delete(Discovery).where(Discovery.last_seen < cutoff))
                db.execute(delete(Session).where(Session.expires_at < now()))
                security.audit(db, user["username"], "retention.applied", json.dumps(counts, sort_keys=True))
            return {"dry_run": body["dry_run"], "cutoff": cutoff, "counts": counts, "audit_preserved": True, "open_investigations_preserved": True}

    def integration_view(row):
        return {"id": row.id, "name": row.name, "kind": "webhook", "url": row.url, "enabled": row.enabled, "last_status": row.last_status}

    @app.get("/api/integrations")
    def integrations(user=Depends(require_user)):
        with factory() as db:
            items = [integration_view(i) for i in db.scalars(select(Integration))]
            return {"items": items, "total": len(items)}

    @app.post("/api/integrations", status_code=201)
    def add_integration(body: IntegrationInput, user=Depends(admin)):
        try:
            validate_webhook(body.url)
        except (ValueError, OSError):
            raise HTTPException(422, "Use a public HTTPS webhook on port 443")
        if body.secret is None:
            raise HTTPException(422, "Webhook signing secret is required")
        with transaction() as db:
            row = Integration(id=uid(), name=body.name, url=body.url, enabled=body.enabled)
            row.encrypted_secret = security.encrypt({"secret": body.secret}, "integration:" + row.id)
            db.add(row)
            security.audit(db, user["username"], "integration.created", row.id)
            return integration_view(row)

    @app.patch("/api/integrations/{identifier}")
    def edit_integration(identifier: str, body: IntegrationInput, user=Depends(admin)):
        try:
            validate_webhook(body.url)
        except (ValueError, OSError):
            raise HTTPException(422, "Use a public HTTPS webhook on port 443")
        with transaction() as db:
            row = db.get(Integration, identifier)
            if not row:
                raise HTTPException(404, "Integration not found")
            row.name, row.url, row.enabled = body.name, body.url, body.enabled
            if body.secret:
                row.encrypted_secret = security.encrypt({"secret": body.secret}, "integration:" + row.id)
            security.audit(db, user["username"], "integration.updated", identifier)
            return integration_view(row)

    @app.get("/api/integrations/deliveries")
    def deliveries(user=Depends(admin)):
        with factory() as db:
            items = [{k: getattr(x, k) for k in ("id", "integration_id", "incident_id", "status", "attempts", "created_at", "last_error")} for x in db.scalars(select(Delivery).order_by(Delivery.created_at.desc()).limit(100))]
            return {"items": items, "total": len(items)}

    async def upload_decision(file, destination, user, enforce, retain=False, acknowledge_warning=False):
        data = await file.read(settings.max_upload_bytes + 1)
        await file.close()
        if len(data) > settings.max_upload_bytes:
            raise HTTPException(413, "Upload exceeds 5 MiB inspection budget; denied")
        name = Path((file.filename or "upload").replace("\\", "/")).name[:500]
        extraction = {}
        with factory() as db:
            ocr_state = effective_ocr_state(db)
        try:
            text = await run_in_threadpool(extract, data, name, metadata=extraction, ocr_enabled=ocr_state["enabled"])
        except Exception as error:
            text = ""
            extraction = {"method": "mixed", "engine": "EasyOCR", "inspection_status": "failed", "file_type": "unknown", "coverage": {}, "segments": [], "failures": [{"code": extraction_failure_code(error), "source": {}}]}
        event = EventInput(client_event_id=uid(), channel="upload_gateway", operation="upload" if enforce else "inspect", filename=name, file_sha256=hashlib.sha256(data).hexdigest(), file_size=len(data), text=text, destination=destination, username=user["username"], application="Azee managed gateway").model_dump(mode="json")
        event["extraction"] = extraction or None
        with factory() as label_db:
            label_definitions = labeling.labels(label_db)
        if label_definitions:
            label_report = await run_in_threadpool(labeling.run_inspection, data, name, label_definitions)
            event['classification_label_ids'] = [label['id'] for label in label_report['mapped_labels']]
            event['classification_level'] = label_report['highest_level']
            event['classification_label_status'] = label_report['status']
            event['_label_catalog_snapshot'] = sorted((item['id'], item['revision']) for item in label_definitions)
        event["_inspection_failure_mode"] = ocr_state["inspection_failure_mode"]
        event["_inspection_failure_max_risk"] = ocr_state["inspection_failure_max_risk"]
        with transaction() as db:
            endpoint = db.get(Endpoint, "managed-gateway")
            if not endpoint:
                endpoint = Endpoint(id="managed-gateway", name="Managed upload gateway", platform="server", username=user["username"], agent_version="0.1.0", token_hash=hash_token(secrets.token_urlsafe(40)), capabilities=["managed_upload"], is_demo=False)
                db.add(endpoint)
            event["endpoint_id"] = endpoint.id
            since = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
            repeated = db.scalar(select(func.count()).select_from(Event).where(Event.endpoint_id == endpoint.id, Event.created_at >= since))
            event = labeling.reconcile_snapshot(db, event)
            decision = evaluate(policies(db), event, security.match_key, repeated=repeated)
            incomplete_override = (not decision["inspection_complete"] and decision["action"] == "warn"
                                   and acknowledge_warning)
            deny = enforce and decision["action"] in ("block", "warn") and not incomplete_override
            event["enforcement"] = "blocked" if deny else "warned" if enforce and incomplete_override else "allowed" if enforce else "observed"
            if enforce and incomplete_override:
                security.audit(db, user["username"], "gateway.incomplete_inspection.acknowledged", event["file_sha256"])
            result = store_event(db, security, endpoint, event, actor=user["username"], enforced_decision=decision)
            if enforce and not deny and retain:
                if not db.get(Config, "settings").body["evidence_enabled"]:
                    raise HTTPException(409, "Retention is disabled; inspect without retaining content")
                # Retention sink only, never forwards data to destination supplied by a caller.
                object_id = uid()
                expires_at = (datetime.now(timezone.utc) + timedelta(days=db.get(Config, "settings").body["retention_days"])).isoformat()
                db.add(UploadObject(id=object_id, filename=name, sha256=event["file_sha256"], ciphertext=security.encrypt({"content_base64": base64.b64encode(data).decode()}, "upload:" + object_id), expires_at=expires_at))
                security.audit(db, user["username"], "gateway.accepted", object_id)
                result["object_id"] = object_id
            result.update(inspection_complete=decision["inspection_complete"], forwarded=False, retained="object_id" in result, enforcement=event["enforcement"])
        return JSONResponse(result, status_code=403 if deny else 200)

    @app.post("/api/gateway/inspect")
    async def inspect_upload(file: UploadFile = File(...), destination: str = Form(""), user=Depends(analyst)):
        return await upload_decision(file, destination, user, False)

    @app.post("/api/gateway/upload")
    async def enforce_upload(file: UploadFile = File(...), destination: str = Form(""), retain: bool = Form(False), acknowledge_warning: bool = Form(False), user=Depends(analyst)):
        return await upload_decision(file, destination, user, True, retain, acknowledge_warning)

    @app.get('/api/gateway/targets')
    def managed_upload_targets(user=Depends(analyst)):
        return {'targets': sorted(settings.managed_upload_targets)}

    @app.post('/api/gateway/forward/{target}')
    async def forward_upload(target: str, file: UploadFile = File(...), user=Depends(analyst)):
        from . import upload_forwarder
        url = settings.managed_upload_targets.get(target)
        if not url:
            raise HTTPException(404, 'Managed upload target is not configured')
        data = await file.read(settings.max_upload_bytes + 1)
        name = Path((file.filename or 'upload').replace('\\', '/')).name[:500]
        await file.close()
        if len(data) > settings.max_upload_bytes:
            raise HTTPException(413, 'Upload exceeds inspection budget')
        # Inspect and forward the same immutable snapshot. No warnings or incomplete overrides.
        result = await upload_decision(UploadFile(filename=name, file=io.BytesIO(data)), url, user, True)
        body = json.loads(result.body)
        if result.status_code != 200:
            return result
        if body.get('inspection_complete') is not True or body.get('action') not in {'allow', 'audit'}:
            return JSONResponse(body | {'forwarded': False}, status_code=403)
        try:
            status = await run_in_threadpool(upload_forwarder.forward, url, data, name)
        except Exception:
            with transaction() as db:
                security.audit(db, user['username'], 'gateway.forward.unconfirmed', target)
            # A timeout can happen after upstream acceptance. Do not automatically retry.
            return JSONResponse({'detail': 'Upstream delivery unconfirmed; check destination before retrying',
                                 'forwarded': None, 'event_id': body.get('event_id')}, status_code=502)
        with transaction() as db:
            security.audit(db, user['username'], 'gateway.forward.acknowledged', target)
        return body | {'forwarded': True, 'upstream_status': status, 'target': target}

    @app.get("/api/uploads/{identifier}")
    def read_upload(identifier: str, user=Depends(analyst)):
        from urllib.parse import quote
        with transaction() as db:
            row = db.get(UploadObject, identifier)
            if not row or row.expires_at < now():
                raise HTTPException(404, "Retained upload not found or expired")
            try:
                payload = security.decrypt(row.ciphertext, "upload:" + row.id)
                data = base64.b64decode(payload["content_base64"], validate=True)
                if hashlib.sha256(data).hexdigest() != row.sha256:
                    raise ValueError("Digest mismatch")
            except Exception:
                raise HTTPException(409, "Upload integrity verification failed")
            security.audit(db, user["username"], "upload.read", identifier)
            return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": "attachment; filename*=UTF-8''" + quote(row.filename, safe="")})

    @app.post("/api/demo/seed")
    def demo(user=Depends(admin)):
        if settings.environment != "development":
            raise HTTPException(403, "Demonstration scenarios are disabled in production")
        with transaction() as db:
            endpoint = db.get(Endpoint, "demo-endpoint")
            if not endpoint:
                endpoint = Endpoint(id="demo-endpoint", token_hash=hash_token(secrets.token_urlsafe(32)), name="DEMO · Research laptop", platform="Synthetic scenario", username="demo.analyst", agent_version="synthetic", capabilities=["demonstration_only"], is_demo=True)
                db.add(endpoint)
                db.flush()
            examples = [
                ("finance-export.csv", "managed_transfer", "4111 1111 1111 1111", "https://unapproved.example/upload", "blocked"),
                ("deployment.env", "managed_transfer", "api_key=abcdefghijklmnopqrstuv123456", "removable://demo-usb", "blocked"),
                ("patient-notes.txt", "discovery", "Patient ID 2385 diagnosis confidential", "", "observed"),
                ("customer-directory.csv", "file_watch", "person@example.test\n123-45-6789", "", "observed"),
                ("strategy.txt", "discovery", "Confidential internal use only research plans", "", "observed"),
                ("analysis.py", "file_watch", "import math\ndef confidential_research(): pass", "", "observed"),
            ]
            results = []
            for i, (filename, channel, text, destination, enforcement) in enumerate(examples):
                event = EventInput(client_event_id="demo-scenario-v1-" + str(i), filename=filename, file_path="DEMO/" + filename, channel=channel, operation="synthetic_example", text=text, file_size=len(text), file_sha256=hashlib.sha256(text.encode()).hexdigest(), destination=destination, username="demo.analyst", enforcement=enforcement, is_demo=True).model_dump(mode="json")
                results.append(store_event(db, security, endpoint, event))
            security.audit(db, user["username"], "demo.seeded", "explicitly-labelled-synthetic-data")
            return {"ok": True, "is_demo": True, "created": sum(not x["duplicate"] for x in results)}

    frontend = Path(settings.frontend_dir).resolve()
    if (frontend / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=frontend / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend_page(path: str):
        if path.startswith("api/") or path == "api":
            raise HTTPException(404, "Unknown API route")
        if (frontend / "index.html").exists():
            return FileResponse(frontend / "index.html")
        return JSONResponse({"product": "Azee-DLP", "status": "API ready; build frontend to load dashboard", "docs": "/docs"})

    return app
