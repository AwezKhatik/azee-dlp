from contextlib import contextmanager
import json
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from azee.db import database, ProtectedDocument, ProtectedDocumentRevision, Policy, PolicyRevision, Event, Audit, Evidence
from azee.security import Security
from azee.idm_controls import ControlsUpdate, save_controls, controls, configure_policy, retention, register

TEXT = ("This standard public disclaimer describes ordinary administrative correspondence and routine office arrangements. "
        "Please consult reception for opening hours visitor access directions and published contact information. ")


@pytest.fixture
def setup(tmp_path):
    _, factory = database("sqlite:///"+str(tmp_path / "idm.db"))
    security = Security("synthetic-controls-secret")
    return factory, security


def test_versioned_private_exclusions_and_policy_propagation(setup):
    factory, security = setup
    with factory() as db, db.begin():
        db.add(Policy(id="p", version=1, body={"protected_document_ids": ["d"]}))
    with factory() as db, db.begin():
        result = save_controls(db, security, "admin", ControlsUpdate(version=0, exclusions=[{"name": "Public disclaimer", "text": TEXT}]))
        assert result["version"] == 1
        assert "fingerprints" not in json.dumps(result)
        assert TEXT not in json.dumps(controls(db))
        assert configure_policy(db, {})["_idm_controls"]["version"] == 1
        assert db.get(Policy, "p").version == 2
        assert db.scalar(select(PolicyRevision)).body["idm_controls_version"] == 1
        with pytest.raises(HTTPException) as error:
            save_controls(db, security, "admin", ControlsUpdate(version=0))
        assert error.value.status_code == 409
    with factory() as db, db.begin():
        result = save_controls(db, security, "admin", ControlsUpdate(version=1, retain_names=["Public disclaimer"]))
        assert result["exclusions"][0]["name"] == "Public disclaimer"
        assert security.verify(list(db.scalars(select(Audit).order_by(Audit.id))))["valid"]


def test_retention_preserves_current_policy_and_event_history(setup):
    factory, _ = setup
    with factory() as db, db.begin():
        db.add(ProtectedDocument(id="d", name="Reference", classification="Corporate", version=6))
        for version in range(1, 7):
            db.add(ProtectedDocumentRevision(document_id="d", version=version, body={"private": True}))
        db.add(PolicyRevision(policy_id="p", version=1, body={"protected_document_versions": {"d": 1}}))
        db.add(Event(endpoint_id="e", client_event_id="c", body={"findings": [{"detector": "idm", "document_id": "d", "document_version": 2}]}))
    with factory() as db, db.begin():
        result = retention(db, 1)
        assert [r["version"] for r in result["revisions"]] == [5, 4, 3]
        assert len(list(db.scalars(select(ProtectedDocumentRevision)))) == 6
        retention(db, 1, True)
    with factory() as db, db.begin():
        assert {r.version for r in db.scalars(select(ProtectedDocumentRevision))} == {1, 2, 6}
        db.add(Evidence(incident_id="i", kind="event", sha256="0"*64, ciphertext="opaque"))
    with factory() as db:
        assert retention(db, 1)["opaque_evidence_preserved"]


def test_routes_rbac_and_stale_update(setup):
    factory, security = setup
    @contextmanager
    def transaction():
        with factory() as db, db.begin():
            yield db
    def admin():
        raise HTTPException(403, "Administrator required")
    def analyst():
        return {"username": "analyst"}
    app = FastAPI()
    register(app, factory, transaction, security, admin, analyst)
    with TestClient(app) as client:
        assert client.get("/api/idm-controls").status_code == 200
        assert client.put("/api/idm-controls", json={"version": 0}).status_code == 403
        assert client.post("/api/idm-controls/retention", json={}).status_code == 403
        app.dependency_overrides[admin] = lambda: {"username": "admin"}
        assert client.put("/api/idm-controls", json={"version": 0}).status_code == 200
        assert client.put("/api/idm-controls", json={"version": 0}).status_code == 409

def test_saved_policy_keeps_server_controls_version_after_edits(tmp_path):
    from azee.config import Settings
    from azee.main import create_app
    app=create_app(Settings(database_url='sqlite:///'+str(tmp_path/'saved.db'),state_dir=str(tmp_path/'state'),secret_key='synthetic-policy-control-version-'*3,admin_password='synthetic-policy-password-only',frontend_dir=str(tmp_path/'missing')))
    try:
        with TestClient(app) as client:
            token=client.post('/api/auth/login',json={'username':'admin','password':'synthetic-policy-password-only'}).json()['access_token']
            headers={'Authorization':'Bearer '+token}
            assert client.put('/api/idm-controls',headers=headers,json={'version':0,'exclusions':[]}).status_code==200
            body={'name':'Versioned controls','conditions':{'detectors':['email']},'idm_controls_version':999}
            created=client.post('/api/policies',headers=headers,json=body)
            assert created.status_code==201,created.text
            assert created.json()['idm_controls_version']==1
            identifier=created.json()['id']
            edited=client.put('/api/policies/'+identifier,headers=headers,json=body)
            assert edited.status_code==200 and edited.json()['idm_controls_version']==1
            history=client.get('/api/policies/'+identifier+'/history',headers=headers).json()['items']
            assert all(item['idm_controls_version']==1 for item in history)
    finally:app.state.engine.dispose()
