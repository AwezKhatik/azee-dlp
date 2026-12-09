from datetime import datetime, timezone
import uuid
from sqlalchemy import create_engine, event, String, Integer, Text, JSON, Boolean, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, mapped_column, sessionmaker


def now():
    return datetime.now(timezone.utc).isoformat()


def uid():
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id = mapped_column(String, primary_key=True, default=uid)
    username = mapped_column(String(120), unique=True, nullable=False)
    password_hash = mapped_column(Text, nullable=False)
    role = mapped_column(String(20), nullable=False)


class Session(Base):
    __tablename__ = "sessions"
    token_hash = mapped_column(String(64), primary_key=True)
    user_id = mapped_column(String, nullable=False, index=True)
    expires_at = mapped_column(String, nullable=False)


class Policy(Base):
    __tablename__ = "policies"
    id = mapped_column(String, primary_key=True, default=uid)
    body = mapped_column(JSON, nullable=False)
    version = mapped_column(Integer, nullable=False, default=1)
    updated_at = mapped_column(String, default=now)


class PolicyRevision(Base):
    __tablename__ = "policy_revisions"
    id = mapped_column(String, primary_key=True, default=uid)
    policy_id = mapped_column(String, index=True, nullable=False)
    version = mapped_column(Integer, nullable=False)
    body = mapped_column(JSON, nullable=False)
    created_at = mapped_column(String, default=now)
    __table_args__ = (UniqueConstraint("policy_id", "version"),)


class ProtectedDocument(Base):
    __tablename__ = "protected_documents"
    id = mapped_column(String, primary_key=True, default=uid)
    name = mapped_column(String(180), nullable=False)
    classification = mapped_column(String(120), nullable=False)
    owner = mapped_column(String(180), default="")
    enabled = mapped_column(Boolean, default=True, nullable=False)
    version = mapped_column(Integer, default=1, nullable=False)
    updated_at = mapped_column(String, default=now)


class ProtectedDocumentRevision(Base):
    __tablename__ = "protected_document_revisions"
    id = mapped_column(String, primary_key=True, default=uid)
    document_id = mapped_column(String, index=True, nullable=False)
    version = mapped_column(Integer, nullable=False)
    body = mapped_column(JSON, nullable=False)
    created_at = mapped_column(String, default=now)
    __table_args__ = (UniqueConstraint("document_id", "version"),)


class EDMDataset(Base):
    __tablename__ = "edm_datasets"
    id = mapped_column(String, primary_key=True, default=uid)
    name = mapped_column(String(180), nullable=False)
    classification = mapped_column(String(120), nullable=False)
    owner = mapped_column(String(180), default="")
    enabled = mapped_column(Boolean, default=True, nullable=False)
    version = mapped_column(Integer, default=1, nullable=False)
    updated_at = mapped_column(String, default=now)


class EDMDatasetRevision(Base):
    __tablename__ = "edm_dataset_revisions"
    id = mapped_column(String, primary_key=True, default=uid)
    dataset_id = mapped_column(String, index=True, nullable=False)
    version = mapped_column(Integer, nullable=False)
    body = mapped_column(JSON, nullable=False)
    created_at = mapped_column(String, default=now)
    __table_args__ = (UniqueConstraint("dataset_id", "version"),)


class Endpoint(Base):
    __tablename__ = "endpoints"
    id = mapped_column(String, primary_key=True, default=uid)
    token_hash = mapped_column(String(64), unique=True, nullable=False)
    name = mapped_column(String(180), nullable=False)
    platform = mapped_column(String(80))
    username = mapped_column(String(120))
    agent_version = mapped_column(String(80))
    capabilities = mapped_column(JSON, default=list)
    policy_version = mapped_column(Integer, default=0)
    last_seen = mapped_column(String, default=now, index=True)
    revoked = mapped_column(Boolean, default=False)
    is_demo = mapped_column(Boolean, default=False)


class Enrollment(Base):
    __tablename__ = "enrollments"
    token_hash = mapped_column(String(64), primary_key=True)
    expires_at = mapped_column(String, nullable=False)
    used = mapped_column(Boolean, default=False)


class Incident(Base):
    __tablename__ = "incidents"
    id = mapped_column(String, primary_key=True, default=uid)
    correlation_key = mapped_column(String(64), index=True)
    status = mapped_column(String(30), default="open", index=True)
    severity = mapped_column(String(20), index=True)
    created_at = mapped_column(String, default=now, index=True)
    updated_at = mapped_column(String, default=now)
    body = mapped_column(JSON, nullable=False)
    event_count = mapped_column(Integer, default=1)


class Event(Base):
    __tablename__ = "events"
    id = mapped_column(String, primary_key=True, default=uid)
    endpoint_id = mapped_column(String, index=True, nullable=False)
    client_event_id = mapped_column(String, nullable=False)
    incident_id = mapped_column(String, index=True)
    created_at = mapped_column(String, default=now, index=True)
    body = mapped_column(JSON, nullable=False)
    __table_args__ = (UniqueConstraint("endpoint_id", "client_event_id"),)


class Evidence(Base):
    __tablename__ = "evidence"
    id = mapped_column(String, primary_key=True, default=uid)
    incident_id = mapped_column(String, nullable=False, index=True)
    kind = mapped_column(String(40), nullable=False)
    sha256 = mapped_column(String(64), nullable=False)
    ciphertext = mapped_column(Text, nullable=False)
    size_bytes = mapped_column(Integer)
    created_at = mapped_column(String, default=now)


class Discovery(Base):
    __tablename__ = "discovery"
    id = mapped_column(String, primary_key=True, default=uid)
    endpoint_id = mapped_column(String, index=True)
    path = mapped_column(Text)
    body = mapped_column(JSON)
    last_seen = mapped_column(String, default=now)
    __table_args__ = (UniqueConstraint("endpoint_id", "path"),)


class UploadObject(Base):
    __tablename__ = "upload_objects"
    id = mapped_column(String, primary_key=True, default=uid)
    filename = mapped_column(String(500), nullable=False)
    sha256 = mapped_column(String(64), nullable=False)
    ciphertext = mapped_column(Text, nullable=False)
    created_at = mapped_column(String, default=now, index=True)
    expires_at = mapped_column(String, nullable=False, index=True)


class Audit(Base):
    __tablename__ = "audit"
    id = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at = mapped_column(String, nullable=False)
    actor = mapped_column(String, nullable=False)
    action = mapped_column(String, nullable=False)
    resource = mapped_column(String, nullable=False)
    previous_hash = mapped_column(String(64), nullable=False)
    hash = mapped_column(String(64), nullable=False)


class Config(Base):
    __tablename__ = "configuration"
    key = mapped_column(String, primary_key=True)
    body = mapped_column(JSON, nullable=False)


class Integration(Base):
    __tablename__ = "integrations"
    id = mapped_column(String, primary_key=True, default=uid)
    name = mapped_column(String(120))
    url = mapped_column(Text)
    encrypted_secret = mapped_column(Text)
    enabled = mapped_column(Boolean, default=False)
    last_status = mapped_column(String, default="not_delivered")


class Delivery(Base):
    __tablename__ = "deliveries"
    id = mapped_column(String, primary_key=True, default=uid)
    integration_id = mapped_column(String, index=True)
    incident_id = mapped_column(String)
    status = mapped_column(String, default="pending", index=True)
    attempts = mapped_column(Integer, default=0)
    next_attempt = mapped_column(String, default=now)
    created_at = mapped_column(String, default=now)
    last_error = mapped_column(String, default="")


def database(url):
    engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30} if url.startswith("sqlite") else {}, pool_pre_ping=True)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def pragma(conn, _):
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
    Base.metadata.create_all(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)
