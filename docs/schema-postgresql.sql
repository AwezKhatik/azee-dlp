-- Initial schema reference; generated from backend/azee/db.py. Not an upgrade migration.

CREATE TABLE users (
	id VARCHAR NOT NULL, 
	username VARCHAR(120) NOT NULL, 
	password_hash TEXT NOT NULL, 
	role VARCHAR(20) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (username)
);

CREATE TABLE sessions (
	token_hash VARCHAR(64) NOT NULL, 
	user_id VARCHAR NOT NULL, 
	expires_at VARCHAR NOT NULL, 
	PRIMARY KEY (token_hash)
);

CREATE INDEX ix_sessions_user_id ON sessions (user_id);

CREATE TABLE policies (
	id VARCHAR NOT NULL, 
	body JSON NOT NULL, 
	version INTEGER NOT NULL, 
	updated_at VARCHAR, 
	PRIMARY KEY (id)
);

CREATE TABLE policy_revisions (
	id VARCHAR NOT NULL, 
	policy_id VARCHAR NOT NULL, 
	version INTEGER NOT NULL, 
	body JSON NOT NULL, 
	created_at VARCHAR, 
	PRIMARY KEY (id), 
	UNIQUE (policy_id, version)
);

CREATE INDEX ix_policy_revisions_policy_id ON policy_revisions (policy_id);

CREATE TABLE endpoints (
	id VARCHAR NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	name VARCHAR(180) NOT NULL, 
	platform VARCHAR(80), 
	username VARCHAR(120), 
	agent_version VARCHAR(80), 
	capabilities JSON, 
	policy_version INTEGER, 
	last_seen VARCHAR, 
	revoked BOOLEAN, 
	is_demo BOOLEAN, 
	PRIMARY KEY (id), 
	UNIQUE (token_hash)
);

CREATE INDEX ix_endpoints_last_seen ON endpoints (last_seen);

CREATE TABLE enrollments (
	token_hash VARCHAR(64) NOT NULL, 
	expires_at VARCHAR NOT NULL, 
	used BOOLEAN, 
	PRIMARY KEY (token_hash)
);

CREATE TABLE incidents (
	id VARCHAR NOT NULL, 
	correlation_key VARCHAR(64), 
	status VARCHAR(30), 
	severity VARCHAR(20), 
	created_at VARCHAR, 
	updated_at VARCHAR, 
	body JSON NOT NULL, 
	event_count INTEGER, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_incidents_correlation_key ON incidents (correlation_key);

CREATE INDEX ix_incidents_status ON incidents (status);

CREATE INDEX ix_incidents_severity ON incidents (severity);

CREATE INDEX ix_incidents_created_at ON incidents (created_at);

CREATE TABLE events (
	id VARCHAR NOT NULL, 
	endpoint_id VARCHAR NOT NULL, 
	client_event_id VARCHAR NOT NULL, 
	incident_id VARCHAR, 
	created_at VARCHAR, 
	body JSON NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (endpoint_id, client_event_id)
);

CREATE INDEX ix_events_created_at ON events (created_at);

CREATE INDEX ix_events_endpoint_id ON events (endpoint_id);

CREATE INDEX ix_events_incident_id ON events (incident_id);

CREATE TABLE evidence (
	id VARCHAR NOT NULL, 
	incident_id VARCHAR NOT NULL, 
	kind VARCHAR(40) NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	ciphertext TEXT NOT NULL, 
	size_bytes INTEGER, 
	created_at VARCHAR, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_evidence_incident_id ON evidence (incident_id);

CREATE TABLE discovery (
	id VARCHAR NOT NULL, 
	endpoint_id VARCHAR, 
	path TEXT, 
	body JSON, 
	last_seen VARCHAR, 
	PRIMARY KEY (id), 
	UNIQUE (endpoint_id, path)
);

CREATE INDEX ix_discovery_endpoint_id ON discovery (endpoint_id);

CREATE TABLE upload_objects (
	id VARCHAR NOT NULL, 
	filename VARCHAR(500) NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	ciphertext TEXT NOT NULL, 
	created_at VARCHAR, 
	expires_at VARCHAR NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_upload_objects_created_at ON upload_objects (created_at);

CREATE INDEX ix_upload_objects_expires_at ON upload_objects (expires_at);

CREATE TABLE audit (
	id SERIAL NOT NULL, 
	created_at VARCHAR NOT NULL, 
	actor VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	resource VARCHAR NOT NULL, 
	previous_hash VARCHAR(64) NOT NULL, 
	hash VARCHAR(64) NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE configuration (
	key VARCHAR NOT NULL, 
	body JSON NOT NULL, 
	PRIMARY KEY (key)
);

CREATE TABLE integrations (
	id VARCHAR NOT NULL, 
	name VARCHAR(120), 
	url TEXT, 
	encrypted_secret TEXT, 
	enabled BOOLEAN, 
	last_status VARCHAR, 
	PRIMARY KEY (id)
);

CREATE TABLE deliveries (
	id VARCHAR NOT NULL, 
	integration_id VARCHAR, 
	incident_id VARCHAR, 
	status VARCHAR, 
	attempts INTEGER, 
	next_attempt VARCHAR, 
	created_at VARCHAR, 
	last_error VARCHAR, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_deliveries_integration_id ON deliveries (integration_id);

CREATE INDEX ix_deliveries_status ON deliveries (status);
