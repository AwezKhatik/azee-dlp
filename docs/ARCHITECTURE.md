# Azee-DLP architecture and implementation contract

Optional Windows device-control deployment now includes a dedicated native SCM
service installed by the combined package's Setup-Azee-DLP.cmd. It synchronizes
the two fixed USB/WPD policies and optional hardware inventory using protected
machine credentials. Per-user authorized-folder monitoring and OCR remain
separate. This is an unsigned, administrator-managed service; signed deployment,
tamper protection and a file-interception driver remain future work. See
[device-control deployment](DEVICE-CONTROL.md).

Status: implementable MVP, with production hardening and specialized interception adapters explicitly tracked separately. This product is an original GPL-3.0-or-later implementation informed by MyDLP architecture, not a binary-compatible fork. Read MYDLP-ANALYSIS.md for source evidence and licensing boundaries.

## Decisions

React + TypeScript/Vite dashboard -> same-origin FastAPI API -> SQLAlchemy/PostgreSQL. SQLite is an explicit single-node local development option. A Python endpoint agent uses watchdog's native filesystem backend (ReadDirectoryChangesW on Windows), scans only configured roots, synchronizes policies, and submits authenticated events. Python is selected because a supported runtime exists on this Windows host; a signed native service/driver is a later deployment phase.

Traditional detectors (RE2 custom patterns, bounded built-in regex with timeouts, keywords, Luhn-valid payment cards, PII, secret patterns, exact-value HMAC matching, structured EDM, SHA-256 exact-file fingerprints and keyed Winnowing passage matching) feed a prioritized conditional policy engine. The agent's controlled-copy command and the server's managed upload gateway can refuse transfers before destination writes. File watchers observe changes after they occur; they cannot block arbitrary OS copies. Inspection errors in controlled-transfer paths fail closed. No universal HTTPS visibility is claimed.

Events -> server re-evaluation -> incident correlation -> explainable risk factors -> encrypted individual evidence components -> durable integration outbox. A separate worker exports outbox events to an explicitly configured HTTPS webhook; retries are bounded, secrets never enter dashboard payloads. PostgreSQL serializes audit-chain appends. The audit chain is HMAC authenticated, and evidence uses AES-GCM with per-object nonces and authenticated context. External audit anchoring and key rotation are production work.

Authentication: short-lived local sessions for bootstrap/development, password hashing, RBAC (admin, analyst, viewer); optional enterprise OIDC bearer token verification against pinned issuer/audience/JWKS. Agent enrollment uses expiring single-use tokens; device secrets are hashed and revocable. Analysts may access evidence, viewers cannot. Every evidence read and administrative mutation is audited. Management and agent credentials are not interchangeable.

## Scope boundaries

Working MVP: dashboard, local/OIDC API auth, policy CRUD/test/history/rollback, endpoint enrollment/heartbeat/revoke, native folder monitoring, discovery, controlled file transfer, managed upload inspection, content extraction (text/CSV/JSON, PDF, DOCX with bounds), incidents, separate encrypted evidence, explainable risk, summary, search, export, audit verification, webhook outbox and retention dry-run/apply.

Later phases: Windows signed minifilter and tamper-protected service; clipboard/print/browser enterprise extensions; ICAP and SMTP relays; cloud API connectors; enterprise OIDC browser authorization-code/PKCE login; high-volume queues; external immutable audit anchoring; opt-in screenshots with visible consent; independently evaluated AI classifier and summaries. Unsupported controls appear as unavailable, never as effective protection. No camera, microphone or continuous screenshot capture.

## Data model

Users and expiring sessions; versioned policies; endpoints and one-time enrollment tokens; events with idempotent client IDs; incidents with correlation key, risk factors and status; evidence rows with encrypted payload and digest; discovery records; keyed append-only audit rows; configured integrations and durable outbox delivery rows; deployment settings. Index timestamps, incident status/severity, endpoint IDs and correlation keys. Store UTC client and server timestamps and report clock skew; client process identity is agent-reported evidence, not independently attested fact.

## API contract (all under /api)

JSON unless specified. Errors use FastAPI {detail: string}. Bearer session token held only in dashboard memory. List endpoints return {items: [...], total: number}. Pagination uses limit (default 50, max 200) and offset.

- POST /auth/login {username,password} -> {access_token, user:{id,username,role}, expires_at}; GET /auth/me -> user; POST /auth/logout.
- GET /overview -> {incidents, blocked, exposure, endpoints, healthy_endpoints, open_incidents, trend:[{date,count,blocked}], top_policies:[{name,count}], recent_incidents:[Incident], capabilities:[{name,status,detail}]}. Counts are stored observations, not fabricated.
- GET /incidents?search=&severity=&status=&limit=&offset= -> list. Incident: {id,title,severity,status,action,risk_score,risk_factors:[{label,points}],username,endpoint_name,endpoint_id,policy_name,channel,destination,file_name,created_at,updated_at,event_count,is_demo}.
- GET /incidents/{id} -> Incident plus {events:[Event],evidence:[{id,kind,sha256,created_at,size_bytes}],summary:string}; PATCH /incidents/{id} {status:'open'|'investigating'|'resolved'|'false_positive',note?:string}; GET /evidence/{id} -> decrypted JSON, analyst/admin only, audited.
- GET /policies -> list; POST /policies and PUT /policies/{id} use Policy body below; POST /policies/{id}/rollback {version}; GET /policies/{id}/history -> list; POST /policies/test {policy:Policy, text, filename?, destination?, channel?, username?, groups?:[], application?, endpoint_id?} -> {action,matched,findings:[{detector,label,count,masked}],reasons:[],risk_score,risk_factors:[]}.
- Policy: {id?,name,description,enabled,priority:int,mode:'enforce'|'audit',action:'block'|'warn'|'audit'|'allow',severity:'low'|'medium'|'high'|'critical',conditions:{detectors:string[],match:'any'|'all',channels:string[],destinations:string[],excluded_destinations:string[],users:string[],excluded_users:string[],groups:string[],excluded_groups:string[],applications:string[],endpoint_ids:string[],min_size_bytes:int},custom_patterns:[{name,pattern,context_keywords?:string[],context_distance?:int,validator?:none|luhn|ssn|ipv4,min_matches?:int}],keywords:string[],exact_values:string[],fingerprints:string[],version?,updated_at?}. Empty arrays mean unrestricted except detectors/keywords/custom patterns/fingerprints must have a detection condition. exact_values are write-only; returned metadata is exact_match_count. Returned API never exposes those raw values. Updates with exact_values omitted preserve hashes, explicit [] clears them.
- GET /policy-templates -> list of Policy bodies; GET /detectors -> {items:[{id,label,description}]}.
- GET /endpoints -> list {id,name,platform,username,last_seen,status,agent_version,capabilities:[],policy_version,is_demo}; POST /endpoints/enrollment {name?,expires_minutes?:60} -> {token,expires_at,command_hint}; POST /endpoints/{id}/revoke.
- GET /endpoints/installer (admin) -> {available,platform,version,server_url}; POST /endpoints/installer (admin) {token,server_url?,name?} -> private Windows EXE attachment. The server validates an unused/unexpired enrollment token, appends a bounded data-only enrollment payload to a prebuilt binary, and audits issuance without logging the token. Downloading does not consume the token; the atomic agent enrollment does. No build command runs on an API request. No personalized executables are persisted by the API. Blank names become Authorized endpoint. Windows runtime validates the payload and requires selected roots and explicit authorization before sending the token or starting observation.
- Agent endpoints use Authorization Bearer device token. POST /agent/enroll {token,name,platform,username,agent_version,capabilities:[]} -> {endpoint_id,token,policy_version}; POST /agent/heartbeat {policy_version,capabilities:[]} -> {server_time,policy_version}; GET /agent/policies -> {version,policies,detectors}; POST /agent/events Event -> {incident_id?,event_id,action,reasons,risk_score,duplicate}; POST /agent/evaluate Event -> decision without storing event. Event: {client_event_id,occurred_at,channel:'file_watch'|'managed_transfer'|'discovery'|'upload_gateway',operation,filename,file_path?,file_sha256?,file_size:int,text?:string,destination?,username?,application?,process_id?,groups:[],enforcement:'observed'|'blocked'|'allowed'|'warned'|'failed',is_demo?:false}. Server treats endpoint user/groups as endpoint-reported, not authenticated corporate identity. Text is used transiently and is never stored raw in the database/evidence. Agent event requests max 1 MiB text, extraction bounded separately. For managed transfers call evaluate before writing; submit events after enforcement. Agent must not report enforcement=blocked without blocking.
- GET /discovery -> list {id,endpoint_id,endpoint_name,path,file_sha256,classifications:[],risk_score,last_seen,is_demo}; GET /analytics -> overview plus {channels:[{name,count}],risk_distribution:[{name,count}],top_users:[{name,count}],policy_effectiveness:[{name,count,blocked,false_positives}]}.
- POST /gateway/inspect multipart file + destination -> decision/evidence; POST /gateway/upload multipart file + destination + optional retain=true -> block 403 with decision, otherwise acceptance without retention by default. Explicit retention requires evidence collection enabled and returns an expiring encrypted object ID. GET /uploads/{id} is analyst/admin-only, integrity checked and audited; expired content is inaccessible and retention removes it. Destination is evaluation context only: no bytes are forwarded. This is a managed gateway, not a transparent browser interceptor.
- GET /integrations -> list {id,name,kind:'webhook',url,enabled,last_status}; POST /integrations {name,url,secret,enabled}; PATCH /integrations/{id} accepts same editable fields (secret omitted preserves); GET /integrations/deliveries -> list. Only admin can change integrations; transport must be HTTPS to public addresses, no redirects; retry delivery handled by worker.
- GET /audit -> list {id,created_at,actor,action,resource,hash}; GET /audit/verify -> {valid,checked,...}; GET /settings -> {retention_days,evidence_enabled,ai_enabled:false,environment,auth_mode}; PUT /settings {retention_days,evidence_enabled}; POST /retention {dry_run:true|false} admin; GET /users admin -> list; POST /users {username,password,role} admin.
- GET /reports/incidents.csv -> bounded CSV export, formula escaped; GET /health public -> minimal status; GET /capabilities -> implemented/limited/planned capabilities. POST /demo/seed admin and development-only -> clearly labeled persisted demonstration events (idempotent). GET /notifications?since=<ISO> -> recent stored incidents, dashboard polls at 10s. No automatic messaging to external parties during development.

## Classification library API

`GET /api/classification-library` requires a management session and returns
`{version:2,library_revision,categories:[{id,name,description,keywords,definitions}]}`. Definitions
include stable internal ID, optional catalog_id, name, description and the existing custom-pattern settings.
Definitions also expose source_revision and linked_policy_count. The client
imports source_definition_id/source_revision links into draft custom patterns;
saved linked rules are canonicalized against the current definition. Unknown
links are rejected and stale revisions return 409. The classification management
page and policy selector use this shared API. Admin-only PUT
`/api/classification-library/definitions/{id}` takes `{revision,definition}`;
PUT `/api/classification-library/categories/{id}` takes `{revision,keywords}`.
Writes persist Config overrides, reject stale library revisions and audit changes.
Definition updates atomically propagate to linked policies, append policy
revisions and advance policy distribution version. Historical rollback unlinks
stale references while restoring exact historical content. Catalog entries
are not automatically active detectors. Importing category keywords adds
standalone conditions under the existing any/all logic. See
CLASSIFICATION-LIBRARY.md for classification and validation limits.

## Practical scaling

Run behind a TLS reverse proxy with private PostgreSQL and shared encrypted evidence storage. Pin dependency locks. One worker initially; outbox claims use row locks on PostgreSQL. Horizontal API deployment requires shared sessions/rate limiting, connection budgets and managed secret distribution. External bulk scanners should queue metadata and avoid retaining raw content. These operational requirements are documented rather than claimed solved by Docker alone.

## Inspection and evidence constraints

Policy decisions include their immutable version and public configuration snapshot. Exact-value enrollment and matching both casefold and collapse Unicode whitespace; values are limited to 16 words, input to 100,000 candidate tokens, total evaluation to a cooperative one-second budget, and configured policies to 100. Built-in regex operations have independent deadlines. Custom expressions use RE2 with bounded compilation memory and caching; lookaround and backreferences are rejected. These are application work limits, not process-level parser isolation.

Document extraction uses the shared local worker: PDF native text, embedded images and rendered scanned/mixed pages; DOCX text/media across accessible parts; PPTX slides/groups/tables/notes/media; every supported image frame. Segments feed the existing classifier with bounded source metadata. Limits and unsupported structures produce partial/failed coverage, never clean success. See [OCR](OCR.md) for budgets, configuration and remaining rendering limits.

Detailed event metadata is encrypted independently from evidence components. Analyst/admin incident-detail reads are audited; viewers receive only a minimal event timeline. Disabling evidence collection stops new detailed event/evidence storage and retained-upload requests, but does not erase existing evidence or the minimal incident/event records. Searchable incident and discovery metadata, policy configuration and audit records remain database plaintext: disk/database encryption is required to cover these fields. Retention preserves open investigations and all audit entries, removes old resolved investigations and unassociated observations/discovery, and expires retained uploads. A scheduled retention operator is not installed by default.

The HMAC audit chain detects mutation/reordering but needs an external trusted anchor to detect suffix truncation. Server-key compromise permits evidence decryption and audit forgery. Endpoint identity, groups, hashes, application identity and enforcement are self-reported; managed gateway observations have separate attribution. Policy changes between a controlled-copy decision and its subsequent report can alter report evaluation. A future signed decision receipt should bind that authorization to the reported outcome.


Protected-document registration, immutable index revisions, linked policy propagation, private index hydration and bounded passage matching are described in [IDM.md](IDM.md). Public policies contain document IDs/current-version metadata; they never contain keyed passage fingerprints. Original reference files/text are not retained by registration.


Structured EDM uses current versioned, privately hydrated dataset indices with record relationships (EDM.md). IDM controls add versioned global keyed exclusions and conservative reference retention. Advanced context controls retain legacy defaults while adding explicit combinations, directions and exclusions. The local ML evaluation endpoint trains transiently and has no enforcement hook. Startup OCR readiness is a separate synthetic health signal, not proof of every document scan. See DELIVERY-STAGES.md for delivered scope.

