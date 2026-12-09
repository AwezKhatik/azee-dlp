# Azee-DLP — working diagrams and system design

Updated 23 October 2026. These diagrams describe the current source implementation. They do not imply that every deployment component is running or that production validation is complete. See ARCHITECTURE.md for API contracts and ROADMAP.md for future scope.

## 1. System architecture

```mermaid
flowchart TB
    subgraph Users[Management users]
        Admin[Administrator]
        Analyst[Security analyst]
        Viewer[Viewer]
        UI[React and TypeScript dashboard]
        Admin --> UI
        Analyst --> UI
        Viewer --> UI
    end

    subgraph Endpoint[Authorized Windows endpoint]
        EXE[Portable EXE and consent wizard]
        Watch[Native folder watcher and discovery]
        Copy[Separate CLI controlled-copy command]
        Extract[Bounded text extraction and SHA-256]
        Spool[Encrypted retry spool]
        EXE -->|User selects folders and authorizes| Watch
        Watch -->|Observes changes after they occur| Extract
        Copy -->|Reads bytes before transfer| Extract
        Extract --> Spool
    end

    subgraph Server[Azee-DLP server]
        API[FastAPI authentication and role checks]
        Enroll[Single-use enrollment and device credentials]
        Engine[Detectors and prioritized policy evaluation]
        Events[Event deduplication and incident correlation]
        Evidence[Encrypted evidence and audited access]
        Gateway[Managed upload inspection API]
        API --> Enroll
        API --> Engine
        API --> Events
        API --> Evidence
        Gateway --> Engine
        Events --> Engine
        Events --> Evidence
        DB[(SQLite locally / PostgreSQL deployment)]
        Enroll --> DB
        Engine -->|Read versioned policies| DB
        Events --> DB
        Evidence --> DB
        Worker[Separate webhook worker]
        DB -->|Durable delivery outbox| Worker
    end

    UI <-->|Same-origin management APIs| API
    EXE -->|Exchange token after consent| Enroll
    Extract -->|Online pre-transfer decision| API
    API -->|Allow / audit / warn / block| Copy
    Spool -->|Authenticated events and retries| API
    Client[Authorized upload client] -->|File submitted to this API| Gateway
    Worker -->|Signed HTTPS notifications when enabled| SIEM[Approved SIEM or ticketing webhook]
```

Remote endpoint traffic requires HTTPS. Loopback HTTP is supported for local development only. The gateway authenticates analyst/admin requests; it does not forward bytes to a destination URL or intercept arbitrary browser traffic. Dashboard notifications poll the API rather than using a real-time message broker.

The database stores evidence ciphertext and integration outbox records directly. There is no separate object store, Redis or Kafka service in the current implementation. The default local deployment uses SQLite. PostgreSQL and container configuration exist, but runtime/concurrency validation remains a deployment task.

## 2. Windows EXE and single-use enrollment

```mermaid
sequenceDiagram
    actor A as Administrator
    participant UI as Dashboard
    participant API as FastAPI
    participant DB as Database
    participant X as Windows connector EXE
    actor U as Authorized endpoint user

    A->>UI: Generate enrollment token
    UI->>API: POST /endpoints/enrollment
    API->>DB: Store token hash, expiry and unused status
    API-->>UI: Raw token and expiry
    A->>UI: Choose reachable server URL and download EXE
    UI->>API: Authenticated POST /endpoints/installer
    API->>DB: Verify token is unused and unexpired
    API-->>UI: Prebuilt EXE plus bounded enrollment payload
    Note over API,DB: Download issuance audited; token is not consumed
    U->>X: Open EXE, select folders, confirm authorization
    X->>API: POST /agent/enroll with embedded token
    API->>DB: Atomically consume token and create endpoint
    API-->>X: Device ID and new device credential
    X->>X: Save private configuration with Windows ACLs
    X->>API: Heartbeat, policy synchronization and events
    Note over X,U: Visible monitoring; Ctrl+C stops it; no startup service
    X->>API: Attempt another enrollment with the same token
    API-->>X: Reject already-used token
```

Dashboard tokens currently expire after 60 minutes. The API permits a configured expiry up to 24 hours. The EXE contains a readable bearer credential: embedding is not encryption. Each downloaded copy of the same package shares the same single-use token, so only the first successful enrollment can consume it. Already-enrolled users resume with their protected device credential, which can be revoked separately.

The portable base executable has been built; final distribution checks are tracked in WINDOWS-INSTALLER-REVIEW.md. This development build is unsigned. Another computer needs a reachable HTTPS server; embedding `127.0.0.1` points that computer at itself.

## 3. Observation versus prevention

```mermaid
flowchart TD
    Operation{Which inspection point?}
    Operation -->|Folder watcher or discovery| W[Read supported file inside authorized roots]
    W --> WE[Submit observation to server]
    WE --> WI[Classify, correlate and record incident if matched]
    WI --> WN[Original OS operation is not blocked]

    Operation -->|CLI controlled-copy| R[Read and hash source bytes once]
    R --> Q{Content completely inspectable?}
    Q -->|No| Fail[Deny transfer]
    Q -->|Yes| Evaluate[Ask server for policy decision]
    Evaluate --> D{Decision received?}
    D -->|Unavailable or invalid| Fail
    D -->|Block| Fail
    D -->|Warn| Ack{Explicit warning acknowledgment?}
    Ack -->|No| Fail
    Ack -->|Yes| Write[Write the exact inspected bytes]
    D -->|Allow or audit| Write
    Write --> Publish[Publish destination without overwriting]
    Publish --> Report[Report actual result through encrypted retry spool]
    Fail --> ReportFail[Report denial or inspection failure where supported]
```

Controlled-copy errors can prevent a transfer before an event is generated; a missing incident is not proof that the copy succeeded. The watcher reports skipped/uninspectable files. It cannot identify the process that originally caused a filesystem change; its process information identifies the agent.

The managed upload gateway has its own analogous admission gate. Block and warn decisions deny gateway acceptance; there is no gateway warning-acknowledgment workflow. Ordinary allowed uploads are not retained. Explicit retention requires collection enabled, creates an expiring encrypted object, and provides audited analyst/admin retrieval.

## 4. Detection, incidents and evidence

```mermaid
flowchart LR
    Input[Extracted text and context] --> Detectors[Cards / PII / secrets / keywords / regex / exact values / fingerprints]
    Detectors --> Policy[Evaluate enabled policies by ascending priority]
    Policy --> Match[Apply channel, destination, user, group, device and application conditions]
    Match --> Decision[First match determines action and severity]
    Decision --> Risk[Explainable risk factors]
    Risk --> Event[Idempotent event storage]
    Event --> Incident[Correlate matching events into incident]
    Incident --> File[Encrypted file metadata component]
    Incident --> Eval[Encrypted policy revision and decision component]
    Incident --> Activity[Encrypted application activity component]
    File --> Access[Analyst or admin reads with integrity verification]
    Eval --> Access
    Activity --> Access
    Access --> Audit[HMAC audit-chain entry]
    Incident --> Console[Investigation, status, timeline, analytics and reports]
```

Current correlation uses endpoint, policy, file hash, destination and channel within a 15-minute window for open/investigating incidents. Repeat-event risk considers a 10-minute window; it is not a learned behavior model. Retained peak scores keep their corresponding explanations. Policy snapshots identify the evaluated revision.

Event ingestion evaluates policy again. A policy change between authorization and event submission can change the report's evaluation; signed decision receipts are future work. Endpoint-reported identity, groups, hashes and enforcement are not hardware-attested.

Raw inspected text is not retained in server events/evidence. The endpoint's encrypted retry spool can temporarily hold extracted text pending delivery. Detailed event metadata and evidence are encrypted, but searchable incident/discovery metadata and policies remain database plaintext. Storage-level encryption must protect those fields in production.

## 5. Logical data model

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : owns
    POLICIES ||--o{ POLICY_REVISIONS : versions
    ENDPOINTS ||--o{ EVENTS : reports
    ENDPOINTS ||--o{ DISCOVERY : inventories
    INCIDENTS o|--o{ EVENTS : groups
    INCIDENTS ||--o{ EVIDENCE : contains
    INCIDENTS ||--o{ DELIVERIES : notifies
    INTEGRATIONS ||--o{ DELIVERIES : receives
```

These are logical relationships; the current SQLAlchemy schema does not declare foreign-key constraints for them. Events have a unique endpoint/client-event ID pair for retry deduplication. Policy revisions have a unique policy/version pair. Independent tables hold expiring enrollment-token hashes, expiring retained uploads, configuration, and audit records. See schema-postgresql.sql for actual generated DDL.

## 6. Access and trust boundaries

| Identity | Permitted activity |
|---|---|
| Administrator | Manage users, policies, enrollment, integrations, settings, retention and audit; investigate incidents |
| Analyst | Investigate/update incidents, inspect protected evidence and use managed upload inspection |
| Viewer | Read summaries and limited event timelines; no protected evidence retrieval |
| Endpoint device | Authenticate its own heartbeat, policy sync, evaluation and event requests; no management session access |

Evidence reads and administrative mutations are audited. AES-GCM protects evidence integrity/confidentiality. The HMAC audit chain detects modification and reordering; detecting valid-tail deletion requires an external trusted checkpoint, which is not implemented. Possession of the server key compromises these protections. Revoking an endpoint credential stops authenticated server access but does not remotely uninstall or tamper-proof its local process.

## 7. Production expansion — planned, not active

```mermaid
flowchart TB
    Browser[Enterprise browser and agent clients] --> TLS[TLS ingress and shared rate limiting]
    TLS --> APIs[Replicated management and ingestion APIs]
    APIs --> Queue[Bounded event-processing queue]
    Queue --> Parsers[Isolated extraction and classification workers]
    Parsers --> Policies[Policy and incident services]
    Policies --> PG[(PostgreSQL with reviewed migrations)]
    Policies --> Objects[(Encrypted evidence object storage)]
    Policies --> Anchor[Externally anchored audit checkpoints]
    Identity[Enterprise OIDC with browser PKCE] --> APIs
    Secrets[Managed secrets and key rotation] --> APIs
    Native[Signed OS enforcement adapters] --> TLS
    Connectors[ICAP / SMTP / approved cloud APIs] --> Queue
    OptionalAI[Optional evaluated AI and behavior models] -.-> Parsers
```

Implementation priority: harden and sign endpoint deployment; isolate document parsing; add reviewed migrations/recovery and database-side search/aggregation; validate PostgreSQL/TLS/load behavior; then add OS, network and cloud adapters. AI remains optional and must not silently export confidential content. Screen evidence requires a separate explicit authorization design; camera, microphone and continuous screen surveillance are excluded.

## Source map

| Component | Implementation |
|---|---|
| Dashboard | `frontend/src/App.tsx`, `frontend/src/api.ts` |
| Management, endpoint and upload APIs | `backend/azee/main.py` |
| Download personalization | `backend/azee/installer.py` |
| Detectors and policy decisions | `backend/azee/detection.py` |
| Event processing and incident correlation | `backend/azee/services.py` |
| Persistence | `backend/azee/db.py` |
| Evidence and audit cryptography | `backend/azee/security.py` |
| Webhook outbox delivery | `backend/azee/worker.py` |
| Endpoint observation and controlled copies | `agent/src/azee_agent/core.py`, `cli.py` |
| EXE payload and authorization wizard | `agent/src/azee_agent/bundle.py`, `windows_launcher.py` |
| Deployment | `compose.yaml`, `Dockerfile`, `scripts/start.ps1` |
