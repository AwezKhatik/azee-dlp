# Azee-DLP deployment

## Verified local installation

Run `scripts/setup.ps1` and `scripts/start.ps1` from the project directory. Python dependencies are pinned in `backend/requirements.lock.txt`; frontend dependencies in `frontend/package-lock.json`. Setup checks dependency compatibility, builds the UI and restricts `.local` Windows permissions. It does not register startup tasks, monitoring services, browser extensions or drivers. `start.ps1` keeps the API visible in the terminal at `http://127.0.0.1:8765`; Ctrl+C stops it. A separate `start.ps1 -Worker` runs the integration outbox worker.

Default development credentials are generated uniquely on first startup. Read `.local/admin-password.txt` locally for the administrator password. Preserve `.local/server-key` with the database backup: evidence cannot be recovered without it. No shared default password is included. An explicit environment variable overrides the generated value, but changing the bootstrap password does not overwrite an existing database user.

Only configure endpoint roots that the operator has explicitly authorized. Agent enrollment installs no persistent service. See [AGENT.md](AGENT.md) for visible monitoring, fail-closed controlled copies and endpoint trust boundaries.

## Docker and PostgreSQL

The provided Compose stack is a **loopback development deployment**, using PostgreSQL 17, one API process and one integration worker. It does not expose the database to the host. API/worker run as UID 10001 with a read-only container filesystem, temporary storage and dropped capabilities. Containers still need host-managed encryption and backups.

Copy `.env.example` to `.env` and populate three independent secrets: `AZEE_DB_PASSWORD` (URL-safe hex), `AZEE_SECRET_KEY` (at least 40 characters), and `AZEE_ADMIN_PASSWORD` (at least 14 characters). Generate them with a cryptographically secure password manager or Python `secrets.token_hex(32)` locally. Do not paste secrets into issue reports. Never commit `.env`.

```powershell
docker compose config --quiet
docker compose up --build -d
docker compose ps
docker compose logs --tail 100 api
```

Open `http://127.0.0.1:8765`. `docker compose down` stops containers while preserving named data volumes. Do not delete volumes when you intend to retain investigations. Docker Desktop's Linux daemon was unavailable during development; Compose validation is separate from a successful image build or PostgreSQL runtime/concurrency test. Those deployment checks remain outstanding.

## Production boundary

This release is a working MVP for evaluation and controlled pilots. Do not describe it as universal endpoint protection or a production-certified enterprise platform.

- Terminate TLS at an enterprise-managed reverse proxy. Keep the API on a private network; enforce authentication, request size/time limits and shared rate limits. Set `AZEE_ENVIRONMENT=production`, use PostgreSQL and explicit strong secrets. The application rejects non-HTTPS requests in that mode. The supplied container command disables forwarded-header trust. A production override must enable proxy headers only for the actual trusted proxy IP; never trust arbitrary client-supplied headers. Update the health probe to use the trusted TLS path.
- Local bootstrap authentication is suitable for evaluation. Optional `/api/auth/oidc` exchanges an RS256 token verified against an explicitly configured HTTPS issuer, audience and JWKS endpoint. Claims must come from your identity provider; do not map user-controlled claims into administrative roles. Browser authorization-code/PKCE login, MFA enforcement and lifecycle provisioning remain separate work.
- Apply host/database encryption to searchable metadata and backups. Evidence payloads use AES-GCM, but the encryption key is supplied to the application. Use an enterprise secret manager and a dedicated service identity; avoid exposing secrets through container inspection to untrusted operators. Key rotation and external immutable audit anchoring require a migration design.
- Use one API instance initially. Sessions are shared in the database, but login throttling and the local mutation lock are process-local. PostgreSQL row/advisory locks protect relevant shared mutations; concurrency/load behavior has not been validated here. Overview/search currently aggregate retained rows in process. Add database-side aggregation, query budgets and a bounded event queue before high-volume deployment.
- PDF/DOCX parsing currently runs in process. Put parser work in isolated workers with CPU/memory/time limits and malware/content scanning before handling hostile arbitrary documents at scale. No antivirus verdict is produced by the DLP scanner.
- No signed Windows service/minifilter is installed. Local administrators or same-account attackers can bypass/stop the agent. Clipboard, printing, arbitrary USB copies, browser uploads, SMTP/ICAP and cloud APIs need their dedicated adapters.

## Schema, upgrade and recovery

SQLAlchemy models in `backend/azee/db.py` are the source of the initial schema. `docs/schema-postgresql.sql` is a generated PostgreSQL DDL reference. First startup creates missing tables and seeds policy templates. This is **initialization, not an upgrade migration system**: `create_all` does not alter existing columns. Before changing a deployed schema, back up database and secrets, implement a reviewed versioned migration, test restore/rollback in staging, and stop writers during the upgrade. Do not attempt an in-place production schema upgrade from this MVP without that work.

For SQLite development, stop API and worker before copying the database, including any WAL state, and retain its key. For PostgreSQL use your standard consistent `pg_dump`/physical backup procedure and encrypted secret backup. Restore into a separate environment first, verify `/api/audit/verify`, open representative evidence with an authorized analyst account, and confirm endpoint tokens are intentionally retained or revoked. The audit verifier cannot detect an entire valid history tail removed without an external anchor.

## Retention and integrations

Administration exposes retention dry-run and apply. Open investigations and audit records are preserved; old resolved/false-positive incidents and their evidence/events are removed. Unassociated observations and stale discovery records expire. Explicitly retained uploads have expiry dates, authenticated analyst retrieval and audited access. Ordinary gateway acceptance does not retain file bytes by default; it never forwards to the submitted destination.

No retention schedule is installed. Run the reviewed retention operation periodically under an authorized administrator or add an authenticated scheduled operator after defining organizational retention requirements. Disabling new evidence collection does not retroactively delete existing records.

Integrations are disabled by default and only deliver after an administrator explicitly enables a public HTTPS webhook. The worker pins a validated public IP for TLS transport, disallows redirects, signs timestamped payloads with HMAC-SHA256, and retries bounded failures. Receivers must verify signatures and reject stale/replayed delivery IDs. Payloads contain incident metadata, never raw inspected content. No real external notifications were sent during development.

## Verification

See [VALIDATION.md](VALIDATION.md) and [SECURITY-REVIEW.md](SECURITY-REVIEW.md) for executed checks and remaining limits. A passing unit/integration suite does not establish OS-wide prevention, hostile-document containment, production scalability or the safety of unrelated software on the host.

## Fleet policy synchronization and load qualification

Current Windows connectors send one heartbeat per normal poll when the server
policy version matches the locally saved cache. The first poll of a new
process fetches the full policy list. A version change triggers a fetch and
a second heartbeat only after the encrypted cache and configuration save
succeed. Existing server routes and older connectors remain compatible.
Managed transfer decisions still use the live policy engine.

The watcher spreads startup over 0–30 seconds and adds ±20% jitter to normal
polling. Repeated failures back off with jitter up to 300 seconds. Normal
polling defaults to 30 seconds. Set the optional integer
heartbeat_interval_seconds to 30–120 in the protected endpoint agent.json
if a longer policy status interval is acceptable, then restart monitoring.
The watcher replays up to 16 queued events per successful poll. Manual
flush drains the queue as before. Device inventory and device-control
requests add traffic independently.

At the default interval, 20,000–50,000 steady file-monitoring endpoints
offer approximately 667–1,667 heartbeat requests/s before other traffic.
The preceding connector behavior generated twice as many baseline requests
by fetching policies every poll. These are estimates. Cold startup and
policy rollout still generate full policy traffic.

Run the bounded sync probe in a dedicated PostgreSQL staging deployment.
Prepare a protected JSON array of unique synthetic enrolled endpoint bearer
tokens and use the current server policy version. The probe updates lab
endpoint heartbeat state and sets its capability list empty. Use lab
enrollments only. Keep token files out of source control and remove them
after revoking the lab endpoints.

```powershell
.\.venv\Scripts\python.exe scripts/benchmark_endpoint_sync.py https://dlp.lab.example:8765 D:\Lab\endpoint-tokens.json --policy-version 12 --rate 667 --concurrency 128 --rounds 3 --ca-file D:\Lab\trusted-ca.pem
```

Use --cold to include full policy downloads and simulate older connectors or
a reconnect wave. The report includes p50/p95/p99 cycle latency, completed
rate, HTTP counts, stale versions, failures and load-generator queue drops.
A dropped generator job means the requested workload was not fully offered.
Use a dedicated generator with adequate network capacity. Keep normal TLS
validation enabled.

Qualify 20,000 endpoints first under steady load, policy rollout, reconnect
storms, and representative file events and managed transfers. Measure
PostgreSQL connection and lock waits, event backlog, end-to-end decision
latency, and gateway OCR busy and incomplete rates. Use multiple API/OCR
processes only after validating shared state, connection budgets, and
failure recovery. The sync probe alone does not qualify events, enforcement
or OCR. A 20,000- or 50,000-endpoint capacity claim requires measured staging
evidence.
