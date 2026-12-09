# Azee-DLP management dashboard

React + TypeScript + Vite. The dashboard consumes stored backend data under `/api`; no metrics or incident fixtures are embedded in the interface. An administrator can explicitly load the development-only sample scenario from an empty overview. The API labels those persisted incidents as samples.

## Run locally

Start the API at `http://127.0.0.1:8765`, then in this folder run:

```powershell
npm ci --ignore-scripts
npm run dev
```

Open `http://127.0.0.1:5173` and sign in using the account established by backend setup. Vite proxies `/api` to the local API. For a production deployment, serve `dist/` behind a TLS reverse proxy with `/api` forwarded to FastAPI. `npm run preview` only previews the static build; configure a same-origin API reverse proxy to use it with live backend data.

```powershell
npm run build
npm test
```

Session tokens are held in module memory only. Reloading the page requires signing in again. Appearance follows the system light/dark preference; no appearance preference is stored. Role-based visibility improves the user experience; server-side RBAC is the security boundary.

## Functional areas

- Overview: live stored totals, trends, protection capability status, recent incidents, explicit development sample loading.
- Incidents: server search, severity/status filters, pagination, authenticated CSV download, investigation summary, event timeline, separate audited evidence reads, status/note updates.
- Policies: creation/editing, detection and context configuration, allow exceptions, priority and audit mode, simulation, templates, history and rollback. Exact-match inputs remain write-only.
- Endpoints: inventory, reported health/capabilities, single-use enrollment token, explicit revocation confirmation.
- Discovery: latest 200 stored locations and client-side filtering, clearly stated inventory scope.
- Analytics: stored trends, channel/risk/user aggregation, policy outcomes.
- Integrations: HTTPS webhook configuration and delivery outbox.
- Administration: settings, users, audit-chain verification, retention preview and explicit deletion confirmation.

Notifications poll `/notifications` every 10 seconds. Unsupported OS-wide, cloud, and AI capabilities are labeled as unavailable or future work. This dashboard does not itself install an OS interceptor or enable surveillance. Local sign-in is implemented; enterprise OIDC browser authorization-code/PKCE flow is a later phase.

The dashboard uses installed system fonts and bundled application assets. It makes no third-party font or analytics requests.

