# Channel coverage matrix

See [Channel adapters](CHANNEL-ADAPTERS.md) for the added mail filter, protected
browser upload forwarding, explicit clipboard/text-print commands, selected-folder
Microsoft 365 scanning and their deployment/test boundaries. The historical table
below describes the baseline paths; it does not include those new adapters.

| Path | Classification input | Decision or effect | Evidence boundary |
| --- | --- | --- | --- |
| Windows folder watch | Files under authorized roots | Observes changes and reports events | Agent `watch` uses watchdog. Ordinary writes and copies can complete before observation. |
| Windows discovery | Files under authorized roots | Reports classification and inspection state | Agent `discover` submits observations. |
| Managed copy | Snapshot of authorized source bytes | Calls server before publishing destination. Block, unacknowledged warning or unavailable decision prevents destination write. | `agent/src/azee_agent/core.py`, `controlled_copy`. Source and personalized executable verified on Windows loopback. Physical second-PC and destination-volume verification pending. |
| Supplied UTF-8 buffer | Caller-provided text on stdin | Returns server decision. Integrator applies decision to its own workflow. | Agent `inspect_buffer`. Coverage follows explicit caller integration. |
| Gateway inspect | Explicit multipart file | Records an observed inspection. | `POST /api/gateway/inspect`. Original bytes are transient. |
| Gateway upload | Explicit multipart file | Denies or accepts to the managed sink. Allowed bytes are retained only by explicit request and enabled retention. | `POST /api/gateway/upload`. Destination is policy context. The gateway returns `forwarded:false`. |
| Classification simulation | Supplied text or file | Reports hypothetical policy outcome and inspection state. | `/api/policies/test`, `/api/classification/test-file`. File simulation writes a minimal audit entry. |
| USB/WPD restrictions | Device class and machine policy | Windows applies configured class-wide write restrictions through the separate service. | Enforcement evidence requires a physical device and target Windows configuration. Individual file content is outside this device-control path. |
| Browser uploads, mail, clipboard, print and arbitrary application I/O | No dedicated adapter in current deployment | No channel-level enforcement coverage | These operations can be observed through authorized folders where applicable. |
| Disconnected managed copy | Local extraction may complete | Missing authoritative decision fails the copy. The agent can queue reports for replay. | Verified on Windows loopback with the server stopped. Private EDM data stays on the server. |

The server hydrates EDM and IDM resources for supported evaluation paths.
Inspection can be incomplete because of format, extraction, timeout or resource
limits. Read the recorded scan state alongside the decision.
[Architecture](ARCHITECTURE.md) · [Windows test record](EDM-WINDOWS-VERIFICATION.md)

