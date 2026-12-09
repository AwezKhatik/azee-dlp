# Windows agent on the local network

The dashboard remains at `http://127.0.0.1:8765` on the server computer. Agents on other computers must use the separate HTTPS listener. Configure your server's LAN address and subnet using `scripts/prepare-lan-agent.py`; no deployment-specific address is included in this guide.

## Start and connect

1. Run `scripts/start.ps1` for the dashboard and `scripts/start-lan-agent.ps1` for the agent HTTPS listener. Keep both processes running.
2. On the server, open PowerShell **as Administrator** and run:

   ```powershell
   .\scripts\allow-lan-agent.ps1
   ```

   This adds one inbound rule for the configured Python runtime, server address, TCP port and local subnet. It does not disable the firewall. An existing rule with the same name requires explicit review before replacement.
3. In the dashboard, open Endpoints, select **Another computer**, and generate a fresh agent download. Transfer it securely to the other computer. Enrollment tokens expire and are single use.
4. Run that personalized download on the other computer. Select only authorized folders and provide the displayed monitoring consent. Do not run the unpersonalized base executable or the synthetic validation executable.

If an earlier attempt enrolled successfully but failed to save its configuration, revoke that device and generate a new download. Network failures now have separate safe diagnostic messages; do not assume every connection error means an expired token.

## TLS and access boundaries

Fresh personalized downloads include only the public local CA certificate. The agent adds it to its own verified HTTPS context; hostname verification and standard trust remain enabled. Windows certificate stores are unchanged. Private signing and server keys remain in the restricted `.local/lan-tls` directory. Distribute personalized downloads through a trusted channel.

The LAN listener exposes health and authenticated/enrollment agent routes only. Dashboard management routes return 404 there. The local dashboard remains the administration interface. This configuration is for the local network, without router port forwarding.

## Address changes and renewal

Reserve the server's Wi-Fi address in the router. An address change requires updating the TLS identity and `.local/lan-agent.json`, restarting both listeners, reviewing the firewall rule and issuing fresh personalized downloads. Existing enrolled agents need their server address updated through a controlled administrative process. Do not bypass TLS checks to accommodate a changed address.

The local server certificate lasts 90 days and the CA 365 days. Renewal is currently a deliberate administrator operation; automatic renewal and service installation are not implemented. `scripts/prepare-lan-agent.py --host <LAN-IP> --prefix <prefix> --rotate` preserves previous certificate files before preparing a replacement identity. CA rotation requires updating agent trust. Never share private keys.

## Troubleshooting and verification

If the other computer still cannot reach the listener after the rule is added, check that both computers are on the same subnet and that the Wi-Fi router does not isolate clients. Check `.local/start-lan-agent.ps1.err.log` for startup failures. A loopback address refers to the computer running the agent and cannot reach another computer's server.

Validated on the server: strict TLS health request, management-route rejection, agent authentication requirement, live installer metadata, and a synthetic v2 executable `--bundle-check` without enrollment or monitoring. The frozen core, bundle and launcher match current source. Backend/agent regression: 365 passed, 1 skipped. Dashboard: 48 tests passed and production build passed. Remote enrollment remains unverified until the administrator firewall step and retry on the other computer.
