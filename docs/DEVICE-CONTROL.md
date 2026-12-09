# Windows device inventory and storage restrictions

## One-time setup and automatic device controls

Download the current combined agent package and extract it. Run
**Setup-Azee-DLP.cmd** using the Windows account that will monitor authorized
folders. Setup verifies the connector and service binaries and prepares OCR
under that account. In the connector, review enrollment, folders and the
organization-managed device-control checkbox. Approve the separate Windows
administrator prompt to install **Azee-DLP Device Control**.

The device-control service starts automatically with Windows as LocalSystem.
Its executable is installed under Program Files/Azee-DLP, and its device
credential is in an administrator/System-only ProgramData/Azee-DLP file.
It synchronizes only the fixed USB/WPD policies and optional hardware inventory;
it does not run OCR or inspect document contents. OCR and authorized-folder
monitoring remain a per-user process started using Start-Azee-DLP.cmd. This
release does not add a tray app or automatic per-user file monitoring at login.

Administrators manage **Keep current settings**, **Block writes**, and
**Remove Azee restriction** under Endpoints > Connected devices. Service reports
include their runtime and timestamp. A report is endpoint-reported and can be
stale; configured restrictions still need a physical copy test. No repeated UAC
prompt is required for policy updates or normal service startup. Setup reruns
request approval when installing/updating protected service files.

To uninstall the device-control service, run:

```cmd
Azee-DLP-Connect.exe --uninstall-device-service
```

Choose whether to restore Azee-owned restrictions or keep them, then approve
administrator access. A restore conflict stops removal so the administrator can
resolve it or explicitly choose to keep restrictions. Only the service binary
and protected service credential file are removed. Per-user OCR, monitoring
state and unrelated files are preserved. Stop the per-user watcher separately.
Uninstall before resetting/re-enrolling a revoked device, then rerun Setup with
the new credential. Revocation/offline status never silently removes restrictions.

Windows SCM installation/start/stop must be validated on a dedicated endpoint;
the development tests mock machine changes. The binaries are currently unsigned
and the service is not tamper-resistant against administrators. Organization
software-deployment approval may be required; no signature/policy bypass is used.

## Legacy portable dashboard-managed deployment

The following describes older packages without the installed service. Current
packages use the one-time setup above.

Download a fresh agent + OCR package, extract it, run Start-Azee-DLP.cmd, and
select **Allow organization-managed device inventory and USB/WPD restrictions**
in the connection window. Connect and approve the Windows administrator prompt
for the dedicated device-control helper. OCR and file monitoring continue in
the original process; the elevated helper runs only the fixed device-policy
reconciler. It does not load OCR runtime/model/plugin configuration.

In **Endpoints > Connected devices**, an administrator enables inventory,
selects USB and WPD **Deny writes**, **Restore Azee setting**, or **Unmanaged**,
and saves. The agent fetches versioned settings approximately every 30 seconds.
The dashboard shows the requested revision and endpoint-reported results.
Unmanaged leaves existing restrictions intact; use Restore to remove an owned
restriction. Existing GPO/MDM/administrator values are never adopted/overwritten.

Windows administrator approval is required each time this portable connector's
device-control helper is started. This build does not install an automatic
service or scheduled task. Keep its visible window open; it exits when the
monitoring process exits. If the helper is unavailable, requests remain pending.
There are no recurring manual apply commands once it is running. Existing
restrictions survive helper/server disconnection; reconnect to deliver Restore.
Revoke does not automatically remove machine policy. Restore and confirm before
revoking/uninstalling. A stale report does not demonstrate current enforcement.

The elevated helper captures the initial enrolled credentials and validates the
server origin and CA against its connector package. It accepts only the two
predefined policy targets, never arbitrary scripts, executable paths, registry
paths or commands. It is not a tamper-resistant service; signing and enterprise
service deployment remain separate hardening work.

The CLI below remains available for source installations and troubleshooting.
With organization management enabled, dashboard preferences govern inventory;
the independent local inventory consent file applies to unmanaged operation.

Device inventory is optional and independent of authorized-folder observation.
It reports connected disk/USB/portable-device metadata, not file contents. Raw
PnP identifiers and hardware serials are hashed locally before submission.
Device identity and policy status are endpoint-reported, not hardware attestation.

## Inventory

Run under the enrolled Windows account:

```cmd
azee-agent device-inventory enable
azee-agent device-inventory scan
azee-agent watch
```

The watcher reconciles inventory at its approximately 30-second heartbeat. This
detects changes between successful snapshots; it is not an immediate
WM_DEVICECHANGE listener and can miss short-lived connections. Failed/partial
enumeration is explicit. Nothing enumerates hardware until enabled.

```cmd
azee-agent device-inventory disable
```

Disabling submits a disabled status and clears the current snapshot. Existing
audit history remains. The dashboard's Endpoints device inventory view displays
the report timestamp and configuration state; stale reports are not live proof.

## Administrator-managed restrictions

These commands require an elevated terminal for changes. They configure Windows
Removable Storage Access class policies for all users. They do not inspect each
file or grant per-device exceptions. Avoid competing with centrally managed
GPO/MDM settings: deploy through the organization's management system where used.

```cmd
azee-agent device-control status
azee-agent device-control apply --target usb --acknowledge-machine-wide
azee-agent device-control apply --target wpd --acknowledge-machine-wide
azee-agent device-control rollback --target usb
azee-agent device-control rollback --target wpd
```

Existing explicit policy values are never overwritten or adopted, including
values set to zero. For an absent value, that original absence is journaled in
administrator-protected machine state before writes. Rollback restores only owned settings whose current values still
match Azee's write; a conflict requires administrator review. An interrupted
apply keeps its recovery journal. No automatic elevation, forced restart,
volume lock, device ejection, or unrestricted remote command execution is used.

A configured deny-write value is **not** a verified effective block. Windows may
require restart/reconnection; competing policies and device transports affect
results. Test the target Windows edition/build and actual hardware. WPD coverage
does not promise every iPhone/vendor application/transport. Administrators can
stop the current agent or alter policy; this is not tamper protection.

For the bundled executable, replace `azee-agent` with the quoted path to the
newly rebuilt `Azee-DLP-Connect.exe`. Older downloads do not gain new code.
Inventory includes Windows PnP WPD devices, USB-class devices with USB VID/PID
identifiers, and DiskDrive entries with USB-prefixed instance identifiers.
UASP/vendor-specific storage reported under another bus identifier can be absent;
this is not a complete inventory of every external storage transport. Device
and serial hashes are stable pseudonymous identifiers, not anonymized data.

## Acceptance checks on a dedicated endpoint

1. Enable inventory, attach/remove a test USB disk and Android WPD device;
   wait for heartbeats and verify IDs, timestamps and change audit records.
2. Check a device present before startup and reconnect after network loss.
3. Apply USB deny-write elevated; restart/reconnect as required. Confirm a
   harmless write from Explorer fails, reading remains possible, and internal
   disk writes work. Repeat for WPD with the supported vendor/Windows stack.
4. Roll back and verify writes work again. Test pre-existing restrictions and
   an externally changed value: rollback must report conflict, not overwrite it.
5. Verify disabled inventory, enumeration failures, unavailable server and
   unsupported platforms never display an effective block or clean inventory.

Automated tests use simulated registry operations; physical USB/WPD enforcement
requires the hardware checks above. No restrictions are applied to the development
computer by the test suite. Existing OCR/classification still inspects authorized
files through its current paths; unrestricted Explorer copies are not routed
through the classifier by this feature.

Windows references:
[Storage policies](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-storage),
[Removable Storage Access](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage).
