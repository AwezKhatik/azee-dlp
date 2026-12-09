# Organization-managed Windows deployment

Current deployment provides a combined offline OCR/agent package with one-time
device-service installation. Device settings can be assigned using reusable
device protection profiles and endpoint groups. File classification policies
remain in the existing Policies page. Do not treat a device profile as a
content-policy assignment or an expansion of authorized file-monitoring roots.

## Signed enterprise rollout prerequisites

The project does not include an organization code-signing identity. No release
is described as signed. Before deploying through Intune, Group Policy or another
organization manager, provision a trusted signing certificate/build identity,
test a dedicated Windows pilot, and define upgrade/rollback ownership.

The current personalized connector appends an enrollment overlay to the EXE.
Signing a base EXE and modifying it afterward is not a valid release-signing
workflow. A signed managed package must use a reviewed immutable launcher with
separate authenticated bootstrap data, or sign each final personalized artifact
in a protected signing pipeline. Do not expose a signing private key through
the dashboard or an agent package. The service binary can be signed before its
digest is included in a combined download; sign before computing/pinning hashes.

Enrollment tokens remain expiring and single use. A generic reusable MSI must
not embed the same token for many endpoints. Managed rollout requires per-device
bootstrap provisioning or an independently designed authenticated enrollment
broker. Service installation requires administrator authorization; OCR parsing
stays outside the LocalSystem device-control service.

## Pilot validation

Confirm installation, reboot startup, service configuration/credential ACLs,
offline behavior, revocation, update recovery, and uninstall restoration. Test
actual USB/WPD writes separately from document classification. Begin content
policies in audit mode and review the pilot's real findings before enforcement.
Discovery observes authorized locations; managed transfers/gateway enforce only
their controlled paths. Unsupported channels remain visible as unsupported.

Use unique endpoint credentials, preserve versioned audit records, and confirm
that stale/offline health does not appear as verified protection. Device group
assignment is an administrative change affecting all selected endpoints; review
members and profile settings before saving. Existing individual overrides must
be explicitly reset before a profile takes control of those endpoints again.
