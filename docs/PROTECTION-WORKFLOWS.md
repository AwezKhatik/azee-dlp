# Simplified endpoint protection workflows

## Endpoint health

Open Endpoints > Health & protection. Five separate checks show the file-agent
heartbeat, endpoint OCR configuration, installed device-control service report,
classification/device policy synchronization, and latest stored inspection.
Statuses and report timestamps remain visible. Recent service reports do not
imply the per-user file watcher is running. OCR configured does not mean every
image was recognized; failed/partial inspection stays distinct from no findings.
Reports older than three minutes are stale for heartbeat/service readiness.

## Device protection profiles and endpoint groups

Administrators open Device protection profiles from Endpoints. Create a named
profile with inventory and USB/WPD settings, then create a group, review its
endpoint members and assign a profile. Assignment updates each member's existing
versioned device policy; the current device-control agent/service fetches it
normally. Saving does not prove Windows applied it or a transfer was blocked.

Only one group may contain an endpoint. Profile changes and historical restores
propagate atomically to linked members that have no individual override. An
individual device-policy edit becomes an override. Reapply a group explicitly
including overrides to return those endpoints to profile management. Reassigning
a group's profile is an explicit replacement of member settings. Stale edits
are rejected; reload and review before retrying.

Removing members or deleting a group retains their current Windows settings;
it does not silently remove restrictions. To remove owned restrictions, assign
Remove Azee restriction and confirm the endpoint result first. A profile in use
cannot be deleted. Revoked endpoints cannot receive policy changes.

Profiles configure **device controls only**. Existing content classification,
regex dictionaries, EDM/IDM, severity, policy scope and exceptions remain in the
Policies and Classification pages. Group assignment does not authorize scanning
new folders or enable unsupported transfer interception.

## Guided policy setup

In Policies, choose Guided policy setup:

1. Choose an existing protection template.
2. Select supported inspection channels. Discovery/folder activity observe;
   controlled copy and the managed gateway provide their existing enforcement.
3. Run matching and ordinary synthetic examples through the real simulation
   engine. Continue to the existing editor to review and save a disabled,
   audit-mode draft. The template's intended action and detection rules remain.

Simulation does not create an incident, save the policy, change endpoint
configuration, or demonstrate physical prevention. Advanced editing remains
available via Create policy and the existing editor/test tabs. Review pilot
findings before explicitly enabling enforcement on supported channels.

## Deployment

These dashboard/server features reuse current agent contracts. Signed managed
deployment remains a separate prerequisite-driven release workflow, described
in MANAGED-DEPLOYMENT.md. No signing certificate, trusted-device exception
enforcement, or software-signature verification result is fabricated.
