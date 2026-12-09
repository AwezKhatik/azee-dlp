# EDM source integration

The existing refresh receiver, exporter, dataset-scoped credentials, row-count
guards, version history and rollback are documented in [Scheduled EDM refresh](EDM-REFRESH.md).
The Windows loopback test ran the exporter and observed the linked policy
enforce a newly imported record under the same policy ID. See
[Windows EDM verification](EDM-WINDOWS-VERIFICATION.md).

Phase 2 requires an approved source and export owner. Use a complete atomic CSV
snapshot, preserve source time, and invoke the existing exporter with the
credential injected by the scheduler's secret store. Record last success,
dataset version, and stale status. Use approved synthetic canary records to
confirm a valid pair matches and cross-record combinations fail before activation.
Automated activation canaries and the production source schedule remain pending.
