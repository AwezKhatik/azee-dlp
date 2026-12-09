# Scheduled EDM refresh

Open **Classification → Data Library → EDM datasets → Refresh setup** as an
administrator. Set the minimum record count, maximum drop from the current
dataset, and freshness target. Save to issue a dataset-specific bearer
credential. Save again to rotate it, or disable refresh and save to revoke it.
Store the credential in the exporter account's approved secret store.

Schedule an approved full CSV export. Publish the completed export atomically
and preserve its actual snapshot time as the file modification time. After the
export succeeds, run the following command with `AZEE_EDM_REFRESH_TOKEN`
injected into the process environment by the scheduler or secret store.

```text
python scripts/push_edm_refresh.py https://dlp.example.org DATASET_UUID PATH_TO_EXPORT.csv
```

Use the dashboard API origin. The agent-only gateway does not serve this API.
For a same-machine trial, the exporter also accepts HTTP on loopback.
The script runs once and exits nonzero on failure. Configure retries and the
execution interval in your scheduler. It sends the same import ID when retried
with the same snapshot bytes and file modification time.

The receiver validates the file against the existing field mapping and dataset
limits. It rejects empty, malformed, stale and excessively reduced snapshots.
The last working index remains active on rejection. Successful activation
creates a version and updates linked policies in one transaction. Authorized
retries return the recorded result for the most recent 100 import IDs. Older
snapshots remain ineligible for activation after their retry record expires.

Reopen **Refresh setup** to see the latest recorded attempt, successful source
timestamp, freshness status, and rejection reason. Choose an earlier version
under **Restore a previous version** to publish its index as a new revision.
For a legitimate large drop, review the export and use the existing manual
replacement workflow or adjust the configured guards before submitting a new
snapshot. Raw CSV rows and the refresh credential are omitted from status and
audit responses. The token is shown when issued and stored as a hash.

This implementation provides a push receiver and a scheduler-ready exporter.
Source-system integration and scheduling depend on your approved export host.
Automated known-record canaries are a separate follow-up. The integration
tests exercise matching, cross-record rejection, import rejection and rollback.

## Rebuild with updated normalization

Use **Replace CSV → Change normalization or uniqueness** to rebuild an index
from a complete source snapshot while keeping its protected columns and policy
links. **Numeric identifier with fullwidth digits** accepts ASCII and fullwidth
forms of 0–9 and the existing space and hyphen separators. Leading zeros remain
part of the identifier. A shorter ID within a longer numeric run does not
qualify. Separate adjacent numeric identifiers with an unambiguous delimiter.

Enable **Require unique values** only on fields expected to identify one record.
An import fails if any two rows have the same normalized value for such a field,
including equivalent ASCII and fullwidth spellings. Repeatable fields such as
customer names can keep the option off. Scheduled refresh uses the active
version's mapping. A rejected rebuild or refresh leaves that version active.
