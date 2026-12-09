import { useEffect, useState } from "react";
import { api, date, send } from "./api";
import type { Row } from "./api";

export default function EDMRefresh({ id, onChanged }: { id: string; onChanged: () => void }) {
  const path = `/edm-datasets/${encodeURIComponent(id)}/refresh`;
  const [state, setState] = useState<Row | null>(null);
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [versions, setVersions] = useState<Row[]>([]);
  const [restoreVersion, setRestoreVersion] = useState("");
  useEffect(() => {
    let active = true;
    api(path).then(value => { if (active) setState(value); })
      .catch(reason => { if (active) setError(reason.message); });
    return () => { active = false; };
  }, [path]);
  return <div className="modal-body">
    {error && <p role="alert">{error}</p>}
    {state && <form onSubmit={async event => {
      event.preventDefault();
      setBusy(true);
      setError("");
      try {
        const result = await send(path, {
          enabled: !!state.enabled, minimum_rows: state.minimum_rows ?? 1,
          max_drop_percent: state.max_drop_percent ?? 20, freshness_hours: state.freshness_hours ?? 24,
        }, "PUT");
        setToken(result.token || "");
        setState(result);
        onChanged();
      } catch (reason) {
        setError(reason instanceof Error ? reason.message : "Refresh settings failed");
      } finally { setBusy(false); }
    }}>
      <p>Active version {state.active_version} · {state.stale ? "Stale" : state.enabled ? "Within freshness target" : "Refresh disabled"}</p>
      <p>Last attempt {date(state.last_attempt)} · Last success {date(state.last_success)}</p>
      {state.source_timestamp && <p>Source snapshot {date(state.source_timestamp)}</p>}
      {state.last_error && <p role="status">{state.last_error}</p>}
      <label className="check-label"><input type="checkbox" checked={!!state.enabled}
        onChange={e => setState({ ...state, enabled: e.target.checked })}/>Accept scheduled CSV refreshes</label>
      <div className="form-grid">
        {([["minimum_rows", "Minimum records", 1, 10000, 1], ["max_drop_percent", "Maximum record drop (%)", 0, 100, 20],
          ["freshness_hours", "Freshness target (hours)", 1, 8760, 24]] as const).map(([key, label, min, max, fallback]) =>
          <label key={key} className="field">{label}<input type="number" required min={min} max={max} value={state[key] ?? fallback}
            onChange={e => setState({ ...state, [key]: Number(e.target.value) })}/></label>)}
      </div>
      <button className="button primary" disabled={busy}>{state.enabled ? "Save and issue credential" : "Save and revoke credential"}</button>
    </form>}
    {token && <label className="field">Refresh credential · Copy now. Issuing another credential revokes this one.
      <input readOnly value={token} onFocus={event => event.target.select()}/></label>}
    {state && <details onToggle={async event => {
      if (!event.currentTarget.open) return;
      try {
        const dataset = await api(`/edm-datasets/${encodeURIComponent(id)}`);
        setVersions(dataset.versions.filter((version: Row) => version.version < state.active_version));
      } catch (reason) { setError(reason instanceof Error ? reason.message : "Version history could not load"); }
    }}><summary>Restore a previous version</summary>
      <p>Restoring publishes a new version and updates linked policies.</p>
      <form onSubmit={async event => {
        event.preventDefault();
        setBusy(true);
        setError("");
        try {
          const data = new FormData();
          data.append("version", restoreVersion);
          data.append("expected_version", String(state.active_version));
          await api(`/edm-datasets/${encodeURIComponent(id)}/rollback`, { method: "POST", body: data });
          setState(await api(path));
          setRestoreVersion("");
          onChanged();
        } catch (reason) { setError(reason instanceof Error ? reason.message : "Restore failed"); }
        finally { setBusy(false); }
      }}>
        <label className="field">Version<select value={restoreVersion} onChange={event => setRestoreVersion(event.target.value)}>
          <option value="">Choose an earlier version</option>
          {versions.map(version => <option key={version.version} value={version.version}>v{version.version} · {version.row_count} records</option>)}
        </select></label>
        <button className="button secondary" disabled={busy || !restoreVersion}>Restore selected version</button>
      </form>
    </details>}
    <details><summary>Exporter setup</summary><p>Send multipart CSV snapshots to <code>/api{path}</code> with the dataset bearer credential, import ID, and source timestamp. Schedule the exporter on the machine that produces the approved CSV.</p></details>
  </div>;
}
