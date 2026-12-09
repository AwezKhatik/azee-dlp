import { useEffect, useId, useState } from "react";
import { api, send } from "./api";
import type { Row } from "./api";

export function IDMDiagnostics({ finding }: { finding: Row }) {
  const d = finding.diagnostics;
  if (!d) return null;
  return <details><summary>Matching diagnostics</summary><p>{d.matching_passages} qualifying passages; {finding.matched_chars} normalized characters. Minimum passage: {d.minimum_chars} characters. Excluded passages found in inspected content: {d.exclusion_matches}. Algorithm: {d.algorithm}.</p></details>;
}

export function IDMControls({ canEdit }: { canEdit: boolean }) {
  const fieldId = useId();
  const [isError, setIsError] = useState(false);
  const [controls, setControls] = useState<Row | null>(null);
  const [name, setName] = useState("");
  const [text, setText] = useState("");
  const [keep, setKeep] = useState(3);
  const [preview, setPreview] = useState<Row | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const load = async () => setControls(await api("/idm-controls"));
  useEffect(() => { load().catch(e => { setIsError(true); setMessage(String(e)); }); }, []);
  async function save(remove?: string) {
    if (!controls) return;
    setBusy(true); setMessage(""); setIsError(false);
    try {
      const result = await send("/idm-controls", { version: controls.version, retain_names: controls.exclusions.filter((e: Row) => e.name !== remove).map((e: Row) => e.name), exclusions: remove ? [] : [{ name, text }] }, "PUT");
      setControls(result); setText(""); setName(""); setMessage("Exclusions saved; linked policies versioned.");
    } catch (e) { setIsError(true); setMessage(String(e)); } finally { setBusy(false); }
  }
  async function prune(apply: boolean) {
    setBusy(true); setMessage(""); setIsError(false);
    try { setPreview(await send("/idm-controls/retention", { apply, keep_versions: keep })); }
    catch (e) { setIsError(true); setMessage(String(e)); } finally { setBusy(false); }
  }
  return <section className="panel idm-controls" aria-labelledby={`${fieldId}-heading`}>
    <div className="panel-head"><h2 id={`${fieldId}-heading`}>IDM accuracy & retention</h2></div>
    <div className="panel-body">
      <div className="idm-settings-meta">
        <details className="idm-information"><summary>Information</summary><p>Exclusions apply to all protected references. Only sufficiently long fingerprint-matched passages are excluded. Short fragments cannot bridge an excluded passage. Original reference files and pasted exclusion text are not retained; names and keyed fingerprints are stored. Use specific boilerplate: excluding sensitive content reduces protection. Retention preserves current and historically referenced versions; encrypted evidence conservatively prevents pruning.</p></details>
        <span className="idm-controls-version">Controls version: {controls?.version ?? "Loading"}</span>
      </div>
      {message && <p className="idm-message" role={isError ? "alert" : "status"}>{message}</p>}
      <section className="idm-exclusions" aria-labelledby={`${fieldId}-exclusions`}>
        <h3 id={`${fieldId}-exclusions`}>Boilerplate exclusions</h3>
        {!!controls?.exclusions.length && <ul className="idm-exclusion-list">{controls.exclusions.map((e: Row) => <li key={e.name}><span>{e.name} - {e.normalized_length} characters</span>{canEdit && <button type="button" className="text-button" disabled={busy} onClick={() => save(e.name)} aria-label={`Remove exclusion ${e.name}`}>Remove</button>}</li>)}</ul>}
        {canEdit && <form className="idm-exclusion-form" onSubmit={e => { e.preventDefault(); save(); }}>
          <div className="idm-field"><label htmlFor={`${fieldId}-name`}>Boilerplate name</label><input id={`${fieldId}-name`} required maxLength={120} value={name} onChange={e => setName(e.target.value)} /></div>
          <div className="idm-field"><label htmlFor={`${fieldId}-passage`}>Boilerplate passage</label><textarea id={`${fieldId}-passage`} required minLength={80} maxLength={50000} value={text} onChange={e => setText(e.target.value)} /></div>
          <button className="button secondary" disabled={busy || !controls}>Add global exclusion</button>
        </form>}
      </section>
      {canEdit && <section className="idm-retention" aria-labelledby={`${fieldId}-retention`}>
        <h3 id={`${fieldId}-retention`}>Reference retention</h3>
        <div className="idm-retention-form">
          <div className="idm-field"><label htmlFor={`${fieldId}-keep`}>Minimum recent reference versions to keep</label><input id={`${fieldId}-keep`} type="number" min={1} max={1000} value={keep} onChange={e => { setKeep(Number(e.target.value)); setPreview(null); }} /></div>
          <button type="button" className="button secondary" disabled={busy} onClick={() => prune(false)}>Preview retention</button>
        </div>
        {preview && <div className="idm-retention-preview"><p role="status">{preview.eligible_count} eligible; {preview.retained_count} retained.{preview.opaque_evidence_preserved && " Encrypted evidence preserves all versions."}</p><button type="button" className="button secondary" disabled={busy || !preview.eligible_count || preview.applied} onClick={() => prune(true)}>Prune eligible inactive indexes</button></div>}
      </section>}
    </div>
  </section>;
}
