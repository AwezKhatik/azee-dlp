import { useEffect, useId, useState } from "react";
import type { ReactNode } from "react";
import { Info, Plus, RefreshCw } from "lucide-react";
import { api, date, list, send } from "./api";
import type { Row } from "./api";

const levels = ["public", "internal", "confidential", "restricted"] as const;
type Level = (typeof levels)[number];
export type LabelDraft = { id?: string; revision?: number; name: string; level: Level; externalIds: string; properties: string };
const blankLabel = (): LabelDraft => ({ name: "", level: "internal", externalIds: "", properties: "" });
const errorMessage = (error: unknown) => error instanceof Error ? error.message : "The request could not be completed.";

export function classificationLabelPayload(draft: LabelDraft): Row {
  const name = draft.name.trim();
  if (!name || name.length > 120) throw new Error("Enter a label name of 1–120 characters.");
  if (!levels.includes(draft.level)) throw new Error("Choose a supported classification level.");
  const external_ids = [...new Set(draft.externalIds.split(/\r?\n/).map(value => value.trim().toLowerCase()).filter(Boolean))];
  if (external_ids.length > 30) throw new Error("A label supports up to 30 external IDs.");
  if (external_ids.some(value => !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value))) throw new Error("External label IDs must be UUIDs, one per line.");
  const property_matches = draft.properties.split(/\r?\n/).filter(value => value.trim()).map(line => {
    const separator = line.indexOf("=");
    if (separator < 1 || !line.slice(separator + 1).trim()) throw new Error("Enter each property as Name=Value, one per line.");
    const property = { name: line.slice(0, separator).trim(), value: line.slice(separator + 1).trim() };
    if (!property.name || property.name.length > 128 || property.value.length > 256) throw new Error("Property names support 1–128 characters and values 1–256 characters.");
    return property;
  });
  if (property_matches.length > 30) throw new Error("A label supports up to 30 property mappings.");
  if (new Set(property_matches.map(property => JSON.stringify(property))).size !== property_matches.length) throw new Error("Remove duplicate property mappings.");
  if (draft.id && (!Number.isInteger(draft.revision) || (draft.revision || 0) < 1)) throw new Error("Reload this label before editing it.");
  return { name, level: draft.level, external_ids, property_matches, ...(draft.id ? { revision: draft.revision } : {}) };
}

export function metadataInspectionLabel(result: Row): string {
  if (result.status === "inspected" && !list(result.failures).length) return "Metadata inspected";
  if (result.status === "partial" || (result.status === "inspected" && list(result.failures).length)) return "Incomplete metadata inspection";
  if (result.status === "failed") return "Metadata inspection failed";
  if (result.status === "unsupported") return "Unsupported metadata format";
  return "Metadata inspection not reported";
}

function LabelInformation({ label, children }: { label: string; children: ReactNode }) {
  return <details className="info-help"><summary aria-label={`Information about ${label}`}><Info size={16} /></summary><div className="info-help-content">{children}</div></details>;
}

export function ClassificationLabels({ canEdit, canInspect = canEdit, onChanged }: { canEdit: boolean; canInspect?: boolean; onChanged?: () => void }) {
  const id = useId();
  const [catalog, setCatalog] = useState<Row | null>(null);
  const [draft, setDraft] = useState<LabelDraft>(blankLabel);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [history, setHistory] = useState<Row | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [inspection, setInspection] = useState<Row | null>(null);
  useEffect(() => {
    if (!canEdit) {setCatalog(null); setLoading(false); return;}
    let live = true;
    api("/classification-labels").then(value => { if (live) setCatalog(value); }).catch(reason => { if (live) setError(errorMessage(reason)); }).finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [canEdit]);
  async function refresh() {
    setLoading(true); setError("");
    try { setCatalog(await api("/classification-labels")); }
    catch (reason) { setError(errorMessage(reason)); }
    finally { setLoading(false); }
  }
  async function mutate(operation: () => Promise<unknown>, success: string) {
    setBusy(true); setError(""); setMessage("");
    try {
      await operation();
      setCatalog(await api("/classification-labels"));
      setDraft(blankLabel()); setConfirmDelete(false); setHistory(null); setInspection(null); setMessage(success); onChanged?.();
    } catch (reason) { setError(errorMessage(reason)); }
    finally { setBusy(false); }
  }
  function edit(label: Row) {
    setDraft({id: label.id, revision: label.revision, name: label.name, level: label.level, externalIds: (label.external_ids || []).join("\n"), properties: (label.property_matches || []).map((property: Row) => `${property.name}=${property.value}`).join("\n")});
    setConfirmDelete(false); setHistory(null); setMessage(""); setError("");
  }
  return <div className="classification-hub-content">
    <section className="panel" aria-labelledby={`${id}-catalog-heading`}>
      <div className="panel-head"><div className="help-heading"><h2 id={`${id}-catalog-heading`}>Classification label catalog</h2><LabelInformation label="classification label catalog">Map embedded Microsoft Information Protection label IDs or configured Office/PDF properties to your organization's classification levels. This is metadata interpretation, not Microsoft SDK signature verification, tenant authentication, decryption or proof that content is correctly classified. Anyone able to edit document metadata may forge a claim. Defining a label does not automatically label files or enable a policy action.</LabelInformation></div>{canEdit && <button type="button" className="button secondary" disabled={busy || loading} onClick={refresh}><RefreshCw size={16} />Refresh catalog</button>}</div>
      <div className="panel-body">
        {error && <p role="alert" className="error">{error}</p>}{message && <p role="status">{message}</p>}
        {loading && <p role="status">Loading label catalog…</p>}
        {!canEdit && <p className="muted">Administrators manage the private label catalog. Analysts can inspect document metadata below.</p>}
        {catalog && <div className="table-wrap" role="region" aria-label="Classification label catalog table" tabIndex={0}><table><thead><tr>{["Label", "Level", "Mappings", "Version", "Actions"].map(header => <th key={header} scope="col">{header}</th>)}</tr></thead><tbody>{list(catalog).map(label => <tr key={label.id}><td><strong>{label.name}</strong></td><td><span className="chip">{label.level}</span></td><td>{(label.external_ids || []).length} external ID(s) · {(label.property_matches || []).length} property match(es)<details><summary>View mappings</summary>{(label.external_ids || []).map((value: string) => <p key={value}><code>{value}</code></p>)}{(label.property_matches || []).map((property: Row, index: number) => <p key={index}><strong>{property.name}</strong>: {property.value}</p>)}</details></td><td>v{label.revision}<small>{date(label.updated_at)}</small></td><td>{canEdit ? <button type="button" className="button secondary" disabled={busy} onClick={() => edit(label)}>Edit {label.name}</button> : "Read only"}</td></tr>)}</tbody></table>{!list(catalog).length && <div className="empty"><h3>No labels configured</h3><p>Administrators can add mappings for supported embedded label claims.</p></div>}</div>}
        {canEdit && <form className="endpoint-management-form" onSubmit={event => {event.preventDefault(); mutate(async () => send(draft.id ? `/classification-labels/${encodeURIComponent(draft.id)}` : "/classification-labels", classificationLabelPayload(draft), draft.id ? "PUT" : "POST"), "Classification label saved.");}}>
          <div className="device-policy-actions"><h3>{draft.id ? `Edit label · v${draft.revision}` : "Add classification label"}</h3>{draft.id && <button className="button secondary" type="button" disabled={busy} onClick={() => {setDraft(blankLabel()); setHistory(null); setConfirmDelete(false);}}><Plus size={16} />New label</button>}</div>
          <div className="form-grid"><div className="field"><label htmlFor={`${id}-name`}>Label name</label><input id={`${id}-name`} required maxLength={120} disabled={busy} value={draft.name} onChange={event => setDraft({...draft, name: event.target.value})} /></div><div className="field"><label htmlFor={`${id}-level`}>Classification level</label><select id={`${id}-level`} disabled={busy} value={draft.level} onChange={event => setDraft({...draft, level: event.target.value as Level})}>{levels.map(level => <option key={level} value={level}>{level}</option>)}</select></div><div className="field"><label htmlFor={`${id}-external`}>External label IDs</label><textarea id={`${id}-external`} rows={4} disabled={busy} value={draft.externalIds} onChange={event => setDraft({...draft, externalIds: event.target.value})} aria-describedby={`${id}-external-help`} /><small id={`${id}-external-help`}>Up to 30 UUIDs, one per line. These identify embedded label claims.</small></div><div className="field"><label htmlFor={`${id}-properties`}>Property mappings</label><textarea id={`${id}-properties`} rows={4} disabled={busy} value={draft.properties} onChange={event => setDraft({...draft, properties: event.target.value})} aria-describedby={`${id}-property-help`} /><small id={`${id}-property-help`}>Up to 30 literal Name=Value pairs, one per line. Matching is case-sensitive; any matching pair qualifies.</small></div></div>
          {draft.id && <details className="endpoint-enrollment-help"><summary>Endpoint assignment command</summary><div className="endpoint-enrollment-help-body"><p>Catalog label ID: <code>{draft.id}</code>. Run on the endpoint with a newly rebuilt connector and an authorized file path. Enable persistent labeling to include valid tag IDs in subsequent inspection events.</p><pre>{`Azee-DLP-Connect.exe labels set --file "C:\\Authorized\\sample.txt" --level ${draft.level} --label-id ${draft.id}`}</pre></div></details>}
          <button type="submit" className="button primary" disabled={busy || !catalog}>{busy ? "Saving…" : "Save label"}</button>
          {draft.id && <details className="endpoint-enrollment-help"><summary>History & deletion</summary><div className="endpoint-enrollment-help-body"><button type="button" className="button secondary" disabled={busy} onClick={async () => {setBusy(true); setError(""); try {setHistory(await api(`/classification-labels/${encodeURIComponent(draft.id!)}/history`));} catch (reason) {setError(errorMessage(reason));} finally {setBusy(false);}}}>Load label history</button>{history && <ul>{list(history).map(label => <li key={label.revision}>v{label.revision} · {label.name} · {label.level} · {date(label.updated_at)}</li>)}</ul>}<label className="check-label"><input type="checkbox" disabled={busy} checked={confirmDelete} onChange={event => setConfirmDelete(event.target.checked)} />Confirm deletion of this label mapping</label><button type="button" className="button danger-fill" disabled={busy || !confirmDelete} onClick={() => mutate(() => api(`/classification-labels/${encodeURIComponent(draft.id!)}?revision=${draft.revision}`, {method: "DELETE"}), "Classification label deleted.")}>Delete label</button></div></details>}
        </form>}
      </div>
    </section>
    <section className="panel" aria-labelledby={`${id}-inspect-heading`}><div className="panel-head"><div className="help-heading"><h2 id={`${id}-inspect-heading`}>Inspect embedded label claims</h2><LabelInformation label="embedded label inspection">Upload only an authorized test document to your Azee-DLP server. This reads supported Office custom properties or PDF metadata; it does not OCR the document, verify Microsoft signatures, decrypt protected documents or establish that a label is genuine. Metadata absence is not a clean content scan. Unsupported structures and failures must remain explicit.</LabelInformation></div></div><div className="panel-body">
      {canInspect ? <form className="endpoint-management-form" onSubmit={async event => {
        event.preventDefault(); if (!file) return; setBusy(true); setError(""); setMessage(""); setInspection(null);
        try {const body = new FormData(); body.append("file", file); setInspection(await api("/classification-labels/inspect", {method: "POST", body}));}
        catch (reason) {setError(errorMessage(reason));} finally {setBusy(false);}
      }}><div className="field"><label htmlFor={`${id}-file`}>Office or PDF test document</label><input id={`${id}-file`} type="file" accept=".docx,.xlsx,.pptx,.pdf" disabled={busy} required onChange={event => {setFile(event.target.files?.[0] || null); setInspection(null);}} /></div><button type="submit" className="button secondary" disabled={busy || !file}>{busy ? "Inspecting…" : "Inspect metadata"}</button></form> : <p className="muted">Metadata inspection requires analyst or administrator access.</p>}
      {inspection && <div className="endpoint-enrollment-help-body"><div className="device-report-heading"><span className="chip">{metadataInspectionLabel(inspection)}</span><strong>Untrusted claims · authenticity not verified</strong></div><p>Source: {inspection.source === "native_office" ? "Office document properties" : inspection.source === "pdf_metadata" ? "PDF metadata" : "Unknown"} · Catalog revision {inspection.catalog_revision ?? "not reported"}</p>{list(inspection.failures).length > 0 && <ul role="status">{list(inspection.failures).map((failure, index) => <li key={index}>{failure.code || "Unspecified metadata inspection failure"}</li>)}</ul>}
        <h3>Mapped classifications</h3>{list(inspection.mapped_labels).length ? <ul>{list(inspection.mapped_labels).map(label => <li key={label.id}>{label.name} · {label.level} · v{label.revision}</li>)}</ul> : <p>No configured labels matched. This is not a clean content inspection.</p>}
        <details><summary>View extracted claims ({list(inspection.claims).length})</summary><ul>{list(inspection.claims).map((claim, index) => <li key={index}>{claim.provider === "microsoft_information_protection" ? "Microsoft Information Protection claim" : "Configured property claim"}: {claim.name || claim.label_id || "Unnamed"} · {claim.enabled ? "Enabled claim" : "Disabled claim"}{claim.label_id && <small> {claim.label_id}</small>}</li>)}</ul>{!list(inspection.claims).length && <p>No supported embedded label claims found.</p>}</details>
      </div>}
    </div></section>
  </div>;
}
