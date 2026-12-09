import { useEffect, useId, useState } from "react";
import type { ReactNode } from "react";
import { api, list, policyPayload, send } from "./api";
import type { Row } from "./api";
import { extractionFailureLabel, ocrAttemptLabel, scanLabel } from "./extraction";
import SampleHighlights from './SampleHighlights';

export const validationChannels = ["managed_transfer", "file_watch", "discovery", "upload_gateway"] as const;
type Method = "policy" | "definition" | "dictionary" | "pattern" | "detector" | "edm" | "idm";
export type ValidationSelection = {
  method: Method; selectedId: string; keywordMatch: "substring" | "whole_term";
  pattern: string; validator: string; context: string; exclusions: string;
  minMatches: number; distance: number; direction: string; contextMatch: string;
  primaryField: string; supportingFields: string[]; minSupporting: number; proximity: number; minChars: number;
};
export type ValidationCatalogs = { policies: Row[]; categories: Row[]; detectors: Row[]; datasets: Row[]; documents: Row[] };
const emptyCatalogs: ValidationCatalogs = { policies: [], categories: [], detectors: [], datasets: [], documents: [] };
const terms = (text: string) => [...new Set(text.split(/\r?\n/).map(term => term.trim()).filter(Boolean))];
const errorMessage = (failure: unknown) => failure instanceof Error ? failure.message : "The test could not be completed.";

export function validationPolicy(selection: ValidationSelection, catalogs: ValidationCatalogs): Row {
  const policy: Row = { name: "Classification validation — simulation", enabled: true, priority: 100,
    mode: "audit", action: "audit", severity: "medium", conditions: { match: "any" } };
  const required = (values: Row[], label: string) => {
    const value = values.find(item => item.id === selection.selectedId);
    if (!value) throw new Error(`Select ${label} before running the test.`);
    return value;
  };
  switch (selection.method) {
    case "policy": {
      const selected = required(catalogs.policies, "a saved policy");
      if (selected.exact_match_count > 0) throw new Error("This policy contains legacy write-only exact values that cannot be reconstructed in a draft simulation. Test a structured EDM dataset or another policy instead.");
      return policyPayload(selected);
    }
    case "definition": {
      const definitions = catalogs.categories.flatMap(category => (category.definitions || []).filter((item: Row) => item.enabled !== false && category.enabled !== false));
      const selected = required(definitions, "a sensitive data type");
      policy.custom_patterns = policyPayload({ custom_patterns: [{ ...selected, source_definition_id: selected.id }] }).custom_patterns;
      break;
    }
    case "dictionary": {
      const selected = required(catalogs.categories.filter(category => category.enabled !== false), "a dictionary");
      policy.keywords = selected.keywords || [];
      if (!policy.keywords.length) throw new Error("The selected dictionary has no entries. Add entries before testing.");
      policy.keyword_match = selection.keywordMatch;
      policy.keyword_exclusions = terms(selection.exclusions);
      policy.keyword_exclusion_distance = selection.distance;
      break;
    }
    case "pattern": {
      if (!selection.pattern.trim() || selection.pattern.length > 256) throw new Error("Enter an RE2 pattern of 1–256 characters.");
      if (!Number.isInteger(selection.minMatches) || selection.minMatches < 1 || selection.minMatches > 100) throw new Error("Minimum matches must be a whole number from 1 to 100.");
      if (!Number.isInteger(selection.distance) || selection.distance < 0 || selection.distance > 1000) throw new Error("Context distance must be a whole number from 0 to 1,000.");
      const context = terms(selection.context), exclusions = terms(selection.exclusions);
      if (context.length > 20 || exclusions.length > 20 || [...context, ...exclusions].some(term => term.length > 80)) throw new Error("Context and exclusions each support up to 20 terms of 1–80 characters.");
      policy.custom_patterns = [{ name: "Ad-hoc pattern", pattern: selection.pattern, validator: selection.validator,
        context_keywords: context, context_excluded_keywords: exclusions, context_distance: selection.distance,
        context_direction: selection.direction, context_match: selection.contextMatch, min_matches: selection.minMatches }];
      break;
    }
    case "detector": policy.conditions.detectors = [required(catalogs.detectors, "a built-in detector").id]; break;
    case "edm": {
      const dataset = required(catalogs.datasets.filter(item => item.enabled), "an enabled EDM dataset");
      const fields = (dataset.schema || []).map((field: Row) => field.name);
      if (!fields.includes(selection.primaryField)) throw new Error("Select a primary protected field.");
      if (selection.supportingFields.some(field => !fields.includes(field) || field === selection.primaryField) || new Set(selection.supportingFields).size !== selection.supportingFields.length) throw new Error("Choose unique supporting fields different from the primary field.");
      if (!Number.isInteger(selection.minSupporting) || selection.minSupporting < 0 || selection.minSupporting > selection.supportingFields.length) throw new Error("The minimum supporting fields must fit the selected combination.");
      if (!Number.isInteger(selection.proximity) || selection.proximity < 0 || selection.proximity > 1000) throw new Error("EDM proximity must be a whole number from 0 to 1,000.");
      policy.edm_rules = [{ dataset_id: dataset.id, primary_field: selection.primaryField, supporting_fields: selection.supportingFields, min_supporting_fields: selection.minSupporting, proximity: selection.proximity }];
      break;
    }
    case "idm": {
      const document = required(catalogs.documents.filter(item => item.enabled), "an enabled protected document");
      if (!Number.isInteger(selection.minChars) || selection.minChars < 80 || selection.minChars > 10000) throw new Error("Minimum passage length must be a whole number from 80 to 10,000.");
      policy.protected_document_ids = [document.id]; policy.idm_min_chars = selection.minChars;
      if (document.file_sha256 || document.sha256) policy.fingerprints = [document.file_sha256 || document.sha256];
      break;
    }
  }
  return policy;
}

export function validationResultStatus(result: Row): string {
  if (result.inspection_complete !== true || ["failed", "partial", "unsupported"].includes(result.scan_status)) return "Incomplete inspection — do not interpret as clean";
  return result.matched ? "Complete inspection — matching conditions detected" : "Complete inspection — no matching conditions";
}

export function validationFilePayload(file: File, policy: Row, channel: string, context: Row): FormData {
  if (!file.size || file.size > 16 * 1024 * 1024) throw new Error("Choose a nonempty test file no larger than 16 MiB.");
  if (!(validationChannels as readonly string[]).includes(channel)) throw new Error("Choose a supported inspection channel.");
  const body = new FormData(); body.append("file", file); body.append("policy", JSON.stringify(policy)); body.append("channel", channel); body.append("context", JSON.stringify(context));
  return body;
}

function Field({ label, hint, children }: { label: string; hint?: string; children: (id: string) => ReactNode }) {
  const id = useId(); return <div className="field"><label htmlFor={id}>{label}</label>{children(id)}{hint && <small>{hint}</small>}</div>;
}
function Info({ title, children }: { title: string; children: ReactNode }) {
  return <details className="info-help"><summary aria-label={`Information about ${title}`} title={title}>ⓘ</summary><div className="info-help-content">{children}</div></details>;
}
function InspectionCoverage({ result }: { result: Row }) {
  const report = result.extraction_summary || result.extraction;
  if (!report) return null;
  const coverage = report.coverage || {};
  const counts = [["Pages", "pages"], ["Images", "images"], ["Frames", "frames"], ["Content units", "units"]];
  const status = scanLabel(result.scan_status, report.inspection_status);
  return <details open={result.inspection_complete !== true}>
    <summary>Inspection coverage and errors</summary>
    <p>{status} · {ocrAttemptLabel(report)}</p>
    <dl>{counts.map(([label, key]) => {
      const total = coverage[`${key}_total`];
      const scanned = coverage[`${key}_scanned`];
      return total > 0 && typeof scanned === "number"
        ? <div key={key}><dt>{label}</dt><dd>{scanned} inspected, {Math.max(0, total - scanned)} unscanned</dd></div>
        : null;
    })}</dl>
    {(report.failures || []).map((failure: Row, index: number) =>
      <p key={index}>{extractionFailureLabel(failure.code || "extraction_failed")}<Source location={failure} /></p>)}
  </details>;
}

function Source({ location }: { location: Row }) {
  const source = location.source || {};
  return <small>{[source.file, source.part, source.page && `Page ${source.page}`, source.slide && `Slide ${source.slide}`, source.frame && `Frame ${source.frame}`, location.method, typeof location.confidence === "number" && `Confidence ${Math.round(location.confidence * 100)}%`].filter(Boolean).join(" · ") || "Source location unavailable"}</small>;
}

export default function ClassificationValidation({ canTest, refresh = 0, classification }: { canTest: boolean; refresh?: number; classification?: Row }) {
  const [catalogs, setCatalogs] = useState<ValidationCatalogs>(emptyCatalogs), [loading, setLoading] = useState(true), [error, setError] = useState("");
  const [reload, setReload] = useState(0), [busy, setBusy] = useState(false), [result, setResult] = useState<Row | null>(null);
  const [selection, setSelection] = useState<ValidationSelection>({ method: "definition", selectedId: "", keywordMatch: "whole_term", pattern: "", validator: "none", context: "", exclusions: "", minMatches: 1, distance: 100, direction: "both", contextMatch: "any", primaryField: "", supportingFields: [], minSupporting: 0, proximity: 100, minChars: 120 });
  const [inputMode, setInputMode] = useState<"text" | "file">("text"), [text, setText] = useState(""), [file, setFile] = useState<File | null>(null);
  const [channel, setChannel] = useState<string>("managed_transfer"), [filename, setFilename] = useState("simulation.txt"), [destination, setDestination] = useState("");
  const [username, setUsername] = useState(""), [groups, setGroups] = useState(""), [application, setApplication] = useState(""), [endpointId, setEndpointId] = useState("");
  const [expected, setExpected] = useState<"either" | "match" | "no_match">("either");
  const update = (patch: Partial<ValidationSelection>) => { setSelection(current => ({ ...current, ...patch })); setResult(null); setError(""); };
  const changed = (work: () => void) => { work(); setResult(null); setError(""); };
  useEffect(() => {
    if (!canTest) { setLoading(false); return; }
    let active = true; setLoading(true); setError(""); setResult(null);
    Promise.all([api("/policies"), api("/classification-library"), api("/detectors"), api("/edm-datasets"), api("/protected-documents")]).then(([policies, library, detectors, datasets, documents]) => {
      if (active) setCatalogs({ policies: list(policies), categories: library.categories || [], detectors: list(detectors), datasets: list(datasets), documents: list(documents) });
    }).catch(failure => { if (active) setError(errorMessage(failure)); }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [canTest, refresh, reload]);
  if (!canTest) return <section className="panel"><div className="panel-body"><h2>Test & validate</h2><p>Administrator or analyst access is required to submit classification test content.</p></div></section>;
  const definitions = catalogs.categories.flatMap(category => (category.definitions || []).filter((item: Row) => item.enabled !== false && category.enabled !== false).map((definition: Row) => ({ ...definition, category_name: category.name })));
  const options = selection.method === "policy" ? catalogs.policies : selection.method === "definition" ? definitions : selection.method === "dictionary" ? catalogs.categories.filter(item => item.enabled !== false) : selection.method === "detector" ? catalogs.detectors : selection.method === "edm" ? catalogs.datasets.filter(item => item.enabled) : catalogs.documents.filter(item => item.enabled);
  const selected = options.find(item => item.id === selection.selectedId);
  const run = async () => {
    setBusy(true); setError(""); setResult(null);
    try {
      const policy = classification
        ? policyPayload({ ...classification.policy, name: classification.name, enabled: true, mode: "audit", action: "audit" })
        : validationPolicy(selection, catalogs);
      const context = { destination, username, groups: terms(groups), application, endpoint_id: endpointId };
      if (inputMode === "file") {
        if (!file) throw new Error("Choose a test document or image.");
        setResult(await api("/classification/test-file", { method: "POST", body: validationFilePayload(file, policy, channel, context) }));
      } else {
        if (!text.trim()) throw new Error("Enter synthetic sample text to inspect.");
        if (text.length > 1024 * 1024) throw new Error("The sample exceeds the 1 MiB text limit.");
        setResult(await send("/policies/test", { policy, text, filename, channel, ...context }));
      }
    } catch (failure) { setError(errorMessage(failure)); } finally { setBusy(false); }
  };
  return <div className="classification-validation">
    <section className="panel"><div className="panel-head"><h2>Test & validate</h2><button type="button" className="button secondary" disabled={loading || busy} onClick={() => setReload(value => value + 1)}>Refresh test catalog</button></div><div className="panel-body">
      <p>Simulate classification using synthetic text or a supported document. This does not save a policy, create an incident, forward a file or perform endpoint enforcement.</p>
      <Info title="Testing scope">Saved policies retain their configured detection combinations and scope. Ad-hoc method tests use an audit-only simulation. File tests use the configured extraction/OCR runtime and incomplete-scan settings; text tests do not exercise OCR or whole-file fingerprints. Test both matching and nonmatching examples. A result here does not establish that a physical endpoint intercepts a transfer.</Info>
      {loading && <p role="status">Loading current classification configuration…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      <form onSubmit={event => { event.preventDefault(); void run(); }}><fieldset disabled={busy || loading} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}><legend>Choose what to test</legend>
        {classification && <p>Classification test · {classification.name}</p>}
        {!classification && <div className="form-grid">
          <Field label="Test target">{id => <select id={id} value={selection.method} onChange={event => update({ method: event.target.value as Method, selectedId: "", primaryField: "", supportingFields: [], minSupporting: 0 })}><option value="definition">Sensitive data type / classifier</option><option value="dictionary">Dictionary</option><option value="pattern">Ad-hoc regex, validator and context</option><option value="detector">Built-in detector</option><option value="edm">EDM field combination</option><option value="idm">Protected document fingerprint</option><option value="policy">Saved policy simulation</option></select>}</Field>
          {selection.method !== "pattern" && <Field label="Selected configuration">{id => <select id={id} required value={selection.selectedId} onChange={event => update({ selectedId: event.target.value, primaryField: "", supportingFields: [], minSupporting: 0 })}><option value="">Choose explicitly…</option>{options.map(option => <option key={option.id} value={option.id}>{option.name || option.label}{option.category_name ? ` · ${option.category_name}` : ""}{option.enabled === false ? " · Disabled" : ""}</option>)}</select>}</Field>}
        </div>
        }
        {selected && <p className="muted">{selected.description || selected.classification || selected.name || selected.label}{selection.method === "policy" && ` · Configured action: ${selected.action} · ${selected.mode} mode`}</p>}
        {selection.method === "policy" && selected?.enabled === false && <p role="status">This policy is disabled. The simulation preserves that state, so it will not match.</p>}
        {selection.method === "dictionary" && <div className="form-grid"><Field label="Term matching">{id => <select id={id} value={selection.keywordMatch} onChange={event => update({ keywordMatch: event.target.value as ValidationSelection["keywordMatch"] })}><option value="whole_term">Whole term / phrase</option><option value="substring">Substring</option></select>}</Field><Field label="Excluded nearby terms" hint="One per line; matching ignores case.">{id => <textarea id={id} rows={2} value={selection.exclusions} onChange={event => update({ exclusions: event.target.value })} />}</Field><Field label="Exclusion distance (characters)">{id => <input id={id} type="number" min={0} max={1000} step={1} value={selection.distance} onChange={event => update({ distance: Number(event.target.value) })} />}</Field></div>}
        {selection.method === "pattern" && <>
          <Field label="RE2 regular expression" hint="Case-insensitive matching. Lookaround and backreferences are unsupported.">{id => <textarea id={id} required rows={3} maxLength={256} value={selection.pattern} onChange={event => update({ pattern: event.target.value })} />}</Field>
          <div className="form-grid"><Field label="Candidate validator">{id => <select id={id} value={selection.validator} onChange={event => update({ validator: event.target.value })}><option value="none">None</option><option value="luhn">Payment card — Luhn</option><option value="ssn">US SSN ranges</option><option value="ipv4">IPv4 ranges</option></select>}</Field><Field label="Minimum qualifying matches">{id => <input id={id} type="number" min={1} max={100} step={1} value={selection.minMatches} onChange={event => update({ minMatches: Number(event.target.value) })} />}</Field></div>
          <details><summary>Context and exclusions</summary><div className="form-grid"><Field label="Required nearby terms">{id => <textarea id={id} rows={3} value={selection.context} onChange={event => update({ context: event.target.value })} />}</Field><Field label="Excluded nearby terms">{id => <textarea id={id} rows={3} value={selection.exclusions} onChange={event => update({ exclusions: event.target.value })} />}</Field><Field label="Context distance (characters)">{id => <input id={id} type="number" min={0} max={1000} step={1} value={selection.distance} onChange={event => update({ distance: Number(event.target.value) })} />}</Field><Field label="Context combination">{id => <select id={id} value={selection.contextMatch} onChange={event => update({ contextMatch: event.target.value })}><option value="any">Any term</option><option value="all">All terms</option></select>}</Field><Field label="Context direction">{id => <select id={id} value={selection.direction} onChange={event => update({ direction: event.target.value })}><option value="both">Before or after</option><option value="before">Before</option><option value="after">After</option></select>}</Field></div></details>
        </>}
        {selection.method === "edm" && selected && <>
          <p>Matching uses the same protected record. Dataset values and hashes are not displayed.</p><div className="form-grid">
            <Field label="Primary protected field">{id => <select id={id} required value={selection.primaryField} onChange={event => update({ primaryField: event.target.value, supportingFields: [], minSupporting: 0 })}><option value="">Choose primary field…</option>{(selected.schema || []).map((field: Row) => <option key={field.name} value={field.name}>{field.name}</option>)}</select>}</Field>
            <Field label="Minimum supporting fields">{id => <input id={id} type="number" min={0} max={selection.supportingFields.length} step={1} value={selection.minSupporting} onChange={event => update({ minSupporting: Number(event.target.value) })} />}</Field><Field label="Maximum field proximity (characters)">{id => <input id={id} type="number" min={0} max={1000} step={1} value={selection.proximity} onChange={event => update({ proximity: Number(event.target.value) })} />}</Field>
          </div><fieldset><legend>Supporting fields</legend><div className="inline">{(selected.schema || []).filter((field: Row) => field.name !== selection.primaryField).map((field: Row) => <label className="check-label" key={field.name}><input type="checkbox" checked={selection.supportingFields.includes(field.name)} onChange={() => { const supportingFields = selection.supportingFields.includes(field.name) ? selection.supportingFields.filter(value => value !== field.name) : [...selection.supportingFields, field.name]; update({ supportingFields, minSupporting: Math.min(selection.minSupporting, supportingFields.length) }); }} />{field.name}</label>)}</div></fieldset>
        </>}
        {selection.method === "idm" && <><Field label="Minimum matching passage length (characters)">{id => <input id={id} type="number" min={80} max={10000} step={1} value={selection.minChars} onChange={event => update({ minChars: Number(event.target.value) })} />}</Field><p className="muted">Text tests evaluate extracted-text passages. File tests can also evaluate an available complete-file hash. Global boilerplate controls remain active.</p></>}
        <div className="form-grid"><Field label="Input type">{id => <select id={id} value={inputMode} onChange={event => changed(() => setInputMode(event.target.value as "text" | "file"))}><option value="text">Synthetic text</option><option value="file">Document or image — extraction / OCR</option></select>}</Field><Field label="Inspection channel">{id => <select id={id} value={channel} onChange={event => changed(() => setChannel(event.target.value))}>{validationChannels.map(value => <option key={value} value={value}>{value}</option>)}</select>}</Field></div>
        {inputMode === "text" ? <><Field label="Sample text" hint="Use synthetic examples. Do not paste unrelated confidential data.">{id => <textarea id={id} required rows={7} maxLength={1024 * 1024} value={text} onChange={event => changed(() => setText(event.target.value))} />}</Field><Field label="Sample filename">{id => <input id={id} maxLength={500} value={filename} onChange={event => changed(() => setFilename(event.target.value))} />}</Field></> : <Field label="Test document or image" hint="Maximum 16 MiB, subject to server limits. Supported content uses current OCR settings; unsupported or failed extraction is reported.">{id => <input id={id} type="file" required onChange={event => changed(() => setFile(event.target.files?.[0] || null))} />}</Field>}
        <details><summary>Simulation context</summary><div className="form-grid"><Field label="Destination">{id => <input id={id} value={destination} onChange={event => changed(() => setDestination(event.target.value))} />}</Field><Field label="Username">{id => <input id={id} value={username} onChange={event => changed(() => setUsername(event.target.value))} />}</Field><Field label="Groups — one per line">{id => <textarea id={id} rows={2} value={groups} onChange={event => changed(() => setGroups(event.target.value))} />}</Field><Field label="Application">{id => <input id={id} value={application} onChange={event => changed(() => setApplication(event.target.value))} />}</Field><Field label="Endpoint ID">{id => <input id={id} value={endpointId} onChange={event => changed(() => setEndpointId(event.target.value))} />}</Field></div></details>
        <Field label="Expected outcome">{id => <select id={id} value={expected} onChange={event => setExpected(event.target.value as typeof expected)}><option value="either">Explore results</option><option value="match">Expected match — positive example</option><option value="no_match">Expected no match — negative example</option></select>}</Field>
        <button type="submit" className="button primary" disabled={busy || loading}>{busy ? "Running simulation…" : "Run classification test"}</button>
      </fieldset></form>
    </div></section>
    {result && <section className="panel" aria-live="polite"><div className="panel-head"><h2>Simulation result</h2></div><div className="panel-body">
      {!!result.edm_diagnostics?.length && <section aria-label="EDM match checks">
        <h3>EDM match checks</h3>
        {result.inspection_complete !== true && <p>Inspection was incomplete. These checks cover the content that was inspected.</p>}
        {result.edm_diagnostics.map((check: Row, index: number) => <div className="pattern" key={index}>
          <strong>{check.dataset_name} · v{check.dataset_version}</strong>
          <p>{({
            matched: "Match confirmed",
            primary_not_matched: "No primary value matched the active index",
            same_record_threshold_not_met: "Too few supporting fields matched the same record",
            proximity_or_region_not_met: "Same-record fields failed the distance, region, or non-overlap check",
            distinct_occurrences_not_met: "Supporting fields need distinct qualifying occurrences",
          } as Record<string, string>)[check.outcome]}</p>
          <small>Primary field {check.primary_field} · {check.required_supporting_fields} supporting fields required · {check.proximity} character distance</small>
          <small>Best same-record count {check.max_same_record_fields} · Best qualifying count {check.max_qualifying_fields}</small>
          {check.support_in_other_records && <p>Some supporting values matched other records and did not qualify.</p>}
          {check.outcome === "primary_not_matched" && <small>Check the active dataset, the sample content, and its formatting or extraction quality.</small>}
        </div>)}
      </section>}
      <h3>{validationResultStatus(result)}</h3><p>Simulated decision: <strong>{result.action || "Not reported"}</strong> · Risk {result.risk_score ?? "Not reported"}/100 · {result.policy_name || "Ad-hoc classification"}</p>
      {expected !== "either" && <p><strong>{result.inspection_complete !== true ? "Expectation cannot be confirmed: inspection incomplete." : result.matched === (expected === "match") ? "Expected outcome passed." : "Unexpected result: review the sample and matching conditions."}</strong></p>}
      <p>{(result.reasons || []).join("; ") || "No matching policy conditions were reported."}</p>
      <div className="table-wrap"><table><thead><tr><th>Finding / rule</th><th>Count</th><th>Masked value</th><th>Matching checks / source</th></tr></thead><tbody>{(result.findings || []).map((finding: Row, index: number) => <tr key={index}><td><strong>{finding.label || finding.detector}</strong><small>{finding.rule_id || finding.detector}</small></td><td>{finding.count ?? "Not reported"}</td><td>{Array.isArray(finding.masked) ? finding.masked.join(", ") : typeof finding.masked === "string" ? finding.masked : "[redacted]"}</td><td>{Object.entries(finding.detection_checks || {}).map(([key, value]) => <small key={key}>{key.replaceAll("_", " ")}: {String(value)}</small>)}{(finding.locations || []).map((location: Row, sourceIndex: number) => <Source key={sourceIndex} location={location} />)}</td></tr>)}</tbody></table></div>
      {!result.findings?.length && <p>No qualifying findings were returned. This is a clean result only when inspection completed successfully.</p>}
      <InspectionCoverage result={result} />
      {inputMode==='text'&&<SampleHighlights sample={text} findings={result.findings||[]}/>}
      <p className="muted">Simulation only. No endpoint action was enforced.</p>
    </div></section>}
  </div>;
}

