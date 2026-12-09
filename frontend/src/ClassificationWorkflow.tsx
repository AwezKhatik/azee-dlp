import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { api, list, policyPayload, send } from "./api";
import type { Row } from "./api";
import { ClassificationCoverage } from "./ClassificationCatalog";
import { validationFilePayload } from "./ClassificationValidation";

const steps = ["Define classification", "Configure detection", "Test examples", "Review and save"];
const frameworks = ["None", "GDPR", "HIPAA", "PCI DSS", "PIPEDA", "GLBA", "CCPA/CPRA", "Organization-specific"];
const levels = ["public", "internal", "confidential", "restricted"];
const lines = (text: string) => text.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
const toggle = (items: string[] = [], value: string) => items.includes(value) ? items.filter(item => item !== value) : [...items, value];
const message = (failure: unknown) => failure instanceof Error ? failure.message : "The request could not be completed.";

type Sample = { mode: "text" | "file"; text: string; file: File | null };
const emptySample: Sample = { mode: "text", text: "", file: null };
function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}</label>;
}
function SampleField({ label, sample, onChange }: { label: string; sample: Sample; onChange: (sample: Sample) => void }) {
  return <fieldset className="pattern">
    <legend>{label}</legend>
    <Field label="Input type"><select value={sample.mode} onChange={event => onChange({ ...sample, mode: event.target.value as Sample["mode"] })}>
      <option value="text">Synthetic text</option><option value="file">Document or image</option>
    </select></Field>
    {sample.mode === "text"
      ? <Field label="Sample text"><textarea rows={4} maxLength={100000} value={sample.text} onChange={event => onChange({ ...sample, text: event.target.value })} /></Field>
      : <Field label="Test document or image"><input type="file" onChange={event => onChange({ ...sample, file: event.target.files?.[0] || null })} /></Field>}
  </fieldset>;
}
function Choices({ options, selected = [], onChange }: { options: Row[]; selected?: string[]; onChange: (values: string[]) => void }) {
  const available = options.filter(item => item.enabled !== false || selected.includes(item.id));
  const missing: Row[] = selected.filter(id => !available.some(item => item.id === id))
    .map(id => ({ id, name: id, enabled: false }));
  return <div className="detector-grid">
    {[...available, ...missing].map(item =>
      <label className="check-label" key={item.id}><input type="checkbox" checked={selected.includes(item.id)}
        disabled={item.enabled === false && !selected.includes(item.id)}
        onChange={() => onChange(toggle(selected, item.id))} />
        {item.label || item.name}{item.enabled === false && " (unavailable)"}
      </label>)}
  </div>;
}

export default function ClassificationWorkflow({ initial, templates = [], onSaved, onClose, onManage }: {
  initial?: Row; templates?: Row[]; onSaved: (item: Row) => void; onClose: () => void;
  onManage?: (resource: string, draft: Row) => void;
}) {
  const [step, setStep] = useState(initial?.resumeStep ?? 0);
  const [name, setName] = useState(initial?.name || "");
  const [description, setDescription] = useState(initial?.description || "");
  const [category, setCategory] = useState(initial?.category || "");
  const [framework, setFramework] = useState(initial?.framework || "None");
  const [query, setQuery] = useState("");
  const [draft, setDraft] = useState<Row>(() => ({
    ...initial?.policy, conditions: { match: "any", ...initial?.policy?.conditions },
  }));
  const [keywords, setKeywords] = useState((initial?.policy?.keywords || []).join("\n"));
  const [exclusions, setExclusions] = useState((initial?.policy?.keyword_exclusions || []).join("\n"));
  const [positive, setPositive] = useState<Sample>(emptySample);
  const [negative, setNegative] = useState<Sample>(emptySample);
  const [tests, setTests] = useState<{ positive: Row; negative: Row } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [catalogError, setCatalogError] = useState("");
  const [catalogs, setCatalogs] = useState<Record<string, Row[]>>({});
  const existing = initial?.profile;

  useEffect(() => {
    let active = true;
    const paths = {
      detectors: "/detectors", dictionaries: "/classification-library",
      datasets: "/edm-datasets", documents: "/protected-documents", labels: "/classification-labels",
    };
    Promise.allSettled(Object.entries(paths).map(async ([key, path]) => {
      const response = await api(path);
      return [key, key === "dictionaries" ? response.categories || [] : list(response)] as const;
    })).then(results => {
      if (!active) return;
      const loaded = results.flatMap(result => result.status === "fulfilled" ? [result.value] : []);
      setCatalogs(Object.fromEntries(loaded));
      if (loaded.length !== results.length) setCatalogError("Some reference lists could not load. Reopen the wizard to retry.");
    });
    return () => { active = false; };
  }, []);

  const revise = (patch: Row) => { setDraft(current => ({ ...current, ...patch })); setTests(null); };
  const condition = (key: string, value: unknown) => revise({ conditions: { ...draft.conditions, [key]: value } });
  const patterns: Row[] = draft.custom_patterns || [];
  const edm: Row[] = draft.edm_rules || [];
  const updatePattern = (index: number, patch: Row) => revise({
    custom_patterns: patterns.map((item, position) => position === index
      ? { ...item, ...patch, source_definition_id: undefined, source_revision: undefined }
      : item),
  });
  const updateEDM = (index: number, patch: Row) => revise({
    edm_rules: edm.map((item, position) => position === index ? { ...item, ...patch } : item),
  });
  const applyTemplate = (item: Row) => {
    setName(item.name); setCategory(item.category); setDescription(item.description || ""); setFramework(item.framework || "None");
    setDraft({ ...item.policy, conditions: { match: "any", ...item.policy?.conditions } });
    setKeywords((item.policy?.keywords || []).join("\n"));
    setExclusions((item.policy?.keyword_exclusions || []).join("\n"));
    setTests(null); setError("");
  };
  const copyPattern = (id: string) => {
    const item = (catalogs.dictionaries || []).flatMap(category => category.definitions || []).find(definition => definition.id === id);
    if (item && patterns.length < 20 && !patterns.some(pattern => pattern.source_definition_id === id))
      revise({ custom_patterns: [...patterns, { ...item, source_definition_id: item.id, source_revision: item.source_revision ?? 0 }] });
  };

  const policy = () => policyPayload({
    name: name.trim(), description: description.trim(), enabled: true, mode: "audit", action: "audit",
    conditions: {
      match: draft.conditions.match, detectors: draft.conditions.detectors || [],
      classification_label_ids: draft.conditions.classification_label_ids || [],
      classification_levels: draft.conditions.classification_levels || [],
    },
    keywords: lines(keywords), keyword_exclusions: lines(exclusions), keyword_match: draft.keyword_match || "substring",
    keyword_exclusion_distance: draft.keyword_exclusion_distance ?? 100, custom_patterns: patterns,
    edm_rules: edm, protected_document_ids: draft.protected_document_ids || [],
    idm_min_chars: draft.idm_min_chars ?? 120, fingerprints: draft.fingerprints || [],
  });
  const detection = () => {
    const value = policy();
    const methods = [value.keywords, value.custom_patterns, value.edm_rules, value.fingerprints, value.protected_document_ids,
      value.conditions.detectors, value.conditions.classification_label_ids, value.conditions.classification_levels];
    if (!methods.some(items => items.length)) throw new Error("Configure at least one detection condition.");
    if (patterns.some(pattern => !pattern.name?.trim() || !pattern.pattern?.trim())) throw new Error("Enter a name and expression for every pattern.");
    if (edm.some(rule => !rule.dataset_id || !rule.primary_field)) throw new Error("Select a dataset and primary field for every EDM rule.");
    return value;
  };
  const passed = tests?.positive.inspection_complete === true && tests.positive.matched === true &&
    tests.negative.inspection_complete === true && tests.negative.matched === false;
  const advance = () => {
    setError("");
    try {
      if (step === 0 && (!name.trim() || !category.trim())) throw new Error("Enter a classification name and category.");
      if (step === 1) detection();
      if (step === 2 && !passed) throw new Error("Pass both examples before continuing.");
      setStep(step + 1);
    } catch (failure) { setError(message(failure)); }
  };
  const runTests = async () => {
    setBusy(true); setError(""); setTests(null);
    try {
      const value = detection();
      for (const sample of [positive, negative]) {
        if (sample.mode === "file" ? !sample.file : !sample.text.trim()) throw new Error("Provide both positive and negative examples.");
      }
      const run = (sample: Sample) => sample.mode === "file"
        ? api("/classification/test-file", { method: "POST", body: validationFilePayload(sample.file!, value, "managed_transfer", {}) })
        : send("/policies/test", { policy: value, text: sample.text, channel: "managed_transfer" });
      const [matching, nonmatching] = await Promise.all([run(positive), run(negative)]);
      setTests({ positive: matching, negative: nonmatching });
    } catch (failure) { setError(message(failure)); }
    finally { setBusy(false); }
  };
  const save = async () => {
    setBusy(true); setError("");
    try {
      if (!passed) throw new Error("Pass both examples before saving.");
      const body = { name: name.trim(), description: description.trim(), category: category.trim(), framework: framework === "None" ? "" : framework.trim(), policy: detection(),
        ...(existing?.id ? { revision: existing.revision, enabled: existing.enabled ?? initial?.enabled ?? true } : {}) };
      const base = "/classification-library/profiles";
      onSaved(await send(existing?.id ? base + "/" + encodeURIComponent(existing.id) : base, body, existing?.id ? "PUT" : "POST"));
    } catch (failure) { setError(message(failure)); }
    finally { setBusy(false); }
  };

  return <div className="modal-body">
    <ol className="classifier-wizard-steps" aria-label="Classification workflow">{steps.map((label, index) =>
      <li key={label} aria-current={index === step ? "step" : undefined}>{label}</li>)}</ol>
    {error && <p className="error" role="alert">{error}</p>}
    <fieldset disabled={busy} style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}>
      <legend>{steps[step]}</legend>
      {step === 0 && <>
        {!existing && templates.length > 0 && <details><summary>Start with a template</summary>
          <Field label="Search templates"><input type="search" value={query} onChange={event => setQuery(event.target.value)} /></Field>
          <div className="classification-stack">{templates.filter(item => [item.name, item.category, item.framework, item.description]
            .join(" ").toLowerCase().includes(query.trim().toLowerCase())).slice(0, 12).map(item => <div key={item.id} className="pattern">
              <strong>{item.name}</strong><small> · {item.category}</small><p>{item.description}</p>
              <button type="button" className="button secondary" aria-label={`Use ${item.name}`} onClick={() => applyTemplate(item)}>Use template</button>
            </div>)}</div>
          <small>Showing up to 12 templates. Search by name or category.</small>
        </details>}
        <div className="form-grid">
          <Field label="Classification name"><input maxLength={150} value={name} onChange={event => { setName(event.target.value); setTests(null); }} /></Field>
          <Field label="Category"><input maxLength={100} value={category} onChange={event => setCategory(event.target.value)} /></Field>
          <Field label="Description and intent"><textarea rows={3} maxLength={2000} value={description} onChange={event => { setDescription(event.target.value); setTests(null); }} /></Field>
          <Field label="Framework"><select value={frameworks.includes(framework) ? framework : "Organization-specific"}
            onChange={event => setFramework(event.target.value)}>{frameworks.map(value => <option key={value}>{value}</option>)}</select></Field>
          {(!frameworks.includes(framework) || framework === "Organization-specific") && <Field label="Organization framework">
            <input maxLength={100} value={framework === "Organization-specific" ? "" : framework} onChange={event => setFramework(event.target.value || "Organization-specific")} />
          </Field>}
        </div>
      </>}
      {step === 1 && <>
        {catalogError && <p role="status">{catalogError}</p>}
        <details><summary>Advanced combination</summary><Field label="Combine conditions"><select value={draft.conditions.match} onChange={event => condition("match", event.target.value)}>
          <option value="any">Any condition matches</option><option value="all">All conditions match</option>
        </select></Field></details>
        {onManage && <details><summary>Add a resource to the library</summary><div className="inline">
          {([["dictionaries", "New dictionary"], ["edm", "Import dataset"], ["idm", "Register document"], ["labels", "Manage labels"]]).map(([resource, label]) =>
            <button key={resource} type="button" className="button secondary" onClick={() => onManage(resource, {
              ...initial, name, description, category, framework, policy: policy(), resumeStep: 1,
            })}>{label}</button>)}
        </div></details>}
        <details open={!!keywords}><summary>Keywords and dictionaries</summary>
          <Field label="Copy dictionary entries"><select value="" onChange={event => {
            const selected = catalogs.dictionaries?.find(item => item.id === event.target.value);
            if (selected) { setKeywords([...new Set([...lines(keywords), ...(selected.keywords || [])])].join("\n")); setTests(null); }
          }}><option value="">Choose a dictionary</option>{catalogs.dictionaries?.filter(item => item.enabled !== false)
            .map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>
          <p className="muted">Copied entries are saved with this classification. Review their matching settings here.</p>
          <Field label="Words or phrases, one per line"><textarea rows={4} value={keywords}
            onChange={event => { setKeywords(event.target.value); setTests(null); }} /></Field>
          <Field label="Term matching"><select value={draft.keyword_match || "substring"} onChange={event => revise({ keyword_match: event.target.value })}>
            <option value="substring">Substring</option><option value="whole_term">Whole term or phrase</option>
          </select></Field>
          <Field label="Excluded nearby terms, one per line"><textarea rows={2} value={exclusions}
            onChange={event => { setExclusions(event.target.value); setTests(null); }} /></Field>
          <Field label="Exclusion distance (characters)"><input type="number" min={0} max={1000} value={draft.keyword_exclusion_distance ?? 100}
            onChange={event => revise({ keyword_exclusion_distance: Number(event.target.value) })} /></Field>
        </details>
        <details open={!!draft.conditions.detectors?.length}><summary>Built-in detectors</summary>
          <Choices options={catalogs.detectors || []} selected={draft.conditions.detectors} onChange={values => condition("detectors", values)} />
        </details>
        <details open={!!patterns.length}><summary>RE2 patterns, validators and context</summary>
          <Field label="Use a shared pattern"><select value="" disabled={patterns.length >= 20} onChange={event => copyPattern(event.target.value)}>
            <option value="">Choose a shared pattern</option>{catalogs.dictionaries?.map(category => <optgroup key={category.id} label={category.name}>
              {(category.definitions || []).map((item: Row) => <option key={item.id} value={item.id}
                disabled={patterns.some(pattern => pattern.source_definition_id === item.id)}>{item.name}</option>)}
            </optgroup>)}
          </select></Field>
          {patterns.map((pattern, index) => <div className="pattern" key={index}>
            {pattern.source_definition_id && <div className="inline"><span>Settings come from the shared definition.</span>
              <button type="button" className="button secondary" onClick={() => updatePattern(index, {
                source_definition_id: undefined, source_revision: undefined,
              })}>Make independent copy</button>
            </div>}
            <fieldset disabled={!!pattern.source_definition_id}>
              <Field label="Pattern name"><input maxLength={80} value={pattern.name} onChange={event => updatePattern(index, { name: event.target.value })} /></Field>
              <Field label="RE2 regular expression"><textarea maxLength={256} rows={2} value={pattern.pattern} onChange={event => updatePattern(index, { pattern: event.target.value })} /></Field>
              <div className="form-grid">
                <Field label="Validator"><select value={pattern.validator || "none"} onChange={event => updatePattern(index, { validator: event.target.value })}>
                  <option value="none">None</option><option value="luhn">Payment card</option><option value="ssn">US SSN</option><option value="ipv4">IPv4</option>
                </select></Field>
                <Field label="Minimum qualifying matches"><input type="number" min={1} max={100} value={pattern.min_matches ?? 1}
                  onChange={event => updatePattern(index, { min_matches: Number(event.target.value) })} /></Field>
                {["context_keywords", "context_excluded_keywords"].map((key, position) => <Field key={key} label={position ? "Excluded nearby terms" : "Required nearby terms"}>
                  <textarea rows={2} value={(pattern[key] || []).join("\n")} onChange={event => updatePattern(index, { [key]: event.target.value.split("\n") })} />
                </Field>)}
                <Field label="Context distance (characters)"><input type="number" min={0} max={1000} value={pattern.context_distance ?? 100}
                  onChange={event => updatePattern(index, { context_distance: Number(event.target.value) })} /></Field>
                <Field label="Context combination"><select value={pattern.context_match || "any"} onChange={event => updatePattern(index, { context_match: event.target.value })}>
                  <option value="any">Any term</option><option value="all">All terms</option>
                </select></Field>
                <Field label="Context direction"><select value={pattern.context_direction || "both"} onChange={event => updatePattern(index, { context_direction: event.target.value })}>
                  <option value="both">Before or after</option><option value="before">Before</option><option value="after">After</option>
                </select></Field>
              </div>
            </fieldset>
            <button type="button" className="button secondary" onClick={() => revise({ custom_patterns: patterns.filter((_, position) => position !== index) })}>Remove pattern</button>
          </div>)}
          <button type="button" className="button secondary" disabled={patterns.length >= 20}
            onClick={() => revise({ custom_patterns: [...patterns, { name: "", pattern: "" }] })}>Add pattern</button>
        </details>
        <details open={!!edm.length}><summary>Exact data matching (EDM)</summary>
          {edm.map((rule, index) => {
            const fields: Row[] = catalogs.datasets?.find(item => item.id === rule.dataset_id)?.schema || [];
            const supporting = fields.filter(field => field.name !== rule.primary_field).map(field => ({ id: field.name, name: field.name }));
            return <div className="pattern" key={index}>
              <Field label="Enabled dataset"><select value={rule.dataset_id} onChange={event => updateEDM(index, {
                dataset_id: event.target.value, primary_field: "", supporting_fields: [], min_supporting_fields: 0,
              })}><option value="">Choose a dataset</option>{catalogs.datasets?.filter(item => item.enabled)
                .map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>
              <Field label="Primary protected field"><select value={rule.primary_field} onChange={event => updateEDM(index, {
                primary_field: event.target.value, supporting_fields: [], min_supporting_fields: 0,
              })}><option value="">Choose a field</option>{fields.map(field => <option key={field.name}>{field.name}</option>)}</select></Field>
              <fieldset><legend>Supporting fields on the same record</legend><Choices options={supporting} selected={rule.supporting_fields}
                onChange={values => updateEDM(index, { supporting_fields: values, min_supporting_fields: values.length })} /></fieldset>
              <Field label="Minimum supporting fields"><input type="number" min={0} max={rule.supporting_fields?.length || 0}
                value={rule.min_supporting_fields} onChange={event => updateEDM(index, { min_supporting_fields: Number(event.target.value) })} /></Field>
              <Field label="Proximity (characters)"><input type="number" min={0} max={1000} value={rule.proximity}
                onChange={event => updateEDM(index, { proximity: Number(event.target.value) })} /></Field>
              <button type="button" className="button secondary" onClick={() => revise({ edm_rules: edm.filter((_, position) => position !== index) })}>Remove EDM rule</button>
            </div>;
          })}
          <button type="button" className="button secondary" disabled={edm.length >= 20} onClick={() => revise({
            edm_rules: [...edm, { dataset_id: "", primary_field: "", supporting_fields: [], min_supporting_fields: 0, proximity: 100 }],
          })}>Add EDM rule</button>
        </details>
        <details open={!!(draft.protected_document_ids?.length || draft.fingerprints?.length)}><summary>Document fingerprinting</summary>
          <p className="muted">Select registered documents for passage matching. Add SHA-256 fingerprints for exact file matching.</p>
          <Choices options={catalogs.documents || []} selected={draft.protected_document_ids} onChange={values => revise({ protected_document_ids: values })} />
          <Field label="Minimum matching passage length"><input type="number" min={80} max={10000} value={draft.idm_min_chars ?? 120}
            onChange={event => revise({ idm_min_chars: Number(event.target.value) })} /></Field>
          <Field label="SHA-256 fingerprints, one per line"><textarea rows={2} value={(draft.fingerprints || []).join("\n")}
            onChange={event => revise({ fingerprints: event.target.value.split("\n") })} /></Field>
        </details>
        <details open={!!(draft.conditions.classification_label_ids?.length || draft.conditions.classification_levels?.length)}>
          <summary>Classification label claims</summary>
          <p className="muted">Use a file with mapped metadata to test embedded claims.</p>
          <Choices options={catalogs.labels || []} selected={draft.conditions.classification_label_ids} onChange={values => condition("classification_label_ids", values)} />
          <Choices options={levels.map(level => ({ id: level, name: level }))} selected={draft.conditions.classification_levels} onChange={values => condition("classification_levels", values)} />
        </details>
      </>}
      {step === 2 && <>
        <p>Use synthetic examples. The server runs the configured inspection as a simulation.</p>
        <div className="form-grid">
          <SampleField label="Positive example (expected match)" sample={positive} onChange={sample => { setPositive(sample); setTests(null); }} />
          <SampleField label="Negative example (expected no match)" sample={negative} onChange={sample => { setNegative(sample); setTests(null); }} />
        </div>
        <button type="button" className="button secondary" onClick={runTests}>{busy ? "Running tests…" : "Run both tests"}</button>
        {tests && <div aria-live="polite">{([["Positive", tests.positive, true], ["Negative", tests.negative, false]] as const)
          .map(([label, result, expected]) => <section key={label} className="pattern">
            <h3>{label} example</h3>
            <p>{result.inspection_complete !== true ? "Incomplete inspection" : result.matched === expected ? "Expected outcome passed" : "Unexpected outcome"}</p>
            {(result.findings || []).map((finding: Row, index: number) =>
              <p key={index}>{finding.label || finding.detector} · {finding.count || 0} · {finding.masked || "[redacted]"}</p>)}
            {(result.reasons || []).map((reason: string, index: number) => <p key={index}>{reason}</p>)}
          </section>)}</div>}
      </>}
      {step === 3 && <>
        <h3>{name}</h3><p>{description}</p>
        <dl><dt>Category</dt><dd>{category}</dd><dt>Framework</dt><dd>{framework}</dd>
          <dt>Combination</dt><dd>{draft.conditions.match === "all" ? "All conditions" : "Any condition"}</dd>
          <dt>Validation</dt><dd>Matching and nonmatching examples passed with complete inspection.</dd>
        </dl>
        <details><summary>Detection configuration</summary><pre>{JSON.stringify(policy(), null, 2)}</pre></details>
        <details><summary>Inspection and enforcement coverage</summary><ClassificationCoverage /></details>
        <p>Assign this classification to a policy to apply an enforcement action on supported inspection paths.</p>
      </>}
    </fieldset>
    <div className="modal-actions">
      <button type="button" className="button secondary" disabled={busy} onClick={onClose}>Cancel</button>
      {step > 0 && <button type="button" className="button secondary" disabled={busy} onClick={() => { setStep(step - 1); setError(""); }}>Back</button>}
      {step < 3
        ? <button type="button" className="button primary" disabled={busy || (step === 2 && !passed)} onClick={advance}>Continue</button>
        : <button type="button" className="button primary" disabled={busy || !passed} onClick={save}>{busy ? "Saving…" : "Save classification"}</button>}
    </div>
  </div>;
}
