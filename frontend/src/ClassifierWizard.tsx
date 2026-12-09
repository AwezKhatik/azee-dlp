import { useId, useState } from "react";
import type { ReactNode } from "react";
import { send } from "./api";
import type { Row } from "./api";

export type ClassifierDraft = {
  name: string; description: string; categoryId: string;
  method: "pattern" | "dictionary"; pattern: string; dictionaryEntries: string;
  validator: "none" | "luhn" | "ssn" | "ipv4"; minMatches: number;
  context: string; exclusions: string; distance: number;
  direction: "both" | "before" | "after"; contextMatch: "any" | "all";
};

export function literalTerms(text: string): string[] {
  return [...new Set(text.split(/\r?\n/).map(value => value.trim()).filter(Boolean))];
}

export function literalDictionaryPattern(text: string): string {
  const terms = literalTerms(text);
  if (!terms.length) throw new Error("Add at least one dictionary word or phrase.");
  // These are literal RE2 alternatives, never expressions supplied by an entry.
  return "(?:" + terms.map(term => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")";
}

export function classifierDefinition(draft: ClassifierDraft): Row {
  const name = draft.name.trim(), description = draft.description.trim();
  if (!name || name.length > 80) throw new Error("Enter a classifier name of 1–80 characters.");
  if (!draft.categoryId) throw new Error("Choose a classification category.");
  if (description.length > 2000) throw new Error("The description supports up to 2,000 characters.");
  const pattern = draft.method === "dictionary" ? literalDictionaryPattern(draft.dictionaryEntries) : draft.pattern;
  if (!pattern.trim() || pattern.length > 256) throw new Error("The resulting RE2 pattern must contain 1–256 characters. Reduce entries or use a focused dictionary.");
  const context = literalTerms(draft.context), exclusions = literalTerms(draft.exclusions);
  if (context.length > 20 || exclusions.length > 20 || [...context, ...exclusions].some(term => term.length > 80)) {
    throw new Error("Context and exclusions each support up to 20 terms of 1–80 characters.");
  }
  if (!Number.isInteger(draft.minMatches) || draft.minMatches < 1 || draft.minMatches > 100) throw new Error("Minimum matches must be a whole number from 1 to 100.");
  if (!Number.isInteger(draft.distance) || draft.distance < 0 || draft.distance > 1000) throw new Error("Context distance must be a whole number from 0 to 1,000.");
  return { name, description, pattern, validator: draft.method === "dictionary" ? "none" : draft.validator,
    min_matches: draft.minMatches, context_keywords: context, context_distance: draft.distance,
    context_direction: draft.direction, context_match: draft.contextMatch, context_excluded_keywords: exclusions };
}

export function classifierTestPayload(definition: Row, text: string): Row {
  if (!text.trim()) throw new Error("Provide both a positive and a negative example.");
  if (text.length > 100000) throw new Error("Each test sample supports up to 100,000 characters.");
  return { policy: { name: "Classifier validation — simulation", enabled: true, priority: 100, mode: "audit", action: "audit",
    severity: "medium", conditions: { match: "any" }, custom_patterns: [definition] },
    text, filename: "classifier-validation.txt", channel: "managed_transfer" };
}

export function classifierTestOutcome(result: Row, expectedMatch: boolean): boolean {
  return typeof result.matched === "boolean" && result.matched === expectedMatch && result.inspection_complete !== false &&
    !["partial", "failed", "unsupported"].includes(result.scan_status);
}

function WizardField({ label, children, hint }: { label: string; children: (id: string) => ReactNode; hint?: string }) {
  const id = useId();
  return <div className="field"><label htmlFor={id}>{label}</label>{children(id)}{hint && <small className="muted">{hint}</small>}</div>;
}
function Information({ title, children }: { title: string; children: ReactNode }) {
  return <details className="info-help"><summary aria-label={`Information about ${title}`} title={title}>ⓘ</summary><div className="info-help-content">{children}</div></details>;
}

type Destination = "dictionaries" | "edm" | "idm" | "labels";
export type ClassifierWizardProps = {
  categories: Row[]; revision: number; canEdit: boolean;
  initialDictionary?: Row | null;
  onSaved: (catalog: Row) => void; onClose: () => void;
  onNavigate?: (destination: Destination) => void;
};
const steps = ["Define", "Detection method", "Conditions", "Test", "Review & save"];

/** Render within the existing application Modal, preserving its focus/escape behavior. */
export default function ClassifierWizard({ categories, revision, canEdit, initialDictionary, onSaved, onClose, onNavigate }: ClassifierWizardProps) {
  const [step, setStep] = useState(0), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [draft, setDraft] = useState<ClassifierDraft>({ name: initialDictionary ? `${initialDictionary.name} classifier`.slice(0, 80) : "", description: "", categoryId: initialDictionary?.id || categories.find(category=>category.enabled!==false)?.id || "",
    method: initialDictionary ? "dictionary" : "pattern", pattern: "", dictionaryEntries: (initialDictionary?.keywords || []).join("\n"), validator: "none", minMatches: 1,
    context: "", exclusions: "", distance: 100, direction: "both", contextMatch: "any" });
  const [positive, setPositive] = useState(""), [negative, setNegative] = useState("");
  const [results, setResults] = useState<{ key: string; positive: Row; negative: Row } | null>(null);
  const update = (patch: Partial<ClassifierDraft>) => { setDraft(current => ({ ...current, ...patch })); setResults(null); setError(""); };
  const testKey = JSON.stringify([draft, positive, negative]);
  const passed = results?.key === testKey && classifierTestOutcome(results.positive, true) && classifierTestOutcome(results.negative, false);
  const fail = (failure: unknown) => setError(failure instanceof Error ? failure.message : "The request could not be completed.");
  const next = () => {
    try {
      if (step === 0 && (!draft.name.trim() || draft.name.trim().length > 80 || !draft.categoryId || draft.description.length > 2000)) throw new Error("Enter a name, category and a description within the supported limits.");
      if (step === 1 || step === 2) classifierDefinition(draft);
      if (step === 3 && !passed) throw new Error("Run both tests and resolve the unexpected matches before reviewing.");
      setError(""); setStep(value => value + 1);
    } catch (failure) { fail(failure); }
  };
  const test = async () => {
    setBusy(true); setError(""); setResults(null);
    try {
      const definition = classifierDefinition(draft);
      const positivePayload = classifierTestPayload(definition, positive), negativePayload = classifierTestPayload(definition, negative);
      const [positiveResult, negativeResult] = await Promise.all([send("/policies/test", positivePayload), send("/policies/test", negativePayload)]);
      setResults({ key: testKey, positive: positiveResult, negative: negativeResult });
    } catch (failure) { fail(failure); } finally { setBusy(false); }
  };
  const save = async () => {
    setBusy(true); setError("");
    try {
      if (!canEdit || !passed) throw new Error("Administrator access and passing validation are required before saving.");
      const catalog = await send("/classification-library/definitions", { revision, category_id: draft.categoryId, definition: classifierDefinition(draft) });
      onSaved(catalog);
    } catch (failure) { fail(failure); } finally { setBusy(false); }
  };
  return <div className="modal-body classifier-wizard">
    <ol className="classifier-wizard-steps" aria-label="Classifier creation steps">{steps.map((label, index) => <li key={label} aria-current={step === index ? "step" : undefined}>{label}</li>)}</ol>
    {error && <p className="error" role="alert">{error}</p>}
    {!canEdit && <p role="status">Read-only access. An administrator is required to save classifiers.</p>}
    <fieldset disabled={busy} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
      <legend>{steps[step]}</legend>
      {step === 0 && <div className="form-grid">
        <WizardField label="Classifier name">{id => <input id={id} maxLength={80} required value={draft.name} onChange={event => update({ name: event.target.value })} />}</WizardField>
        <WizardField label="Category">{id => <select id={id} value={draft.categoryId} onChange={event => update({ categoryId: event.target.value })}>{categories.filter(category=>category.enabled!==false).map(category => <option key={category.id} value={category.id}>{category.name}</option>)}</select>}</WizardField>
        <WizardField label="Description and classification intent" hint="Describe the information this classifier should detect; enforcement is configured separately in Policies.">{id => <textarea id={id} rows={3} maxLength={2000} value={draft.description} onChange={event => update({ description: event.target.value })} />}</WizardField>
      </div>}
      {step === 1 && <>
        <WizardField label="Detection method">{id => <select id={id} value={draft.method} onChange={event => update({ method: event.target.value as ClassifierDraft["method"] })}><option value="pattern">RE2 pattern</option><option value="dictionary">Literal dictionary terms</option></select>}</WizardField>
        {draft.method === "pattern" ? <WizardField label="Regular expression" hint="RE2 syntax; matching ignores case. Lookaround and backreferences are unsupported.">{id => <textarea id={id} rows={3} maxLength={256} value={draft.pattern} placeholder={"\\bEMP-[0-9]{6}\\b"} onChange={event => update({ pattern: event.target.value })} />}</WizardField> : <>
          <WizardField label="Start with category dictionary">{id => <select id={id} defaultValue="" onChange={event => { const category = categories.find(item => item.id === event.target.value); if (category) update({ dictionaryEntries: (category.keywords || []).join("\n") }); }}><option value="">Choose optional starter terms</option>{categories.filter(category=>category.enabled!==false).map(category => <option key={category.id} value={category.id}>{category.name}</option>)}</select>}</WizardField>
          <WizardField label="Dictionary words or phrases" hint="One literal term per line. Only entries are copied; configure and retest classifier matching here. A saved classifier keeps a snapshot; later dictionary edits do not replace these terms.">{id => <textarea id={id} rows={6} value={draft.dictionaryEntries} onChange={event => update({ dictionaryEntries: event.target.value })} />}</WizardField>
          <Information title="Dictionary matching">Terms are escaped and combined into the existing bounded RE2 pattern. Matching is case-insensitive literal substring matching, not a new dictionary engine. The resulting pattern is limited to 256 characters.</Information>
        </>}
        <Information title="Other detection methods">EDM datasets, protected document fingerprints and labels keep their existing independent configuration. Combine them with classifiers in Policies; this wizard does not create unsupported generic classifier objects.</Information>
        {onNavigate && <div className="inline">{([['edm','Manage EDM'],['idm','Manage document fingerprints'],['labels','Manage labels']] as [Destination,string][]).map(([destination, label]) => <button type="button" key={destination} className="button secondary" onClick={() => onNavigate(destination)}>{label}</button>)}</div>}
      </>}
      {step === 2 && <>
        <div className="form-grid">
          <WizardField label="Minimum qualifying matches">{id => <input id={id} type="number" min={1} max={100} step={1} value={draft.minMatches} onChange={event => update({ minMatches: Number(event.target.value) })} />}</WizardField>
          {draft.method === "pattern" && <WizardField label="Candidate validator">{id => <select id={id} value={draft.validator} onChange={event => update({ validator: event.target.value as ClassifierDraft["validator"] })}><option value="none">None — pattern only</option><option value="luhn">Payment card — Luhn checksum</option><option value="ssn">US SSN — format and ranges</option><option value="ipv4">IPv4 — address ranges</option></select>}</WizardField>}
        </div>
        <details><summary>Advanced context and exclusions</summary><div className="form-grid">
          <WizardField label="Required nearby context" hint="One literal whole term or phrase per line. Empty means no supporting context required.">{id => <textarea id={id} rows={3} value={draft.context} onChange={event => update({ context: event.target.value })} />}</WizardField>
          <WizardField label="Excluded nearby terms">{id => <textarea id={id} rows={3} value={draft.exclusions} onChange={event => update({ exclusions: event.target.value })} />}</WizardField>
          <WizardField label="Maximum context gap (characters)">{id => <input id={id} type="number" min={0} max={1000} step={1} value={draft.distance} onChange={event => update({ distance: Number(event.target.value) })} />}</WizardField>
          <WizardField label="Required context combination">{id => <select id={id} value={draft.contextMatch} onChange={event => update({ contextMatch: event.target.value as ClassifierDraft["contextMatch"] })}><option value="any">Any term</option><option value="all">All terms</option></select>}</WizardField>
          <WizardField label="Context direction">{id => <select id={id} value={draft.direction} onChange={event => update({ direction: event.target.value as ClassifierDraft["direction"] })}><option value="both">Before or after</option><option value="before">Before candidate</option><option value="after">After candidate</option></select>}</WizardField>
        </div></details>
      </>}
      {step === 3 && <>
        <p>Validate a positive example that should match and a negative example that should not. Use synthetic content.</p>
        <div className="form-grid">
          <WizardField label="Positive example — expected match">{id => <textarea id={id} rows={5} maxLength={100000} value={positive} onChange={event => { setPositive(event.target.value); setResults(null); }} />}</WizardField>
          <WizardField label="Negative example — expected no match">{id => <textarea id={id} rows={5} maxLength={100000} value={negative} onChange={event => { setNegative(event.target.value); setResults(null); }} />}</WizardField>
        </div>
        <button type="button" className="button secondary" onClick={test}>Run validation</button>
        <p className="muted">Simulation only. No classifier or enforcement policy is saved, and no endpoint transfer is performed.</p>
        {results && <div aria-live="polite">{([['Positive example',results.positive,true],['Negative example',results.negative,false]] as [string,Row,boolean][]).map(([label,result,expected]) => <section key={label} className="pattern"><h3>{label}: {classifierTestOutcome(result, expected) ? "Pass" : "Unexpected result"}</h3><p>{result.matched ? "Matched" : "No match"} · {result.inspection_complete === false ? "Incomplete inspection" : "Text simulation evaluated"} · Decision: {result.action}</p>{(result.findings || []).map((finding: Row, index: number) => <p key={index}>{finding.label || finding.detector}: {finding.count ?? 0} qualifying matches · {Array.isArray(finding.masked) ? finding.masked.join(", ") : finding.masked || "Values redacted"}</p>)}<p>{(result.reasons || []).join("; ") || (expected ? "No qualifying condition was reported." : "No qualifying detection conditions matched.")}</p></section>)}</div>}
      </>}
      {step === 4 && <>
        <h3>{draft.name}</h3><p>{draft.description || "No description supplied."}</p>
        <dl><dt>Category</dt><dd>{categories.find(category => category.id === draft.categoryId)?.name}</dd><dt>Method</dt><dd>{draft.method === "pattern" ? "RE2 pattern" : "Literal dictionary snapshot"}</dd><dt>Minimum qualifying matches</dt><dd>{draft.minMatches}</dd><dt>Validation</dt><dd>{passed ? "Positive and negative examples passed" : "Validation required"}</dd></dl>
        <code className="definition-pattern">{classifierDefinition(draft).pattern}</code>
        <Information title="Policy use and supported paths">Saving creates a reusable definition with a stable identifier. Select it in Policies to configure scope and allow/audit/warn/block actions. Existing central discovery, supplied text, managed transfer and OCR-extracted text use the same engine where supported. This does not enable offline endpoint classification, arbitrary application interception or universal blocking. Library edits remain versioned; policy links retain their existing behavior.</Information>
      </>}
    </fieldset>
    <div className="modal-actions">
      <button type="button" className="button secondary" disabled={busy} onClick={onClose}>Cancel</button>
      {step > 0 && <button type="button" className="button secondary" disabled={busy} onClick={() => { setStep(value => value - 1); setError(""); }}>Back</button>}
      {step < 4 ? <button type="button" className="button primary" disabled={busy || (step === 3 && !passed)} onClick={next}>Continue</button> : <button type="button" className="button primary" disabled={busy || !passed || !canEdit} onClick={save}>{busy ? "Saving…" : "Save classifier"}</button>}
    </div>
  </div>;
}

