import { useEffect, useId, useRef, useState } from "react";
import { Info, ShieldCheck } from "lucide-react";
import { blankPolicy, policyPayload, send } from "./api";
import type { Row } from "./api";

export const guidedChannels = [
  { id: "discovery", name: "Data discovery", detail: "Inspect files in authorized folders. Observation only." },
  { id: "file_watch", name: "Folder activity", detail: "Inspect changes in authorized folders. Observation only." },
  { id: "managed_transfer", name: "Controlled copy", detail: "Inspect copies explicitly made through the agent's controlled-copy command." },
  { id: "upload_gateway", name: "Managed upload gateway", detail: "Inspect uploads sent through the Azee-DLP gateway." },
] as const;

const channelIds = new Set<string>(guidedChannels.map(channel => channel.id));

export function guidedPolicyDraft(template: Row, channels: string[]): Row {
  if (!template || !Array.isArray(channels) || !channels.length || channels.some(channel => !channelIds.has(channel))) {
    throw new Error("Choose at least one supported inspection channel.");
  }
  const source = structuredClone(template);
  const base = blankPolicy();
  const draft: Row = {
    ...base,
    ...source,
    conditions: { ...base.conditions, ...source.conditions, channels: [...new Set(channels)] },
    enabled: false,
    mode: "audit",
  };
  for (const key of ["id", "version", "created_at", "updated_at", "exact_match_count", "policy_snapshot"]) delete draft[key];
  return draft;
}

export function suggestedChannels(template: Row): string[] {
  const configured = (template.conditions?.channels || []).filter((channel: string) => channelIds.has(channel));
  return configured.length ? [...new Set<string>(configured)] : ["discovery", "file_watch"];
}

export function syntheticPolicyExample(template: Row): string {
  const detectors: string[] = template.conditions?.detectors || [];
  if (detectors.includes("payment_card")) return "Synthetic payment test: 4111 1111 1111 1111";
  if (detectors.includes("secret")) return "Synthetic secret test: api_key=synthetic_example_token_1234567890";
  if (detectors.includes("email")) return "Synthetic contact: alex@example.com";
  if (detectors.includes("confidential")) return "CONFIDENTIAL — synthetic project planning example.";
  return "";
}

export async function testGuidedPolicy(draft: Row, text: string, channel: string): Promise<Row> {
  if (!channelIds.has(channel) || !draft.conditions?.channels?.includes(channel)) {
    throw new Error("Choose a channel included in this draft.");
  }
  if (!text.trim() || text.length > 20000) throw new Error("Enter a synthetic test sample of up to 20,000 characters.");
  // Enable only the transient simulation copy. The editable draft stays disabled
  // and in audit mode, and this route never creates a policy or incident.
  return send("/policies/test", {
    policy: policyPayload({ ...draft, enabled: true, mode: "audit" }),
    text,
    filename: "synthetic-policy-test.txt",
    channel,
    destination: "",
  });
}

type Props = { templates: Row[]; onChoose: (draft: Row) => void; onClose: () => void };

export function PolicySetup({ templates, onChoose, onClose }: Props) {
  const id = useId();
  const [step, setStep] = useState(0);
  const [selected, setSelected] = useState(0);
  const initial = templates[0];
  const [channels, setChannels] = useState<string[]>(initial ? suggestedChannels(initial) : []);
  const [name, setName] = useState(initial?.name || "");
  const [text, setText] = useState(initial ? syntheticPolicyExample(initial) : "");
  const [testChannel, setTestChannel] = useState(initial ? suggestedChannels(initial)[0] : "");
  const [result, setResult] = useState<Row | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef(0);
  useEffect(() => () => { request.current += 1; }, []);
  const template = templates[selected];
  const draft = template && channels.length ? guidedPolicyDraft({ ...template, name: name.trim() || template.name }, channels) : null;
  const invalidate = () => { request.current += 1; setResult(null); setError(""); setBusy(false); };
  const choose = (index: number) => {
    const next = templates[index];
    setSelected(index);
    setChannels(suggestedChannels(next));
    setTestChannel(suggestedChannels(next)[0]);
    setName(next.name || "");
    setText(syntheticPolicyExample(next));
    invalidate();
  };
  const toggleChannel = (channel: string) => {
    const next = channels.includes(channel) ? channels.filter(value => value !== channel) : [...channels, channel];
    setChannels(next);
    if (!next.includes(testChannel)) setTestChannel(next[0] || "");
    invalidate();
  };
  const simulate = async () => {
    if (!draft) return;
    const current = ++request.current;
    setBusy(true); setError(""); setResult(null);
    try {
      const next = await testGuidedPolicy(draft, text, testChannel);
      if (request.current === current) setResult(next);
    } catch (failure) {
      if (request.current === current) setError(failure instanceof Error ? failure.message : "Policy simulation failed.");
    } finally {
      if (request.current === current) setBusy(false);
    }
  };
  return <>
    <div className="modal-body policy-setup">
      <div className="info compact"><ShieldCheck size={17} aria-hidden="true" />New policies start disabled, in audit mode.</div>
      <nav className="tabs" aria-label="Policy setup steps">
        {["1. What to protect", "2. Where to inspect", "3. Review & test"].map((label, index) => <button type="button" key={label} className={step === index ? "selected" : ""} aria-current={step === index ? "step" : undefined} disabled={index > step} onClick={() => setStep(index)}>{label}</button>)}
      </nav>
      {!templates.length ? <p role="status">No policy templates are available. Close setup and use the policy editor to create a rule.</p> : <>
        {step === 0 && <>
          <div className="field"><label htmlFor={`${id}-template`}>Choose a starting rule</label><select id={`${id}-template`} value={selected} onChange={event => choose(Number(event.target.value))}>{templates.map((item, index) => <option key={`${item.name}-${index}`} value={index}>{item.name}</option>)}</select></div>
          <div className="help-heading"><strong>{template?.name}</strong><details className="info-help"><summary aria-label="Information about the selected rule"><Info size={16} aria-hidden="true" /></summary><div className="info-help-content">{template?.description || "Uses the existing template's detectors and matching settings."} The draft remains disabled and uses audit mode. You can adjust its rules in the policy editor.</div></details></div>
        </>}
        {step === 1 && <fieldset><legend>Inspection channels</legend>{guidedChannels.map(channel => <div className="policy-setup-channel" key={channel.id}><label className="check-label"><input type="checkbox" checked={channels.includes(channel.id)} aria-describedby={`${id}-${channel.id}`} onChange={() => toggleChannel(channel.id)} />{channel.name}</label><p className="muted" id={`${id}-${channel.id}`}>{channel.detail}</p></div>)}<details className="info-help"><summary aria-label="Information about inspection coverage"><Info size={16} aria-hidden="true" /></summary><div className="info-help-content">Folder activity and discovery observe files. Prevention is available at the controlled-copy and managed upload inspection points when enforcement is explicitly enabled later. These channels do not intercept arbitrary USB copies, email attachments or browser uploads.</div></details>{!channels.length && <p className="error" role="alert">Select at least one channel.</p>}</fieldset>}
        {step === 2 && draft && <>
          <div className="field"><label htmlFor={`${id}-name`}>Policy name</label><input id={`${id}-name`} maxLength={150} value={name} onChange={event => { setName(event.target.value); invalidate(); }} /></div>
          <div className="info compact">Disabled · Audit mode · Intended action: {draft.action}</div>
          <p className="muted">Channels: {guidedChannels.filter(channel => channels.includes(channel.id)).map(channel => channel.name).join(", ")}</p>
          <div className="field"><label htmlFor={`${id}-sample`}>Test content — use synthetic data</label><textarea id={`${id}-sample`} rows={5} maxLength={20000} value={text} onChange={event => { setText(event.target.value); invalidate(); }} /></div>
          <div className="inline"><button type="button" className="button secondary" disabled={!syntheticPolicyExample(template)} onClick={() => { setText(syntheticPolicyExample(template)); invalidate(); }}>Load example</button><button type="button" className="button secondary" onClick={() => { setText("Team lunch is scheduled for Monday."); invalidate(); }}>Load ordinary text</button></div>
          <div className="field"><label htmlFor={`${id}-channel`}>Test channel</label><select id={`${id}-channel`} value={testChannel} onChange={event => { setTestChannel(event.target.value); invalidate(); }}>{guidedChannels.filter(channel => channels.includes(channel.id)).map(channel => <option key={channel.id} value={channel.id}>{channel.name}</option>)}</select></div>
          <button type="button" className="button secondary" disabled={busy || !text.trim()} onClick={simulate}>{busy ? "Testing…" : "Run test"}</button>
          <details className="info-help"><summary aria-label="Information about policy testing"><Info size={16} aria-hidden="true" /></summary><div className="info-help-content">The server evaluates a temporary enabled copy in audit mode. No policy or security incident is created. A match checks this sample only; it does not establish endpoint coverage or prove prevention. Test both matching and ordinary examples before enabling the saved policy.</div></details>
          {error && <p className="error" role="alert">{error}</p>}
          {result && <div className="test-result" role="status" aria-live="polite"><strong>{result.matched ? "Matched" : "No match"}</strong><p>Simulation decision: {result.action} · Risk {result.risk_score ?? 0}/100</p>{(result.findings || []).map((finding: Row, index: number) => <p key={index}>{finding.label || finding.detector} · {finding.count} occurrence(s) · {finding.masked || "[redacted]"}</p>)}</div>}
          <p className="muted">Continue to the policy editor to review all settings and save the disabled draft.</p>
        </>}
      </>}
    </div>
    <div className="modal-footer"><button type="button" className="button secondary" onClick={onClose}>Cancel</button>{step > 0 && <button type="button" className="button secondary" onClick={() => setStep(step - 1)}>Back</button>}{step < 2 ? <button type="button" className="button primary" disabled={!template || (step === 1 && !channels.length)} onClick={() => setStep(step + 1)}>Continue</button> : <button type="button" className="button primary" disabled={!draft || !name.trim() || busy} onClick={() => draft && onChoose(draft)}>Open draft in editor</button>}</div>
  </>;
}
