import { useState } from "react";
import { blankPolicy, date } from "./api";
import type { Row } from "./api";

const groups: Record<string, string> = {
  pii: "Personal Information (PII)", financial: "Financial & Payment Information",
  pci: "Financial & Payment Information", healthcare: "Healthcare & Medical Information",
  security: "Credentials & Secrets", corporate: "Corporate Confidential Information",
  infrastructure: "Infrastructure & Operational Information",
  india: "India-Specific Personal & Financial Information",
};
const engineGroups: Record<string, string> = {
  ssn: groups.pii, email: groups.pii, payment_card: groups.pci, health: groups.healthcare,
  secret: groups.security, confidential: groups.corporate, source_code: "Intellectual Property & Source Code",
};
const frameworks: Record<string, string> = { pci: "PCI DSS", healthcare: "HIPAA" };

export function catalogItems(library: Row, detectors: Row[], profiles: Row[], policies: Row[]): Row[] {
  const engine = detectors.map(detector => ({
    ...detector, id: "detector:" + detector.id, name: detector.label,
    category: engineGroups[detector.id] || groups.pii, method: "Built-in detector",
    framework: detector.id === "payment_card" ? "PCI DSS" : detector.id === "health" ? "HIPAA" : "",
    linked_policy_count: policies.filter(policy => policy.conditions?.detectors?.includes(detector.id)).length,
    policy: { ...blankPolicy(), conditions: { match: "any", detectors: [detector.id] } },
  }));
  const definitions = (library.categories || []).flatMap((group: Row) =>
    (group.definitions || []).map((definition: Row) => ({
      ...definition, legacyDefinition: true,
      category: definition.id === "employee_id" ? "Employee & HR Information" : groups[group.id] || "Custom Classifications",
      framework: frameworks[group.id] || "", method: "Pattern matching",
      policy: { ...blankPolicy(), custom_patterns: [definition] },
    })),
  );
  return [...engine, ...definitions, ...profiles.map(item => ({
    ...item, is_custom: true, profile: { id: item.id, revision: item.revision },
    method: detectionMethods(item.policy).join(" + "),
  }))];
}

function detectionMethods(policy: Row) {
  return [
    policy.keywords?.length && "Keywords",
    (policy.custom_patterns?.length || policy.conditions?.detectors?.length) && "Pattern matching",
    policy.edm_rules?.length && "EDM",
    (policy.protected_document_ids?.length || policy.fingerprints?.length) && "Fingerprinting",
    (policy.conditions?.classification_label_ids?.length || policy.conditions?.classification_levels?.length) && "Labels",
  ].filter(Boolean);
}

export function ClassificationCoverage() {
  return <dl className="classification-coverage-summary">
    <dt>Endpoint local</dt><dd>Unavailable for classification decisions. The agent extracts content and can read local tags.</dd>
    <dt>Server evaluation</dt><dd>Supported for configured inspection paths and available resources.</dd>
    <dt>Offline detection</dt><dd>Unavailable. The agent queues observations for later evaluation.</dd>
    <dt>Real-time enforcement</dt><dd>Partial. Managed copy requires a server decision before writing. The managed upload gateway can enforce policy. Discovery and folder watching report observations.</dd>
  </dl>;
}

export default function ClassificationCatalog({items, editable, canTest, onEdit, onAssign, onTest, onToggle}: {
  items: Row[]; editable: boolean; canTest: boolean;
  onEdit: (item: Row, duplicate: boolean) => void; onAssign: (item: Row) => void;
  onTest: (item: Row) => void; onToggle: (item: Row) => void;
}) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [framework, setFramework] = useState("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState("");
  const categories = [...new Set(items.map(item => String(item.category)))].sort();
  const associations = [...new Set(["PCI DSS", "HIPAA", "GDPR", "CCPA/CPRA", "GLBA", ...items.map(item => String(item.framework || "")).filter(Boolean)])];
  const filtered = items.filter(item => (!category || item.category === category) &&
    (!framework || item.framework === framework) &&
    [item.name, item.category, item.description, item.catalog_id].some(value => String(value || "").toLowerCase().includes(query.trim().toLowerCase())));
  const lastPage = Math.max(0, Math.ceil(filtered.length / 12) - 1);
  const currentPage = Math.min(page, lastPage);
  const item = items.find(row => row.id === selected);
  return <section className="panel classification-catalog">
    <div className="panel-body">
      <div className="classification-filters">
        <label>Search<input type="search" value={query} onChange={e => { setQuery(e.target.value); setPage(0); }} /></label>
        <label>Category<select value={category} onChange={e => { setCategory(e.target.value); setPage(0); }}>
          <option value="">All categories</option>{categories.map(value => <option key={value}>{value}</option>)}
        </select></label>
        <label>Framework association<select value={framework} onChange={e => { setFramework(e.target.value); setPage(0); }}>
          <option value="">All frameworks</option>{associations.map(value => <option key={value}>{value}</option>)}
        </select></label>
      </div>
      <div className="table-wrap"><table>
        <thead><tr>{["Classification", "Category", "Detection method", "Type", "Status", "Policies", "Modified", "Actions"].map(label => <th key={label} scope="col">{label}</th>)}</tr></thead>
        <tbody>{filtered.slice(currentPage * 12, (currentPage + 1) * 12).map(row => <tr key={row.id}>
          <td><strong>{row.name}</strong></td><td>{row.category}</td><td>{row.method}</td>
          <td>{row.is_custom ? "Custom" : "Built-in"}</td><td>{row.enabled === false ? "Disabled" : "Available"}</td>
          <td>{row.linked_policy_count ?? 0}</td><td>{row.updated_at ? date(row.updated_at) : "—"}</td>
          <td><button className="text-button" aria-label={`View ${row.name}`} onClick={() => setSelected(row.id)}>View</button></td>
        </tr>)}</tbody>
      </table></div>
      {!filtered.length && <p role="status">No classifications match these filters.</p>}
      {filtered.length > 0 && <div className="classification-section-heading">
        <span>{currentPage * 12 + 1}–{Math.min((currentPage + 1) * 12, filtered.length)} of {filtered.length}</span>
        <div className="inline">
          <button className="button secondary" disabled={!currentPage} onClick={() => setPage(currentPage - 1)}>Previous</button>
          <button className="button secondary" disabled={currentPage === lastPage} onClick={() => setPage(currentPage + 1)}>Next</button>
        </div>
      </div>}
      {item && <section className="pattern" aria-label="Classification details">
        <div className="classification-section-heading"><h2>{item.name}</h2><button className="text-button" onClick={() => setSelected("")}>Close details</button></div>
        <p>{item.description}</p>
        <p>{item.category} · {item.method} · Version {item.revision || item.source_revision || 1}</p>
        {item.framework && <p>Framework association: {item.framework}. Association is informational.</p>}
        <details><summary>Detection conditions</summary>
          <p>Match {item.policy.conditions?.match === "all" ? "all required conditions" : "any condition"}.</p>
          {item.policy.custom_patterns?.map((pattern: Row, index: number) => <div key={index}>
            <code className="definition-pattern">{pattern.pattern}</code>
            <p>Validator: {pattern.validator || "None"} · Minimum matches: {pattern.min_matches || 1}</p>
            {!!pattern.context_keywords?.length && <p>Required context: {pattern.context_keywords.join(", ")}</p>}
            {!!pattern.context_excluded_keywords?.length && <p>Excluded context: {pattern.context_excluded_keywords.join(", ")}</p>}
          </div>)}
          {!!item.policy.keywords?.length && <p>{item.policy.keywords.length} configured terms</p>}
        </details>
        <details><summary>Endpoint and offline coverage</summary><ClassificationCoverage /></details>
        <div className="inline">
          {canTest && <button className="button secondary" onClick={() => onTest(item)}>Test</button>}
          {editable && <>
            <button className="button secondary" onClick={() => onEdit(item, true)}>Duplicate</button>
            {item.profile && <><button className="button secondary" onClick={() => onEdit(item, false)}>Edit</button>
              <button className="button secondary" onClick={() => onToggle(item)}>{item.enabled === false ? "Enable" : "Disable"}</button></>}
            <button className="button primary" disabled={item.enabled === false} onClick={() => onAssign(item)}>Use in DLP Policy</button>
          </>}
        </div>
        {item.profile && <small>Changes and availability apply to future policy assignments. Existing policies retain their assigned conditions.</small>}
      </section>}
    </div>
  </section>;
}
