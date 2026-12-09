import { useEffect, useId, useRef, useState } from "react";
import { Info, Plus, RefreshCw, Download } from "lucide-react";
import { api, send, date } from "./api";
import type { Row } from "./api";
import {
  defaultDictionaryOptions,
  dictionaryDraftPayload,
  dictionaryEntries,
  dictionaryMatchCount,
  dictionaryTestPayload,
} from "./dictionaryManagerModel";
import type { DictionaryOptions } from "./dictionaryManagerModel";
import SampleHighlights from "./SampleHighlights";

type Props = {
  canEdit: boolean;
  canTest?: boolean;
  onChanged?: () => void;
  onUse?: (dictionary: Row, options: DictionaryOptions) => void;
};
const message = (error: unknown) =>
  error instanceof Error
    ? error.message
    : "The dictionary request could not be completed.";
const emptyDraft = () =>
  ({
    name: "",
    description: "",
    category: "Custom",
    enabled: true,
    text: "",
  }) as Row;

export default function DictionaryManager({
  canEdit,
  canTest = canEdit,
  onChanged,
  onUse,
}: Props) {
  const id = useId();
  const [catalog, setCatalog] = useState<Row | null>(null);
  const [draft, setDraft] = useState<Row | null>(null);
  const [revision, setRevision] = useState(0);
  const [query, setQuery] = useState("");
  const [entryQuery, setEntryQuery] = useState("");
  const [entry, setEntry] = useState("");
  const [options, setOptions] = useState(defaultDictionaryOptions);
  const [sample, setSample] = useState("");
  const [result, setResult] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saved, setSaved] = useState(false);
  const generation = useRef(0);
  useEffect(() => {
    let live = true;
    api("/classification-library")
      .then((data) => {
        if (live) setCatalog(data);
      })
      .catch((reason) => {
        if (live) setError(message(reason));
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
      generation.current++;
    };
  }, []);
  const parsed = dictionaryEntries(draft?.text || "");
  function invalidate() {
    generation.current++;
    setResult(null);
    setTesting(false);
  }
  function change(patch: Row) {
    invalidate();
    setDraft((value) => (value ? { ...value, ...patch } : value));
    setSaved(false);
    setNotice("");
  }
  function select(value: Row) {
    if (
      draft &&
      !saved &&
      !window.confirm("Discard the current unsaved dictionary draft?")
    )
      return;
    invalidate();
    setDraft({ ...value, text: (value.keywords || []).join("\n") });
    setRevision(catalog?.library_revision ?? 0);
    setOptions(defaultDictionaryOptions());
    setSample("");
    setSaved(Boolean(value.id));
    setError("");
    setNotice("");
    setEntryQuery("");
    setEntry("");
  }
  async function refresh() {
    setLoading(true);
    setError("");
    try {
      setCatalog(await api("/classification-library"));
      setNotice(
        "Catalog refreshed. Open a dictionary again to edit its latest revision.",
      );
    } catch (reason) {
      setError(message(reason));
    } finally {
      setLoading(false);
    }
  }
  async function save() {
    if (!draft) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const body = dictionaryDraftPayload(draft, revision);
      const data = await send(
        draft.id
          ? `/classification-library/categories/${encodeURIComponent(draft.id)}`
          : "/classification-library/categories",
        body,
        draft.id ? "PUT" : "POST",
      );
      setCatalog(data);
      setRevision(data.library_revision ?? 0);
      const stored = (data.categories || []).find((item: Row) =>
        draft.id
          ? item.id === draft.id
          : item.is_custom && item.name === body.name,
      );
      if (!stored)
        throw new Error(
          "Dictionary saved, but its refreshed entry was not returned. Refresh the catalog before continuing.",
        );
      setDraft({ ...stored, text: (stored.keywords || []).join("\n") });
      setSaved(true);
      setNotice(
        "Dictionary saved. Existing policy keyword copies are unchanged; use this saved dictionary in a classifier to apply its entries.",
      );
      onChanged?.();
    } catch (reason) {
      setError(message(reason));
    } finally {
      setBusy(false);
    }
  }
  async function test() {
    setError("");
    setResult(null);
    const current = ++generation.current;
    try {
      const payload = dictionaryTestPayload(parsed.entries, sample, options);
      setTesting(true);
      const aggregate = await send("/policies/test", payload);
      if (current !== generation.current) return;
      setResult(aggregate);
    } catch (reason) {
      if (current === generation.current) setError(message(reason));
    } finally {
      if (current === generation.current) setTesting(false);
    }
  }
  function exportEntries() {
    const url = URL.createObjectURL(
      new Blob([parsed.entries.join("\n") + "\n"], {
        type: "text/plain;charset=utf-8",
      }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "azee-dlp-dictionary.txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <div className="classification-hub-content dictionary-manager">
      <section className="panel" aria-labelledby={`${id}-heading`}>
        <div className="panel-head">
          <div className="help-heading">
            <h2 id={`${id}-heading`}>Dictionary Manager</h2>
            <details className="info-help">
              <summary aria-label="Information about dictionary management">
                <Info size={16} />
              </summary>
              <div className="info-help-content">
                Dictionaries hold literal words and phrases. Saved entries can
                be copied into a classifier; existing policy keyword copies do
                not automatically change. Category dictionaries and custom
                dictionaries share the existing classification library and
                version checks. Matching options below are simulation and
                classifier-use settings, not properties stored on a dictionary.
              </div>
            </details>
          </div>
          <div className="inline">
            <button
              className="button secondary"
              type="button"
              disabled={busy || testing || loading}
              onClick={refresh}
            >
              <RefreshCw size={16} />
              Refresh
            </button>
            {canEdit && (
              <button
                className="button primary"
                type="button"
                disabled={busy || testing || loading}
                onClick={() => select(emptyDraft())}
              >
                <Plus size={16} />
                Create dictionary
              </button>
            )}
          </div>
        </div>
        <div className="panel-body">
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          {notice && <p role="status">{notice}</p>}
          <div className="field">
            <label htmlFor={`${id}-search`}>Search dictionaries</label>
            <input
              id={`${id}-search`}
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Name, category or description"
            />
          </div>
          {loading && <p role="status">Loading dictionaries…</p>}
          {catalog && (
            <div
              className="table-wrap"
              role="region"
              aria-label="Dictionary catalog"
              tabIndex={0}
            >
              <table>
                <thead>
                  <tr>
                    {[
                      "Dictionary",
                      "Category",
                      "Entries",
                      "Status / updated",
                      "Actions",
                    ].map((value) => (
                      <th key={value} scope="col">
                        {value}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {(catalog.categories || [])
                    .filter((item: Row) =>
                      `${item.name} ${item.category || ""} ${item.description}`
                        .toLowerCase()
                        .includes(query.toLowerCase()),
                    )
                    .map((item: Row) => (
                      <tr key={item.id}>
                        <td>
                          <strong>{item.name}</strong>
                          <small>
                            {item.is_custom
                              ? "Custom dictionary"
                              : "Built-in category dictionary"}
                          </small>
                        </td>
                        <td>{item.category || item.name}</td>
                        <td>{(item.keywords || []).length}</td>
                        <td>
                          <span className="chip">
                            {item.enabled === false
                              ? "Disabled"
                              : "Operational"}
                          </span>
                          <small>{date(item.updated_at)}</small>
                        </td>
                        <td>
                          <button
                            className="button secondary"
                            disabled={busy || testing}
                            type="button"
                            onClick={() => select(item)}
                          >
                            {canEdit ? "Manage" : "View"} {item.name}
                          </button>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          )}
          {!draft && (
            <p className="muted">
              Select a dictionary to review entries and run a test, or create a
              custom dictionary.
            </p>
          )}
        </div>
      </section>
      {draft && (
        <section className="panel" aria-labelledby={`${id}-draft-heading`}>
          <div className="panel-head">
            <h2 id={`${id}-draft-heading`}>
              {draft.id ? draft.name : "Create dictionary"}
            </h2>
            <span className="chip" role="status">
              {saved ? "Saved" : "Unsaved draft"} · {parsed.entries.length}{" "}
              entries
            </span>
          </div>
          <div className="panel-body">
            <div className="form-grid">
              <div className="field">
                <label htmlFor={`${id}-name`}>Dictionary name</label>
                <input
                  id={`${id}-name`}
                  maxLength={100}
                  value={draft.name}
                  disabled={!canEdit || Boolean(draft.id && !draft.is_custom)}
                  onChange={(event) => change({ name: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor={`${id}-category`}>Category</label>
                <input
                  id={`${id}-category`}
                  maxLength={100}
                  value={draft.category || draft.name}
                  disabled={!canEdit || Boolean(draft.id && !draft.is_custom)}
                  onChange={(event) => change({ category: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor={`${id}-description`}>Description</label>
                <textarea
                  id={`${id}-description`}
                  maxLength={2000}
                  value={draft.description || ""}
                  disabled={!canEdit || Boolean(draft.id && !draft.is_custom)}
                  onChange={(event) =>
                    change({ description: event.target.value })
                  }
                />
              </div>
              {(!draft.id || draft.is_custom) && (
                <label className="check-label">
                  <input
                    type="checkbox"
                    checked={draft.enabled !== false}
                    disabled={!canEdit}
                    onChange={(event) =>
                      change({ enabled: event.target.checked })
                    }
                  />
                  Enabled for new classifier imports
                </label>
              )}
              {draft.id && !draft.is_custom && (
                <p className="muted">
                  Built-in category names and descriptions are fixed. Their
                  dictionary entries remain editable.
                </p>
              )}
            </div>

            <div className="field">
              <label htmlFor={`${id}-entries`}>Words or phrases</label>
              <textarea
                id={`${id}-entries`}
                rows={6}
                value={draft.text}
                disabled={!canEdit}
                onChange={(event) => change({ text: event.target.value })}
                aria-describedby={`${id}-entries-help`}
              />
              <small id={`${id}-entries-help`}>
                Bulk paste one literal word or phrase per line. Up to 100 unique
                entries, each up to 256 characters. Punctuation is literal.
              </small>
            </div>
            <details>
              <summary>Entry tools</summary>{" "}
              {canEdit && (
                <div className="form-grid">
                  <div className="field">
                    <label htmlFor={`${id}-entry`}>Add a word or phrase</label>
                    <input
                      id={`${id}-entry`}
                      maxLength={256}
                      value={entry}
                      onChange={(event) => setEntry(event.target.value)}
                    />
                  </div>
                  <div className="inline">
                    <button
                      className="button secondary"
                      type="button"
                      disabled={!entry.trim() || parsed.entries.length >= 100}
                      onClick={() => {
                        change({
                          text: [draft.text, entry.trim()]
                            .filter(Boolean)
                            .join("\n"),
                        });
                        setEntry("");
                      }}
                    >
                      Add entry
                    </button>
                  </div>
                </div>
              )}
              <div className="inline">
                <button
                  className="button secondary"
                  type="button"
                  disabled={!canEdit || !parsed.duplicates}
                  onClick={() => change({ text: parsed.entries.join("\n") })}
                >
                  Remove {parsed.duplicates} duplicate(s)
                </button>
                <button
                  className="button secondary"
                  type="button"
                  disabled={!parsed.entries.length}
                  onClick={exportEntries}
                >
                  <Download size={16} />
                  Export entries
                </button>
                <div className="field">
                  <label htmlFor={`${id}-import`}>
                    Import UTF-8 text entries
                  </label>
                  <input
                    id={`${id}-import`}
                    type="file"
                    accept=".txt,text/plain"
                    disabled={!canEdit}
                    onChange={async (event) => {
                      const file = event.target.files?.[0];
                      if (!file) return;
                      if (file.size > 64 * 1024) {
                        setError(
                          "Dictionary imports support text files up to 64 KiB.",
                        );
                        return;
                      }
                      try {
                        const content = new TextDecoder("utf-8", {
                          fatal: true,
                        }).decode(await file.arrayBuffer());
                        change({
                          text: [draft.text, content]
                            .filter(Boolean)
                            .join("\n"),
                        });
                      } catch {
                        setError("Import a valid UTF-8 text file.");
                      }
                    }}
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor={`${id}-entry-search`}>Filter entries</label>
                <input
                  id={`${id}-entry-search`}
                  type="search"
                  value={entryQuery}
                  onChange={(event) => setEntryQuery(event.target.value)}
                />
              </div>
              <ul>
                {parsed.entries
                  .filter((term) =>
                    term.toLowerCase().includes(entryQuery.toLowerCase()),
                  )
                  .map((term) => (
                    <li key={term}>
                      <span>{term}</span>
                      {canEdit && (
                        <button
                          className="text-button"
                          type="button"
                          aria-label={`Remove entry ${term}`}
                          onClick={() =>
                            change({
                              text: parsed.entries
                                .filter((value) => value !== term)
                                .join("\n"),
                            })
                          }
                        >
                          Remove
                        </button>
                      )}
                    </li>
                  ))}
              </ul>
            </details>
            <details>
              <summary>Matching options</summary>
              <div className="form-grid">
                <div className="field">
                  <label htmlFor={`${id}-match`}>Matching mode</label>
                  <select
                    id={`${id}-match`}
                    value={options.match}
                    onChange={(event) => {
                      invalidate();
                      setOptions({
                        ...options,
                        match: event.target.value as DictionaryOptions["match"],
                      });
                    }}
                  >
                    <option value="whole_term">
                      Whole term or exact literal phrase
                    </option>
                    <option value="substring">Literal substring</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor={`${id}-exclusions`}>
                    Excluded nearby terms
                  </label>
                  <textarea
                    id={`${id}-exclusions`}
                    rows={3}
                    value={options.exclusions}
                    onChange={(event) => {
                      invalidate();
                      setOptions({
                        ...options,
                        exclusions: event.target.value,
                      });
                    }}
                  />
                </div>
                <div className="field">
                  <label htmlFor={`${id}-distance`}>
                    Exclusion distance (characters)
                  </label>
                  <input
                    id={`${id}-distance`}
                    type="number"
                    min={0}
                    max={1000}
                    step={1}
                    value={options.distance}
                    onChange={(event) => {
                      invalidate();
                      setOptions({
                        ...options,
                        distance: Number(event.target.value),
                      });
                    }}
                  />
                </div>
              </div>
              <details className="info-help">
                <summary aria-label="Information about supported dictionary matching">
                  <Info size={16} />
                </summary>
                <div className="info-help-content">
                  The existing keyword engine ignores case and matches literal
                  phrases, with substring or whole-term boundaries. Any
                  qualifying occurrence matches. Case sensitivity, positive
                  nearby-context requirements and configurable occurrence
                  thresholds are not dictionary settings; use supported
                  pattern/context classifiers for those requirements. Exclusions
                  suppress a candidate when an excluded term is within the
                  configured gap before or after it.
                </div>
              </details>
            </details>
            <div className="field">
              <label htmlFor={`${id}-sample`}>Synthetic sample text</label>
              <textarea
                id={`${id}-sample`}
                rows={4}
                value={sample}
                onChange={(event) => {
                  invalidate();
                  setSample(event.target.value);
                }}
              />
              <small>
                No security incident is created. Samples are sent to your DLP
                server for simulation; do not paste unrelated confidential
                information.
              </small>
            </div>
            <button
              className="button primary"
              type="button"
              disabled={
                !canTest || testing || busy || Boolean(parsed.issues.length)
              }
              onClick={test}
            >
              {testing ? "Testing dictionary…" : "Run dictionary test"}
            </button>
            {!canTest && (
              <p className="muted">
                Administrators and analysts can run classification simulations.
              </p>
            )}
            {result && (
              <div role="status" className="pattern">
                <h3>
                  {result.inspection_complete !== true
                    ? "Incomplete inspection"
                    : result.matched
                      ? "Dictionary matched"
                      : "No qualifying dictionary match"}
                </h3>
                <p>
                  Dictionary: <mark>{draft.name || "Unsaved dictionary"}</mark>{" "}
                  · {dictionaryMatchCount(result)} qualifying occurrence(s) ·
                  Simulation decision: {result.action}
                </p>
                <p>
                  {result.inspection_complete !== true
                    ? "This result must not be treated as a clean scan."
                    : result.matched
                      ? "The server found at least one literal occurrence that passed the selected boundary and exclusion checks."
                      : "No entry passed the selected matching and nearby-exclusion checks."}
                </p>
                <ul>
                  {(result.findings || []).map(
                    (finding: Row, index: number) => (
                      <li key={index}>
                        {finding.label}: {finding.count} occurrence(s) ·{" "}
                        {finding.masked || "[redacted]"}
                      </li>
                    ),
                  )}
                </ul>
                <p className="muted">
                  Findings stay redacted. Highlighting below uses qualifying
                  server offsets in your supplied sample. This simulation does
                  not demonstrate endpoint prevention.
                </p>
                <SampleHighlights
                  sample={sample}
                  findings={(result.findings || []).filter(
                    (finding: Row) => finding.detector === "keyword",
                  )}
                />
              </div>
            )}
            <div className="modal-actions">
              {canEdit && (
                <button
                  className="button primary"
                  type="button"
                  disabled={busy || testing || Boolean(parsed.issues.length)}
                  onClick={save}
                >
                  {busy ? "Saving…" : "Save dictionary"}
                </button>
              )}
              {onUse && (
                <button
                  className="button secondary"
                  type="button"
                  disabled={
                    !saved ||
                    draft.enabled === false ||
                    busy ||
                    testing ||
                    !parsed.entries.length
                  }
                  onClick={() =>
                    onUse({ ...draft, keywords: parsed.entries }, options)
                  }
                >
                  Use in classifier
                </button>
              )}
            </div>
            <div role="status" className="muted">
              {parsed.entries.length} unique entries · {parsed.duplicates}{" "}
              duplicate(s) ·{" "}
              {parsed.issues.length
                ? parsed.issues.join(" ")
                : "Entry limits satisfied"}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
