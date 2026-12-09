import { useEffect, useState } from "react";
import { api } from "./api";
import type { Row } from "./api";

export default function OCRHealth() {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Row | null>(null);
  useEffect(() => { api("/ocr/health-check").then(setResult).catch(() => {}); }, []);
  async function check() {
    setBusy(true);
    try { setResult(await api("/ocr/health-check", { method: "POST" })); }
    catch (error) { setResult({ ready: false, code: error instanceof Error ? error.message : "Check failed" }); }
    finally { setBusy(false); }
  }
  return <div><button disabled={busy} onClick={check}>{busy ? "Checking runtime and models…" : "Check OCR readiness"}</button>
    {result && <p role="status">{result.ready ? "Ready — isolated model initialization and synthetic recognition passed." : `Not ready — ${result.code}`}{result.duration_ms ? ` (${(result.duration_ms/1000).toFixed(1)} s)` : ""}</p>}
    <details><summary>Readiness information</summary>Startup checks run in the background when local and server OCR are enabled. This button reruns model initialization and synthetic recognition in a separate process. Readiness does not prove coverage of every document or change the OCR toggle. No document content is submitted.</details></div>;
}
