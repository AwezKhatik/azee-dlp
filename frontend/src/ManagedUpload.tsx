import { useEffect, useState } from 'react';
import { api, ApiError } from './api';

export default function ManagedUpload() {
  const [targets, setTargets] = useState<string[]>([]);
  const [target, setTarget] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  useEffect(() => {
    let live = true;
    api<{ targets: string[] }>('/gateway/targets').then(result => {
      if (live) setTargets(result.targets);
    }).catch(() => { if (live) setMessage('Upload destinations could not be loaded.'); });
    return () => { live = false; };
  }, []);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!file || !target || busy) return;
    setBusy(true);
    setMessage('Inspecting file before sending…');
    const data = new FormData();
    data.append('file', file);
    try {
      const result = await api<{ forwarded: boolean }>(`/gateway/forward/${encodeURIComponent(target)}`, { method: 'POST', body: data });
      setMessage(result.forwarded ? 'The approved destination acknowledged your upload.' : 'The file was not sent.');
    } catch (error) {
      setMessage(error instanceof ApiError && error.status === 403
        ? 'The file was not sent. Policy or incomplete inspection prevented this upload.'
        : error instanceof ApiError && error.status < 500
          ? error.message
          : 'Delivery is unconfirmed. Check the destination before retrying to avoid a duplicate.');
    } finally { setBusy(false); }
  }
  return <section className="panel" aria-labelledby="managed-upload-title">
    <h2 id="managed-upload-title">Protected upload</h2>
    <p>Inspect a file and send it to an administrator-approved destination. Protection applies to uploads through this form.</p>
    {!targets.length ? <p className="muted">No upload destinations are configured.</p> :
      <form onSubmit={submit}>
        <label>Destination<select value={target} onChange={event => setTarget(event.target.value)} disabled={busy} required>
          <option value="">Select destination</option>
          {targets.map(name => <option key={name} value={name}>{name}</option>)}
        </select></label>
        <label>File<input type="file" disabled={busy} required onChange={event => setFile(event.target.files?.[0] ?? null)} /></label>
        <button className="button primary" type="submit" disabled={busy || !file || !target}>{busy ? 'Inspecting…' : 'Inspect and send'}</button>
      </form>}
    <p role="status" aria-live="polite">{message}</p>
  </section>;
}
