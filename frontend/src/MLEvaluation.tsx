import { useState } from 'react';
import { api } from './api';
import type { Row } from './api';

type Sample={id:string;group:string;label:'sensitive'|'public';split:'train'|'test';text:string};
const detectors=['payment_card','ssn','email','secret','health','source_code','confidential'];
export function MLEvaluation({canEdit}:{canEdit:boolean}) {
  const [samples,setSamples]=useState<Sample[]>([]);
  const [draft,setDraft]=useState<Sample>({id:'',group:'',label:'sensitive',split:'train',text:''});
  const [file,setFile]=useState<File|null>(null);
  const [threshold,setThreshold]=useState(.9);
  const [selected,setSelected]=useState(detectors);
  const [result,setResult]=useState<Row|null>(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const add=()=>{setSamples([...samples,{...draft,id:draft.id||`sample-${samples.length+1}`}]);setDraft({...draft,id:'',text:''});setFile(null);setResult(null);};
  async function evaluate() {
    setBusy(true);setError('');setResult(null);
    try {
      const body=new FormData();body.append('file',file||new File([samples.map(s=>JSON.stringify(s)).join('\n')],'labeled-samples.jsonl',{type:'application/x-ndjson'}));
      body.append('threshold',String(threshold));body.append('baseline_detectors',JSON.stringify(selected));
      setResult(await api('/ml/evaluate',{method:'POST',body}));
    } catch(e) {setError(e instanceof Error?e.message:'Evaluation failed');} finally {setBusy(false);}
  }
  function download() {const url=URL.createObjectURL(new Blob([samples.map(s=>JSON.stringify(s)).join('\n')],{type:'application/x-ndjson'}));const link=document.createElement('a');link.href=url;link.download='labeled-evaluation-samples.jsonl';link.click();URL.revokeObjectURL(url);}
  return <section className="panel"><div className="panel-header"><h2>Local ML evaluation</h2></div><div className="panel-body">
    <p>Compare a local text classifier with selected built-in detectors. Evaluation only; results never change transfer decisions.</p>
    <details><summary>ⓘ Evaluation and privacy information</summary><p>Label representative sensitive documents and ordinary documents, including examples existing rules miss. Group excerpts and variations from the same source together. Keep entire source groups in either training or testing. Use a separate final holdout after choosing settings. The local server trains an ephemeral Naive Bayes classifier; samples and models are not saved there. This browser keeps drafted samples only until you leave or refresh this screen. Download them explicitly if needed.</p><p>The baseline includes selected built-in detectors. It does not evaluate custom policies, EDM or IDM. Small or repetitive samples cannot establish production accuracy. The model score is uncalibrated and does not prove sensitivity. An uncertain prediction is reported separately and never causes blocking.</p></details>
    <details><summary>Add and label examples</summary>
      <label>Source group<input value={draft.group} maxLength={100} onChange={e=>setDraft({...draft,group:e.target.value})} placeholder="One document family, for example design-001" /></label>
      <label>Label<select value={draft.label} onChange={e=>setDraft({...draft,label:e.target.value as Sample['label']})}><option value="sensitive">Sensitive target category</option><option value="public">Ordinary / public</option></select></label>
      <label>Use for<select value={draft.split} onChange={e=>setDraft({...draft,split:e.target.value as Sample['split']})}><option value="train">Training</option><option value="test">Independent testing</option></select></label>
      <label>Example text<textarea value={draft.text} maxLength={16000} onChange={e=>setDraft({...draft,text:e.target.value})} /></label>
      <button disabled={!canEdit||busy||!draft.group.trim()||!draft.text.trim()||samples.length>=2000} onClick={add}>Add labeled example</button>
      <p>{samples.length} examples drafted. Minimum: two training and one independent test example for each label.</p>
      <button disabled={!samples.length} onClick={download}>Download drafted examples</button>
    </details>
    <label>Or upload labeled examples (.jsonl)<input type="file" accept=".jsonl,.ndjson" disabled={!canEdit||busy} onChange={e=>{setFile(e.target.files?.[0]||null);setResult(null);}} /></label>
    <details><summary>ⓘ File format</summary><p>One JSON object per line with id, group, label (sensitive/public), split (train/test) and text. UTF-8; up to 2 MiB, 2,000 samples and one million total text characters. Source groups and identical text must not cross training/test splits.</p></details>
    <label>Score threshold<input type="number" min={.5} max={.999} step={.001} value={threshold} onChange={e=>setThreshold(Number(e.target.value))} disabled={!canEdit||busy}/></label>
    <fieldset><legend>Baseline detectors</legend>{detectors.map(id=><label key={id}><input type="checkbox" checked={selected.includes(id)} disabled={!canEdit||busy} onChange={()=>setSelected(selected.includes(id)?selected.filter(v=>v!==id):[...selected,id])}/>{id.replaceAll('_',' ')}</label>)}</fieldset>
    <button disabled={!canEdit||busy||(!file&&!samples.length)||!selected.length} onClick={evaluate}>{busy?'Evaluating locally…':'Run evaluation'}</button>
    {error&&<p role="alert">{error}</p>}
    {result&&<div><h3>Evaluation results</h3><p>Evaluation only · {result.model} · {result.duration_ms} ms</p><table><thead><tr><th>Measure</th><th>Local classifier</th><th>Built-in baseline</th></tr></thead><tbody>{['precision','recall','false_positive_rate','coverage'].map(key=><tr key={key}><td>{key.replaceAll('_',' ')}</td><td>{(result.classifier[key]*100).toFixed(1)}%</td><td>{(result.baseline[key]*100).toFixed(1)}%</td></tr>)}</tbody></table><p>Uncertain classifier results: {result.classifier.uncertain}. Models are not deployed.</p><details><summary>ⓘ Counts and limitations</summary><pre>{JSON.stringify({counts:result.counts,confusion:result.classifier.confusion,limitations:result.limitations},null,2)}</pre></details></div>}
  </div></section>;
}
