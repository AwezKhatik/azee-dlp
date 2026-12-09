import { useEffect, useState } from 'react';
import { api, date, list } from './api';
import type { Row } from './api';

export default function ClassificationOverview({revision, admin, onNavigate, onCreate}: {revision:number;admin:boolean;onNavigate:(target:string)=>void;onCreate:()=>void}) {
  const [data,setData]=useState<Record<string,Row>>({});
  const [errors,setErrors]=useState<Record<string,string>>({});
  const [loading,setLoading]=useState(true);
  useEffect(()=>{let live=true;setLoading(true);setData({});setErrors({});
    const paths=['/classification-library','/detectors','/edm-datasets','/protected-documents','/ocr/status','/endpoints',...(admin?['/classification-labels','/audit']:[])];
    Promise.allSettled(paths.map(path=>api(path))).then(results=>{if(!live)return;const next:Record<string,Row>={}, failed:Record<string,string>={};results.forEach((result,i)=>{if(result.status==='fulfilled')next[paths[i]]=result.value;else failed[paths[i]]=String(result.reason);});setData(next);setErrors(failed);setLoading(false);});
    return()=>{live=false;};},[revision,admin]);
  const catalog=data['/classification-library'];
  const groups:Row[]=catalog?.categories||[];
  const definitions=groups.flatMap(group=>group.definitions||[]);
  const metrics=[
    ['Sensitive data types',catalog?definitions.length:undefined,'/classification-library','sensitive'],
    ['Custom classifiers',catalog?definitions.filter(item=>item.is_custom).length:undefined,'/classification-library','custom'],
    ['Dictionaries',catalog?groups.length:undefined,'/classification-library','dictionaries'],
    ['EDM datasets',data['/edm-datasets']?.total,'/edm-datasets','edm'],
    ['Protected documents',data['/protected-documents']?.total,'/protected-documents','idm'],
    ['Classification labels',data['/classification-labels']?.total,'/classification-labels','labels'],
  ];
  const endpoints=data['/endpoints']?list(data['/endpoints']).filter(item=>!item.is_demo):null;
  const ocr=data['/ocr/status'];
  const audit=data['/audit']?list(data['/audit']).filter(item=>/classification|label|dataset|document|ocr|idm/.test(item.action||'')).slice(0,8):[];
  return <>
    <div className="classification-actions">{admin&&<button className="button primary" onClick={onCreate}>Create classifier</button>}{admin&&<button className="button secondary" onClick={()=>onNavigate('edm')}>Import dataset</button>}<button className="button secondary" onClick={()=>onNavigate('testing')}>Test classification</button></div>
    {loading&&<p role="status">Loading classification inventory…</p>}
    <div className="classification-metrics">{metrics.map(([name,value,path,target])=><button key={String(name)} className="panel classification-metric" onClick={()=>onNavigate(String(target))}><span>{name}</span><strong>{value===undefined?(errors[String(path)]?'Error':(!admin&&target==='labels'?'Admin only':'—')):String(value)}</strong><small>{errors[String(path)]?'Inventory request failed':target==='sensitive'?'Configured definitions; policy activation is separate':'View configuration'}</small></button>)}</div>
    <div className="grid-two">
      <section className="panel"><div className="panel-head"><h2>Engine & extraction health</h2></div><div className="panel-body classification-stack"><div><strong>Classification API</strong><p>{catalog?'Operational — library API reachable':errors['/classification-library']?'Error — library unavailable':'Loading'}</p></div><div><strong>Server OCR</strong><p>{ocr?(ocr.enabled&&ocr.configured?'Configured and enabled':ocr.configured?'Configured; disabled':'Unavailable'):errors['/ocr/status']?'Error':'Loading'}</p><small>Configuration is not a completed model health check.</small><button className="text-button" onClick={()=>onNavigate('ocr')}>Open readiness and incomplete-scan settings</button></div><details><summary>Coverage boundaries</summary><p>EDM and document matching run centrally. ML is evaluation-only. Discovery reports files; prevention depends on supported managed inspection paths. No universal offline or application interception is implied.</p></details></div></section>
      <section className="panel"><div className="panel-head"><h2>Endpoint classification coverage</h2></div><div className="panel-body classification-stack">{endpoints?<><p>{endpoints.length} production endpoint records; {endpoints.filter(item=>item.status==='online').length} recently online.</p>{endpoints.length?<ul>{endpoints.map(item=><li key={item.id}><strong>{item.name}</strong> · {item.status}<small>{(item.capabilities||[]).join(' · ')||'No capabilities reported'}</small></li>)}</ul>:<p>No production endpoints enrolled.</p>}<small>Reported capabilities and heartbeat are not proof of OCR accuracy or full-system enforcement. Demonstration endpoints are excluded.</small></>:<p>{errors['/endpoints']?'Error loading endpoint reports':'Loading endpoint reports…'}</p>}</div></section>
    </div>
    <section className="panel"><div className="panel-head"><h2>Recent configuration changes</h2></div><div className="panel-body">{!admin?<p>Audit history requires administrator access.</p>:errors['/audit']?<p role="alert">Unable to load audit history.</p>:audit.length?<ul className="classification-audit">{audit.map(item=><li key={item.id}><strong>{item.action}</strong><span>{item.actor}</span><time>{date(item.created_at)}</time></li>)}</ul>:<p>No classification changes in the latest available audit records.</p>}</div></section>
  </>;
}
