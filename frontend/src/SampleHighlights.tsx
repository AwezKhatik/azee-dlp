import type { Row } from './api';

export function sampleHighlightParts(sample:string,findings:Row[]) {
  const chars=Array.from(sample);
  const spans=findings.flatMap(item=>item.sample_spans||[]).filter((span:unknown)=>Array.isArray(span)&&span.length===2&&Number.isInteger(span[0])&&Number.isInteger(span[1])&&span[0]>=0&&span[1]>span[0]&&span[1]<=chars.length).sort((a:number[],b:number[])=>a[0]-b[0]);
  const merged:number[][]=[];
  for(const [start,end] of spans){const last=merged[merged.length-1];if(last&&start<=last[1])last[1]=Math.max(last[1],end);else merged.push([start,end]);}
  const parts:{text:string;matched:boolean}[]=[];let offset=0;
  for(const [start,end] of merged){if(start>offset)parts.push({text:chars.slice(offset,start).join(''),matched:false});parts.push({text:chars.slice(start,end).join(''),matched:true});offset=end;}
  if(offset<chars.length)parts.push({text:chars.slice(offset).join(''),matched:false});
  return parts;
}

export default function SampleHighlights({sample,findings}:{sample:string;findings:Row[]}) {
  return <div className="classification-sample-highlight" aria-label="Qualifying matches in supplied sample">{sampleHighlightParts(sample,findings).map((part,index)=>part.matched?<mark key={index}>{part.text}</mark>:<span key={index}>{part.text}</span>)}</div>;
}
