import {readFileSync} from 'node:fs';
import {normalize} from '../../src/ingest.mjs';

export const loadCorpus = name => JSON.parse(readFileSync(new URL('../../data/benchmark/'+name,import.meta.url),'utf8'));
export function corpus(){
  const events=loadCorpus('scenarios.json').flatMap(batch=>{
    const {events,rejected}=normalize(batch.rows,{datasetId:batch.datasetId});
    if(rejected.length) throw Error('Invalid QA corpus: '+JSON.stringify(rejected));
    return events;
  });return {events,truth:loadCorpus('labels.json').groups};
}
export function outputs(incidents){
  return incidents.map(i=>i.events.map(e=>e.eventId).sort()).sort((a,b)=>a[0].localeCompare(b[0]));
}
const form=(tp,fp,fn)=>({tp,fp,fn,precision:tp+fp?tp/(tp+fp):null,recall:tp+fn?tp/(tp+fn):null});
const pk=(a,b)=>JSON.stringify([a,b].sort());
export function scoreGrouping(groups,truth) {
  const seen=new Set(groups.flat());
  if(seen.size!==groups.flat().length||seen.size!==Object.keys(truth).length||Object.keys(truth).some(id=>!seen.has(id)))throw Error('Predicted partition lost, repeated, or introduced unique alerts');
  const have=new Set(groups.flatMap(group=>group.flatMap((a,i)=>group.slice(i+1).map(b=>pk(a,b)))));
  const want=new Set(Object.keys(truth).flatMap((a,i,all)=>all.slice(i+1).filter(b=>truth[a]===truth[b]).map(b=>pk(a,b))));
  const tp=[...have].filter(p=>want.has(p)).length;
  return {...form(tp,have.size-tp,want.size-tp),mixedGroups:groups.filter(g=>new Set(g.map(id=>truth[id])).size>1).length,
    splitTrueGroups:Object.values(Object.groupBy(Object.keys(truth),id=>truth[id])).filter(gt=>groups.filter(g=>g.some(id=>gt.includes(id))).length>1).length,
    workItems:groups.length};
}
function canon(x){return x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canon(x[k])])):x;}
export function bucketBaseline(events){
  // Independent comparator: exact semantic equality of projected fields; then a UTC
  // quarter-hour bucket partition per dataset+tenant. No entity or ATT&CK rules.
  const seen=new Map(),buckets=new Map();
  for(const e of events){const {inputRow,evidenceRef,...content}=e;const key=JSON.stringify(canon(content));if(seen.has(key))continue;seen.set(key,e);
    const bk=JSON.stringify([e.datasetId,e.tenant,Math.floor(Date.parse(e.timestamp)/900000)]);
    if(!buckets.has(bk))buckets.set(bk,[]);buckets.get(bk).push(e.eventId);}
  return [...buckets.values()];
}
export function qaMaps(incidents,truth){
  const rows=incidents.flatMap(i=>i.events.map(e=>({ref:e.eventId,stage:i.stages.filter(s=>s.evidenceIds.includes(e.nodeId)).map(s=>s.id),tech:(e.techniques??[]).map(t=>t.id)})));
  const names=Object.keys(truth);if(new Set(rows.map(r=>r.ref)).size!==names.length||rows.length!==names.length||rows.some(r=>!truth[r.ref]))throw Error('Incomplete mapping predictions');
  let tp=0,fp=0,fn=0,stagetp=0,stagefp=0,stagefn=0,exact=0,coverage=0,neg=0,rightNeg=0;
  for(const r of rows){const gt=truth[r.ref];const s=new Set(r.stage);if(s.has(gt.stage))stagetp++;else stagefn++;stagefp+=[...s].filter(t=>t!==gt.stage).length;
    const pred=new Set(r.tech),exp=new Set(gt.techniques);for(const t of pred)exp.has(t)?tp++:fp++;for(const t of exp)if(!pred.has(t))fn++;
    if(pred.size===exp.size&&[...exp].every(t=>pred.has(t)))exact++;if(pred.size)coverage++;if(!exp.size){neg++;if(!pred.size)rightNeg++;}
  }
  return {rows:rows.length,observableStages:form(stagetp,stagefp,stagefn),techniques:{...form(tp,fp,fn),
    exactSetMatch:exact/rows.length,mappedRows:coverage,coverage:coverage/rows.length,
    expectedAbstentions:neg,correctAbstentions:rightNeg}};
}
