/** Deterministic offline SOC evidence correlation. Pure apart from runtimeMs.
 * Input is normalized telemetry; never read credentials, perform remediation,
 * execute message text, or request anything from a network. Linkage scores are
 * rule strengths, NOT probability of compromise. Time direction is not causality.
 */
import {annotate,rulepackVersion} from './techniques.mjs';
export {rulepackVersion};
const clock=()=>globalThis.performance?.now?.() ?? Date.now();
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const canonical=v=>v==null||typeof v!=='object'?JSON.stringify(v):Array.isArray(v)?'['+v.map(canonical).join(',')+']':'{'+Object.keys(v).filter(k=>v[k]!==undefined).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';
const clean=v=>v==null?'':String(v).trim();
const token=v=>{const s=clean(v);return /^(?:-|unknown|unspecified|n\/a|na|null|none|undefined|not available|0x0)$/i.test(s)?'':s;};
const fold=v=>token(v).toLowerCase();
const ip=v=>{const s=fold(v);return !s||s==='0.0.0.0'||s==='::'||s==='::1'||/^127\./.test(s)?'':s;};
const safeFacts=v=>{
  if(!v||typeof v!=='object'||Array.isArray(v))return undefined;
  const out={};for(const k of ['eventCode','query','destinationHost','service','protocol','processName','sourceIp','destinationIp','bytesOut']){
    if(Object.hasOwn(v,k)&&(typeof v[k]==='string'||Number.isFinite(v[k])))out[k]=typeof v[k]==='string'?v[k].slice(0,512):v[k];
  }return Object.keys(out).length?out:undefined;
};
const bounded=(n,def)=>Number.isFinite(n)&&n>0?Math.min(n,86400000):def;
const key=(...fields)=>JSON.stringify(fields);
const scoped=parts=>parts.map(x=>encodeURIComponent(String(x).toWellFormed())).join('/');
const label={
 login_failure:'Failed authentication',login_success:'Successful authentication',process_start:'Process execution',
 service_change:'Service change',dns_query:'DNS query',connection_allowed:'Allowed connection',
 connection_blocked:'Blocked connection',data_transfer:'Data transfer'
};
const hash32=s=>{let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);}return(h>>>0).toString(16).padStart(8,'0');};
function subject(e){return {d:token(e.datasetId),t:token(e.tenant),h:fold(e.host),u:token(e.user),s:token(e.session),i:ip(e.sourceIp)};}
function shape(e) {
  // Only normalized, non-secret fields are used to decide exact equality.
  // Conflicting content sharing the same ID must survive as separate evidence.
  const obj={};for(const k of ['timestamp','action','severity','message','host','user','session','eventId','sourceIp','destinationIp','bytesOut','processName','process','protocol','eventCode','query','destinationHost','service','evidence','rawSafe'])if(e[k]!==undefined)obj[k]=e[k];
  return canonical(obj);
}
function normalizedRows(input){
  const scopedMap=new Map(),events=[],warnings=[];
  let invalid=0,duplicates=0,conflicts=0,late=0;
  const previous=new Map();
  for(let i=0;i<input.length;i++){
    const x=input[i];
    if(!x||typeof x!=='object'||!clean(x.id)||!token(x.source)||!token(x.action)||typeof x.timestamp!=='string'||!/(?:Z|[+-]\d{2}:\d{2})$/i.test(x.timestamp)||!Number.isFinite(Date.parse(x.timestamp))){
      invalid++;continue;
    }
    const e={};for(const k of ['id','source','action','message','host','user','session','datasetId','tenant','sourceIp','destinationIp','processName','process','protocol','eventCode','query','destinationHost','service'])if(x[k]!==undefined)e[k]=clean(x[k]);
    for(const k of ['eventId','bytesOut'])if(typeof x[k]==='string'||Number.isFinite(x[k]))e[k]=x[k];
    for(const k of ['evidence','rawSafe']){const safe=safeFacts(x[k]);if(safe)e[k]=safe;}
    const time=Date.parse(x.timestamp);e.timestamp=new Date(time).toISOString();
    e.severity=Number.isFinite(Number(x.severity))?Math.max(0,Math.min(10,Number(x.severity))):0;
    const sourceK=key(e.datasetId||'',e.tenant||'',e.source);
    if(time<(previous.get(sourceK)??-Infinity))late++;previous.set(sourceK,Math.max(previous.get(sourceK)??-Infinity,time));
    const sourceId=scoped([e.datasetId||'',e.tenant||'',e.source,e.eventId||e.id]);
    const ekey=shape(e);let versions=scopedMap.get(sourceId);if(!versions){versions=new Map();scopedMap.set(sourceId,versions);}
    const rowRef={row:Number.isSafeInteger(x.inputRow)&&x.inputRow>0?x.inputRow:i+1,...(token(x.evidenceRef)?{ref:clean(x.evidenceRef)}:{})};
    if(versions.has(ekey)){const prior=versions.get(ekey);prior.observations++;prior.evidenceRefs.push(rowRef);duplicates++;}
    else{if(versions.size)conflicts++;e.observations=1;e.evidenceRefs=[rowRef];versions.set(ekey,e);}
  }
  for(const [base,versions] of scopedMap) {
    const list=[...versions.entries()].sort(([a],[b])=>cmp(a,b));
    for(let v=0;v<list.length;v++){const e=list[v][1];e.nodeId=base+(list.length>1?'#v'+(v+1):'');events.push(e);}
  }
  events.sort((a,b)=>cmp(a.timestamp,b.timestamp)||cmp(a.nodeId,b.nodeId));
  if(invalid)warnings.push(invalid+' invalid normalized row(s) excluded; a source, action, id and timestamp with a timezone are required.');
  if(conflicts)warnings.push(conflicts+' source-scoped ID conflict(s); non-identical records retained as separate evidence.');
  if(late)warnings.push(late+' out-of-order row(s) within a source; timeline reconstructed by recorded UTC event time, not arrival order.');
  return {events,warnings,invalid,duplicates,late,conflicts};
}
function review(events){
  const actions=new Set(events.map(e=>e.action)),recs=[];
  if(actions.has('login_failure')||actions.has('login_success'))recs.push('Compare the recorded sign-in with the identity provider history and approved session context.');
  if(actions.has('process_start')||actions.has('service_change'))recs.push('Review process and service records against approved administration and software changes.');
  if([...actions].some(a=>['dns_query','connection_blocked','connection_allowed','data_transfer'].includes(a)))recs.push('Review the recorded network destination and transfer context against the host baseline.');
  if(events.length===1)recs.push('Seek an independent source before drawing conclusions from this isolated observation.');
  if(!recs.length)recs.push('Inspect the source records and verify the interpretation with the responsible analyst.');
  return recs;
}
function finish(g){
  const events=g.events,edges=g.edges,stageMap=new Map();annotate(events);
  for(const e of events){let st=stageMap.get(e.action);if(!st){st={id:e.action,label:Object.hasOwn(label,e.action)?label[e.action]:e.action.replaceAll('_',' '),evidenceIds:[],status:'observed'};stageMap.set(e.action,st);}st.evidenceIds.push(e.nodeId);}
  const sources=[...new Set(events.map(e=>e.source))].sort();
  const h=events[0].host||'unresolved host';const short=events.length>1?'Correlated activity':'Isolated observation';
  const n=events.length,confidence=edges.length?Math.round(100*edges.reduce((s,e)=>s+e.confidence,0)/edges.length)/100:0;
  return {id:'INC-'+hash32(events[0].nodeId),title:short+' · '+h,severity:events.reduce((m,e)=>Math.max(m,e.severity),0),
    confidence,confidenceBasis:'Mean heuristic linkage strength; not a probability of compromise. A singleton has no linkage evidence and displays zero.',
    start:events[0].timestamp,end:events[n-1].timestamp,sources,datasetId:events[0].datasetId||'',tenant:events[0].tenant||'',
    events,edges,stages:[...stageMap.values()],recommendations:review(events)};
}
export function correlate(input, options={}) {
  if(!Array.isArray(input))throw new TypeError('correlate expects an array of normalized records');
  const start=clock();const windowMs=bounded(options.windowMs,15*60000),span=bounded(options.maxSpanMs,45*60000);
  const {events,warnings,invalid,duplicates,late,conflicts}=normalizedRows(input);
  const groups=[],anchors=new Map();let unresolved=0,ambiguous=0;
  // Low-specificity keys never become edges. Bounded candidate sets defend
  // analyst responsiveness when a shared account or NAT address is very common.
  const remember=(k,g,e,t)=>{
    let bucket=anchors.get(k);if(!bucket){bucket={members:new Map(),saturatedUntil:-Infinity};anchors.set(k,bucket);}
    for(const [other,o] of bucket.members){if(t-o.t>windowMs||t-other.start>span)bucket.members.delete(other);}
    bucket.members.set(g,{e,t});
    if(bucket.members.size>64){bucket.members.clear();bucket.saturatedUntil=t+windowMs;}
  };
  const lookup=(k,t,p)=>{
    const b=anchors.get(k);if(!b)return {hits:[]};if(t<=b.saturatedUntil)return {hits:[],over:true};
    const hits=[];for(const [g,o] of b.members){
      if(t-o.t>windowMs||t-g.start>span){b.members.delete(g);continue;}
      if((g.session&&p.s&&g.session!==p.s)||(g.user&&p.u&&g.user!==p.u))continue;
      hits.push({g,prior:o.e});
    }return {hits};
  };
  for(const e of events){
    const p=subject(e),t=Date.parse(e.timestamp);
    const safeScope=p.d&&p.t&&p.h;
    // Session and user identifiers are case-sensitive; hostname is DNS-case-insensitive.
    const strong=safeScope&&p.s?key('session',p.d,p.t,p.h,p.s):null;
    const support=safeScope&&p.u&&p.i?key('context',p.d,p.t,p.h,p.u,p.i):null;
    let hits=[],over=false,score=0,why='';
    if(strong){const res=lookup(strong,t,p);hits=res.hits;over=!!res.over;if(hits.length){score=.94;why='Same dataset, tenant, host and explicit session; no conflicting known user.';}}
    if(!over&&!hits.length&&support){const res=lookup(support,t,p);hits=res.hits;over=!!res.over;if(hits.length){score=.73;why='Same dataset, tenant, host, user and source IP; no contradictory known session.';}}
    let g;
    if(hits.length===1&&!over){
      g=hits[0].g;const prior=hits[0].prior;
      g.edges.push({from:prior.nodeId,to:e.nodeId,confidence:score,reason:why,evidenceIds:[prior.nodeId,e.nodeId],type:'inferred',temporalOrder:e.timestamp===prior.timestamp?'same recorded time; no observed precedence':'earlier recorded time; causation unverified',deltaMs:t-Date.parse(prior.timestamp)});
    }else{
      if(hits.length>1||over)ambiguous++;if(!strong&&!support)unresolved++;
      g={start:t,session:p.s,user:p.u,events:[],edges:[]};groups.push(g);
    }
    g.session||=p.s;g.user||=p.u;g.events.push(e);
    if(strong)remember(strong,g,e,t);if(support)remember(support,g,e,t);
  }
  let incidents=groups.map(finish);const ids=new Map();
  for(const inc of incidents){const seq=(ids.get(inc.id)||0)+1;ids.set(inc.id,seq);if(seq>1)inc.id+='-'+seq;}
  incidents.sort((a,b)=>b.severity-a.severity||cmp(a.start,b.start)||cmp(a.id,b.id));
  const observedSources=new Set(events.map(e=>e.source));const missing=Array.isArray(options.expectedSources)?[...new Set(options.expectedSources.map(clean))].filter(s=>s&&!observedSources.has(s)).sort():[];
  if(missing.length)warnings.push('Expected source(s) not observed: '+missing.join(', ')+'. Absence is not evidence of no activity.');
  if(unresolved)warnings.push(unresolved+' observation(s) lacked a usable scoped identity; preserved without inferring a relationship.');
  if(ambiguous)warnings.push(ambiguous+' ambiguous or congested identity match(es) left unlinked rather than guessing.');
  const acceptedCount=input.length-invalid;
  return {incidents,metrics:{inputCount:input.length,acceptedCount,rejectedCount:invalid,uniqueCount:events.length,duplicateCount:duplicates,
    conflictCount:conflicts,outOfOrderCount:late,incidentCount:incidents.length,compression:acceptedCount?1-incidents.length/acceptedCount:0,
    excludedSourceCount:missing.length,ambiguousCount:ambiguous,unresolvedCount:unresolved,runtimeMs:Number((clock()-start).toFixed(3))},warnings};
}
