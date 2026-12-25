import test from 'node:test';
import assert from 'node:assert/strict';
import {normalize,parseInput} from '../src/ingest.mjs';
import {correlate} from '../src/engine.mjs';
import {corpus,loadCorpus,outputs,scoreGrouping,bucketBaseline,qaMaps} from '../scripts/lib/qa-metrics.mjs';
const ctx={datasetId:'lab'};
const basic=(id,sec,over={})=>({eventId:id,timestamp:new Date(1735718400000+sec*1000).toISOString(),tenant:'scope',host:'desk',user:'sam',session:'sess1',source:'auth',outcome:'success',...over});
const norm=(xs,opts=ctx)=>{const res=normalize(xs,opts);assert.deepEqual(res.rejected,[]);return res.events;};
const items=e=>correlate(e).incidents;
test('independent 14-event labeled partition; all published edges reference actual evidence',()=>{
  const {events,truth}=corpus();const {incidents,metrics}=correlate(events);const groups=outputs(incidents);
  const expected=Object.groupBy(Object.keys(truth),k=>truth[k]);assert.equal(metrics.uniqueCount,14);assert.equal(metrics.inputCount,16);assert.equal(metrics.duplicateCount,2);assert.equal(metrics.incidentCount,Object.keys(expected).length);
  const s=scoreGrouping(groups,truth);assert.equal(s.fp,0);assert.equal(s.fn,0);assert.equal(s.tp,10);
  const refs=incidents.flatMap(i=>i.events.flatMap(e=>e.evidenceRefs.map(r=>e.datasetId+':'+r.row))).sort();assert.deepEqual(refs,events.map(e=>e.datasetId+':'+e.inputRow).sort());
  for(const i of incidents){const nodes=new Set(i.events.map(x=>x.nodeId));const ordered=i.events.map(e=>e.timestamp);assert.deepEqual(ordered,[...ordered].sort());
    for(const edge of i.edges){assert.equal(edge.type,'inferred');assert.ok(nodes.has(edge.from)&&nodes.has(edge.to));assert.ok(edge.reason.length);assert.deepEqual(edge.evidenceIds,[edge.from,edge.to]);assert.ok(edge.confidence>=0&&edge.confidence<=1);}
    for(const st of i.stages){assert.equal(st.status,'observed');assert.ok(st.evidenceIds.length&&st.evidenceIds.every(id=>nodes.has(id)));}}
});
test('time-only comparator exposes same-window false merges despite perfect pair recall',()=>{
  const {events,truth}=corpus();const b=scoreGrouping(bucketBaseline(events),truth);assert.equal(b.tp,10);assert.equal(b.fn,0);assert.ok(b.fp>0);assert.ok(b.mixedGroups>0);
});
test('shuffling arrival order yields the same scoped partition and timeline edges',()=>{
  const {events}=corpus();const reverse=[...events].reverse();const a=correlate(events),b=correlate(reverse);
  assert.deepEqual(outputs(a.incidents),outputs(b.incidents));const edges=x=>x.incidents.flatMap(i=>i.edges.map(e=>e.from+' => '+e.to)).sort();
  assert.deepEqual(edges(a),edges(b));assert.ok(a.metrics.outOfOrderCount>0);
});
test('separate tenant, dataset, host, and explicitly contradictory sessions never merge',()=>{
  for(const change of [{tenant:'other'},{host:'other'},{session:'sess2'},{user:'else'}]){
    assert.equal(items(norm([basic('a',0),basic('b',3,change)])).length,2,JSON.stringify(change));}
  assert.equal(items([...norm([basic('a',0)]),...norm([basic('a',0)],{datasetId:'separate'})]).length,2);
});
test('NAT-only, missing tenant and local/unknown placeholders do not imply shared identity',()=>{
  for(const over of [{session:'',host:'',user:'',sourceIp:'192.0.2.1'}, {tenant:''},{session:'',sourceIp:'127.0.0.1'},{session:'0x0',sourceIp:'::1'}]){
    assert.equal(items(norm([basic('a',0,over),basic('b',5,over)])).length,2,JSON.stringify(over));}
});
test('one event matching two known sessions via fallback stays unlinked',()=>{
  const common={sourceIp:'192.0.2.7'};
  const r=correlate(norm([basic('a',0,common),basic('b',10,{...common,session:'sess2'}),basic('c',20,{...common,session:''})]));
  assert.equal(r.metrics.incidentCount,3);assert.ok(r.metrics.ambiguousCount>0);
});
test('window boundaries and clock offsets: convert UTC before ordering; do not invent corrected clocks',()=>{
  const w=1000;const cases=[[0,1,1],[0,2,2]];
  for(const [a,b,n] of cases)assert.equal(correlate(norm([basic('a',a),basic('b',b)]),{windowMs:w}).incidents.length,n);
  const f=basic('a',0,{timestamp:'2025-01-01T13:30:00+05:30'});const g=basic('b',0,{timestamp:'2025-01-01T08:00:01Z'});
  const r=correlate(norm([g,f]));assert.equal(r.incidents[0].edges[0].deltaMs,1000);assert.equal(r.metrics.outOfOrderCount,1);
  const skew=correlate(norm([basic('a',0),basic('b',3600)]));assert.equal(skew.incidents.length,2);
});
test('total span bounds a transitive chain even when adjacent gaps fit',()=>{
  const xs=Array.from({length:7},(_,i)=>basic('slot'+i,i*10*60));const r=correlate(norm(xs));
  assert.ok(r.incidents.length>=2);for(const i of r.incidents)assert.ok(Date.parse(i.end)-Date.parse(i.start)<=45*60000);
});
test('source ID reuse does not erase distinct observations or changed query evidence',()=>{
  const dns={source:'network',action:'dns_query',query:'library.example'};
  const orig=basic('shared',0,dns),other=basic('shared',0,{...dns,query:'door.example'});
  const separate=basic('shared',0,{source:'firewall',action:'connection_allowed'});
  const r=correlate(norm([orig,orig,other,separate]));
  assert.equal(r.metrics.uniqueCount,3);assert.equal(r.metrics.duplicateCount,1);assert.ok(r.metrics.conflictCount>=1);
  assert.deepEqual(r.incidents.flatMap(i=>i.events).filter(e=>e.source==='network').map(e=>e.query).sort(),['door.example','library.example']);
});
test('18-row event-level stage and candidate mapping corpus including abstention counterexamples',()=>{
  const truth=loadCorpus('mapping-truth.json'),xs=norm(loadCorpus('mapping.json'));const r=qaMaps(items(xs),truth);
  assert.equal(r.rows,18);assert.equal(r.observableStages.fp,0);assert.equal(r.observableStages.fn,0);
  assert.equal(r.techniques.fp,0);assert.equal(r.techniques.fn,0);assert.equal(r.techniques.correctAbstentions,r.techniques.expectedAbstentions);
  assert.ok(r.techniques.coverage>0&&r.techniques.coverage<1);
  for(const i of items(xs))for(const e of i.events)for(const t of e.techniques){assert.equal(t.status,'candidate');assert.ok(t.evidenceIds.length>0);}
});
test('malformed data is rejected with a reason; secrets and supplied reference labels are not projected',()=>{
  assert.throws(()=>parseInput('abc','xml'),/unsupported/i);assert.throws(()=>parseInput('[oops','json'));assert.throws(()=>parseInput('a,a\n1,2','csv'));
  const bad=normalize([basic('b',0,{source:'unrecognized'}),basic('c',0,{timestamp:'not a timestamp'}),basic('d',0,{severity:99})]);assert.equal(bad.events.length,0);assert.equal(bad.rejected.length,3);
  const [e]=norm([basic('a',0,{password:'SYNTHETIC_ONLY',technique:'T1059.001',label:'anything'})]);assert.equal(e.password,undefined);assert.equal(e.technique,undefined);assert.equal(e.label,undefined);
  assert.deepEqual(items([e])[0].events[0].techniques,[]);
});
test('projected source models accept JSON, NDJSON, quoted CSV; substantive unsupported input is rejected',()=>{
  const row=basic('a',5);const json=JSON.stringify(row);
  const expected=norm([row]);assert.deepEqual(norm(json),expected);assert.deepEqual(norm(json+'\n'+json).length,2);
  const csv='eventId,timestamp,tenant,host,user,session,source,outcome,message\nx,2025-01-01T00:00:00Z,t,h,u,s,auth,success,"a, b"';assert.equal(norm(csv)[0].message,'a, b');
  assert.equal(normalize([{nameless:1}]).events.length,0);
});
test('inert marker remains data; analysis does not fetch, mutate input or emit executable actions',()=>{
  const marker='<em>QA marker; treat as literal text</em>';const records=norm([basic('one',0,{message:marker})]);const snap=JSON.stringify(records);
  const original=globalThis.fetch;globalThis.fetch=()=>{throw Error('Unexpected network action');};try{
    const r=correlate(records,{expectedSources:['auth','firewall']});assert.equal(r.incidents[0].events[0].message,marker);assert.equal(JSON.stringify(records),snap);
    assert.ok(r.warnings.some(w=>w.includes('firewall')));for(const i of r.incidents){assert.ok(i.recommendations.every(x=>typeof x==='string'));assert.equal(i.commands,undefined);assert.equal(i.responseActions,undefined);}
  }finally{globalThis.fetch=original;}
});
test('empty and invalid engine records produce no fabricated incidents',()=>{
  const r=correlate([{},null]);assert.equal(r.metrics.rejectedCount,2);assert.deepEqual(r.incidents,[]);assert.equal(correlate([]).metrics.compression,0);
});
