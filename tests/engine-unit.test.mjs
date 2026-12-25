import test from 'node:test';
import assert from 'node:assert/strict';
import {correlate} from '../src/engine.mjs';
const base=Object.freeze({datasetId:'east',tenant:'acme',host:'Laptop-A',user:'analyst',session:'work-9',sourceIp:'192.0.2.40',action:'login_success',source:'auth',severity:4,message:'Authentication accepted.'});
const event=(id,s,over={})=>({...base,id,timestamp:new Date(Date.UTC(2026,0,1)+s*1000).toISOString(),...over});
const nodes=r=>r.incidents.flatMap(i=>i.events);
test('exact dedup retains row provenance; same original ID across sources remains distinct',()=>{
 const a=event('A',0,{inputRow:3,eventId:'77'}), b=event('B',5,{source:'endpoint',eventId:'77',action:'process_start'});
 const r=correlate([b,a,{...a,inputRow:8}]);assert.equal(r.metrics.inputCount,3);assert.equal(r.metrics.uniqueCount,2);assert.equal(r.metrics.duplicateCount,1);
 const [inc]=r.incidents;assert.equal(inc.events[0].id,'A');assert.deepEqual(inc.events[0].evidenceRefs,[{row:3},{row:8}]);assert.equal(inc.events[0].observations,2);assert.equal(inc.edges.length,1);assert.deepEqual(inc.edges[0].evidenceIds,inc.events.map(e=>e.nodeId));assert.equal(inc.edges[0].type,'inferred');
});
test('same original record ID with different payloads is preserved; graph IDs are unique and deterministic',()=>{
 const a=event('hashA',0,{eventId:'77',query:'one.invalid'}), b={...a,id:'hashB',query:'two.invalid'};
 const ids=xs=>nodes(correlate(xs)).map(x=>x.nodeId);assert.equal(new Set(ids([a,b])).size,2);assert.deepEqual(ids([a,b]),ids([b,a]));assert.equal(correlate([a,b]).metrics.conflictCount,1);
});
test('same identity across datasets, tenants, hosts, explicit sessions, or case-different users is never bridged',()=>{
 const pairs=[{datasetId:'west'},{tenant:'other'},{host:'Laptop-B'},{session:'different'},{user:'ANALYST'}];for(const other of pairs)assert.equal(correlate([event('A',0),event('B',1,other)]).incidents.length,2);
});
test('missing session must have independent corroboration; loopback and usernames are not keys',()=>{
 const check=(over,n)=>assert.equal(correlate([event('A',0,over),event('B',1,over)]).incidents.length,n);
 check({session:''},1);check({session:'',sourceIp:'127.0.0.1'},2);check({session:'-',user:''},2);check({tenant:''},2);check({datasetId:'unknown'},2);
});
test('uncertain multi-session join abstains even if both share host, account and IP',()=>{
 const r=correlate([event('A',0,{session:'1'}),event('B',4,{session:'2'}),event('C',7,{session:''})]);
 assert.equal(r.incidents.length,3);assert.equal(r.metrics.ambiguousCount,1);
});
test('event time and total span govern links; late input reconstructed but explicitly reported',()=>{
 const r=correlate([event('B',10),event('A',0),event('C',21),event('D',30)],{windowMs:11000,maxSpanMs:21000,expectedSources:['auth','firewall']});
 assert.equal(r.incidents.length,2);assert.deepEqual(r.incidents[0].events.map(e=>e.id),['A','B','C']);assert.equal(r.metrics.outOfOrderCount,1);assert.ok(r.warnings.some(w=>w.includes('firewall')));assert.equal(r.incidents[1].confidence,0);
});
test('sparse DNS or data transfer does not imply C2/exfiltration, and imported labels are ignored',()=>{
 const r=correlate([event('A',0,{action:'dns_query',source:'network',technique:'T1071.004',query:'example.invalid'}),event('B',2,{action:'data_transfer',source:'network',bytesOut:80000000,label:'exfiltration'})]);
 assert.ok(nodes(r).every(e=>e.techniques.length===0));assert.deepEqual(r.incidents[0].stages.map(s=>s.id),['dns_query','data_transfer']);
});
test('candidate annotations require observed supporting evidence; records say candidate and cite sources',()=>{
 const opts=[{action:'login_failure'},{action:'login_failure'},{action:'login_failure'},{protocol:'RDP'}, {action:'process_start',processName:'pwsh.exe'}, {action:'service_change',source:'endpoint',eventCode:'7045'},
 {action:'process_start',processName:'notepad.exe',message:'PowerShell reference manual viewed in the editor.'},{action:'login_success',protocol:'ssh',message:'RDP logon excluded by service desk.'}];
 const r=correlate(opts.map((o,i)=>event('id'+i,i,o)));const ns=nodes(r);assert.deepEqual(ns.map(e=>e.techniques.map(t=>t.id)),[[],[],['T1110'],['T1021.001'],['T1059.001'],['T1543.003'],[],[]]);
 assert.equal(ns[2].techniques[0].evidenceIds.length,3);assert.ok(ns[3].techniques[0].url.startsWith('https://attack.mitre.org/'));assert.equal(ns[3].techniques[0].status,'candidate');
});
test('invalid timestamps/records do not become links; empty input never produces NaN',()=>{
 const r=correlate([null,event('A',0,{timestamp:'custom'}),event('B',0,{timestamp:'2026-01-01T00:00:00'})]);assert.equal(r.metrics.rejectedCount,3);assert.equal(r.metrics.compression,0);assert.equal(correlate([]).incidents.length,0);
});
test('equal timestamps/unsafe subject strings keep unique escaped graph endpoints and deterministic topology',()=>{
 const records=[event('rec/1',0),event('rec#1',0),event('rec 1',0)];const a=correlate(records),b=correlate([...records].reverse());
 assert.equal(a.incidents[0].id,b.incidents[0].id);assert.deepEqual(a.incidents[0].edges,b.incidents[0].edges);assert.equal(new Set(a.incidents[0].events.map(e=>e.nodeId)).size,3);
});
test('same shared source address in different contexts creates no inferred edge',()=>{
 const r=correlate([event('A',0,{session:'',host:'desk-a'}),event('B',1,{session:'',host:'desk-b'})]);assert.equal(r.incidents.length,2);assert.ok(r.incidents.every(i=>i.edges.length===0));
});
test('does not mutate input even when frozen; scoring is linkage not compromise',()=>{
 const a=Object.freeze(event('a',0,{rawSafe:{password:'SYNTHETIC ONLY',service:'Print spooler'}}));const r=correlate([a]);assert.ok(!('techniques' in a));assert.deepEqual(r.incidents[0].events[0].rawSafe,{service:'Print spooler'});assert.equal(r.incidents[0].confidence,0);
});
