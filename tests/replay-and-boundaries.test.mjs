import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {normalize} from '../src/ingest.mjs';
import {correlate} from '../src/engine.mjs';
import {loadCorpus,outputs,scoreGrouping} from '../scripts/lib/qa-metrics.mjs';
test('LANL published excerpt matches source rows and relative-second projection (not a labeled attack evaluation)',()=>{
 const rows=JSON.parse(readFileSync(new URL('../data/recorded-lanl.json',import.meta.url),'utf8'));
 const q=normalize(rows,{datasetId:'recorded-lanl'});assert.equal(rows.length,12);assert.deepEqual(q.rejected,[]);
 const expected=[
  ['auth','C625','login_success',1],['auth','C653','login_success',1],['auth','C660','login_success',1],
  ['endpoint','C553','process_start',1],['endpoint','C553','process_stop',1],['endpoint','C553','process_start',1],
  ['network','C3090','flow_observed',1],['network','C3538','flow_observed',1],['network','C4316','flow_observed',2],
  ['network','C161','dns_query',31],['network','C5642','dns_query',35],['network','C3380','dns_query',38]
 ];
 const expectedEndpointNames=['P16','P25','P25'];assert.deepEqual(q.events.filter(e=>e.source==='endpoint').map(e=>e.processName),expectedEndpointNames);
 assert.deepEqual(q.events.slice(6,9).map(e=>e.destinationHost),['C3420','C3371','C5030']);
 assert.deepEqual(q.events.slice(9).map(e=>e.query),['C2109','C528','C22841']);
 for(const [n,[src,host,action,sec]] of expected.entries()){const e=q.events[n];
   assert.deepEqual([e.source,e.host,e.action,rows[n].source_second],[src,host,action,sec]);assert.equal(e.timestamp,new Date(Date.UTC(2000,0,1)+(sec-1)*1000).toISOString());}
 const r=correlate(q.events);assert.equal(r.metrics.acceptedCount,12);assert.equal(r.metrics.uniqueCount,12);
});
test('a deliberately harder oracle-known corpus makes unsupported cross-host and identity-loss recall measurable',()=>{
 const {events}=normalize(loadCorpus('missing-context.json'),{datasetId:'boundary'});
 const out=correlate(events),score=scoreGrouping(outputs(out.incidents),loadCorpus('missing-context-truth.json'));
 assert.equal(score.tp,2);assert.equal(score.fn,2);assert.equal(score.fp,0);assert.equal(score.recall,0.5);
});
test('supported source-specific alias is accepted even if the row also carries an outcome field',()=>{
 const rows=[{source:'firewall',decision:'allow'},{source:'network',kind:'dns'}].map((r,i)=>({...r,outcome:'success',eventId:'mixed'+i,timestamp:'2025-01-08T12:00:00Z'}));
 const r=normalize(rows,{datasetId:'alias-check'});assert.deepEqual(r.rejected,[]);assert.deepEqual(r.events.map(e=>e.action),['connection_allowed','dns_query']);
});
