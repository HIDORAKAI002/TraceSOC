import {readFileSync,writeFileSync} from 'node:fs';
import os from 'node:os';
import {performance} from 'node:perf_hooks';
import {normalize} from '../src/ingest.mjs';
import {correlate,rulepackVersion} from '../src/engine.mjs';
import {corpus,loadCorpus,outputs,scoreGrouping,bucketBaseline,qaMaps} from './lib/qa-metrics.mjs';

const {events,truth}=corpus(),r=correlate(events),base=bucketBaseline(events);
const joined=scoreGrouping(outputs(r.incidents),truth),bscore=scoreGrouping(base,truth);
const inputs=loadCorpus('mapping.json'),mapEvents=normalize(inputs,{datasetId:'mapping-benchmark'}).events;
const mapping=qaMaps(correlate(mapEvents).incidents,loadCorpus('mapping-truth.json'));
const hidden=normalize(loadCorpus('missing-context.json'),{datasetId:'boundary'}).events;
const htruth=loadCorpus('missing-context-truth.json');
const boundary={about:'Four oracle-known 2-record groups. Two retain joint identity, one crosses machines and one loses identifiers. This deliberately tests an unsupported boundary.',engine:scoreGrouping(outputs(correlate(hidden).incidents),htruth),timeBuckets:scoreGrouping(bucketBaseline(hidden),htruth)};

const load=name=>JSON.parse(readFileSync(new URL('../data/'+name,import.meta.url),'utf8'));
const rawPublic=load('recorded-lanl.json'),pub=normalize(rawPublic,{datasetId:'recorded-lanl'}),pr=correlate(pub.events);
const publicReplay={actualRows:rawPublic.length,accepted:pub.events.length,rejected:pub.rejected.length,
  sourceFamilies:[...new Set(pub.events.map(e=>e.source))],projectedSchemaFamilies:['Windows authentication','process start/end','router flow','DNS'],
  inferredWorkItems:pr.metrics.incidentCount,inferredEdges:pr.incidents.flatMap(i=>i.edges).length,
  fieldAccuracy:null,note:'12 published, de-identified examples; no field incident labels or cross-dataset alignment. A synthetic epoch renders relative seconds only.'};

function rawLoad(n){
  const arr=[];const types=[{source:'auth',outcome:'success'},{source:'endpoint',event_code:4688,processName:'calc.exe'},{source:'network',kind:'dns',query:'printer.example'},{source:'firewall',decision:'allow'}];
  for(let i=0;i<n;i++){
    if(i%10===9){arr.push({...arr[arr.length-1]});continue;}
    const run=Math.floor(i/10),offset=i%10;
    arr.push({eventId:'perf-'+i,tenant:'tenant-'+run%2,host:'host-'+run%53,user:'user-'+run%21,session:'work-'+run,
      timestamp:new Date(Date.UTC(2025,0,10,12,0,0)+run*8000+offset*500).toISOString(),
      ...types[offset%4],message:'synthetic timing observation'});
  }
  return JSON.stringify(arr);
}
const rnd=n=>+n.toFixed(2),pct=(xs,p)=>rnd([...xs].sort((a,b)=>a-b)[Math.ceil(xs.length*p)-1]);
function times(n){
  const text=rawLoad(n),opts={datasetId:'perf'},warmups=3,repeats=21;
  function one(){const start=performance.now(),p=normalize(text,opts),middle=performance.now(),q=correlate(p.events),end=performance.now();
    if(p.rejected.length||p.events.length!==n||q.metrics.uniqueCount!==n-n/10||q.metrics.incidentCount!==n/10)throw Error('Invalid performance fixture or unexpected output');
    return [middle-start,end-middle,end-start];}
  const first=one();for(let i=0;i<warmups;i++)one();
  const results=Array.from({length:repeats},one),names=['jsonParseAndNormalize','correlation','combined'];
  return {rows:n,bytes:Buffer.byteLength(text),unique:n-n/10,workItems:n/10,warmups,repeats,
    firstCallMs:Object.fromEntries(names.map((k,i)=>[k,rnd(first[i])])),
    warmMs:Object.fromEntries(names.map((k,i)=>[k,{p50:pct(results.map(v=>v[i]),.50),p95:pct(results.map(v=>v[i]),.95)}]))};
}
const result={measuredAtUtc:new Date().toISOString(),rules:rulepackVersion,synthetic:{
  grouping:{raw:r.metrics.inputCount,unique:r.metrics.uniqueCount,duplicates:r.metrics.duplicateCount,
    expectedWorkItems:new Set(Object.values(truth)).size,engine:{...joined,compression:r.metrics.compression},
    baseline:{...bscore,compression:1-bscore.workItems/events.length},note:'Pairwise metrics over a constructed partition; work-item reduction not measured analyst time saved.'},
  mapping,boundary},publicReplay,
  timing:{environment:{cpu:os.cpus()[0].model,logicalCPUs:os.cpus().length,ramGiB:rnd(os.totalmem()/2**30),os:os.type()+' '+os.release(),arch:os.arch(),node:process.version},
    methodology:'Wall-clock execution using Node performance.now(); single process, same JSON string, fixed mixed-source workload, 10% exact duplicates. One first size-specific call, three warmups, then 21 measured repeats. Nearest-rank percentiles. Excludes generation, disk I/O, network, browser graph rendering and analyst latency. Other processes/GC can affect results.',
    samples:[times(1000),times(5000)]}};
const file=new URL('../docs/benchmark-results.json',import.meta.url);writeFileSync(file,JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result,null,2));
