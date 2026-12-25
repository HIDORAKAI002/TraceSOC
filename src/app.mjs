import {normalize,parseInput,INPUT_LIMITS} from './ingest.mjs';
import {correlate} from './engine.mjs';
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;};
const sv=(tag,attrs={},txt)=>{const e=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,v);if(txt!==undefined)e.textContent=txt;return e;};
const val=(id,t)=>$(id).textContent=t;
const on=(id,ev,fn)=>$(id).addEventListener(ev,fn);
const ids=e=>String(e.nodeId??e.id);
const nice=s=>String(s??'').replaceAll('_',' ');
const short=(s,n)=>String(s??'').length>n?String(s).slice(0,n-1)+'…':String(s??'');
const pct=v=>Math.round(Number(v)*100)+'%';
const num=v=>Number(v).toLocaleString('en-US');
const clock=t=>String(t).slice(11,19), day=t=>String(t).slice(0,10);
const sortTime=(a,b)=>a.timestamp.localeCompare(b.timestamp)||ids(a).localeCompare(ids(b));
const srcLabels={auth:'Authentication',endpoint:'Endpoint',firewall:'Firewall',network:'Network',generic:'Generic'};
const sName=s=>Object.hasOwn(srcLabels,s)?srcLabels[s]:nice(s);
const setopts=(s,arr,keep='')=>{s.replaceChildren(...arr.map(([v,t])=>{const o=el('option','',t);o.value=v;return o}));if([...s.options].some(o=>o.value===keep))s.value=keep;};
const st={base:[],sources:[],result:{incidents:[],metrics:{},warnings:[]},rejected:[],ingestNotes:[],name:'',kind:'',scope:'',active:null,caseId:'',selection:null,review:new Map(),ov:0,caseLimit:70,tlLimit:75,graphPage:0,tab:'timeline',replay:null,cursor:null,ticket:0,baseline:null};
function feedback(t,error=false){if(error){val('alert',t);$('alert').hidden=false}else{val('status',t)}}
const killReplay=()=>{if(st.replay!==null)clearInterval(st.replay);st.replay=null;st.cursor=null;val('play','Play event replay')};
const scopeKey=c=>JSON.stringify([st.scope,st.kind,$('missing').checked?$('missing-source').value:'',c.id,c.events.map(ids),c.edges.map(x=>[x.from,x.to,x.confidence])]);
function setdata(rows,name,kind,datasetId){
 const norm=normalize(rows,{datasetId});if(norm.events.length===0)throw Error(norm.rejected[0]?.reason||'No normalized events found. Check source and timestamp fields.');
 killReplay();st.base=norm.events;st.name=name;st.kind=kind;st.scope=datasetId;st.sources=[...new Set(st.base.map(e=>e.source))].sort();st.rejected=norm.rejected;st.ingestNotes=norm.warnings;st.review.clear();st.caseId='';st.active=null;st.selection=null;st.tab='timeline';st.caseLimit=70;st.tlLimit=75;st.graphPage=0;st.baseline=null;
 $('filter').value='';$('missing').checked=false;$('missing-source').disabled=true;$('review-note').value='';
 setopts($('source-filter'),[['','All sources'],...st.sources.map(s=>[s,sName(s)])]);
 setopts($('missing-source'),st.sources.map(s=>[s,sName(s)]),st.sources.includes('endpoint')?'endpoint':st.sources[0]);
 val('dataset',name);val('provenance',kind);$('alert').hidden=true;refresh();feedback(name+' loaded locally. '+st.result.metrics.uniqueCount+' unique events.');
}
async function loadSample(recorded=false){const ticket=++st.ticket;try{
 const r=await fetch(recorded?'./data/recorded-lanl.json':'./data/demo.json',{credentials:'omit',cache:'no-store'});if(!r.ok)throw Error('Sample unavailable ('+r.status+').');const rows=await r.json();if(ticket!==st.ticket)return;
 setdata(rows,recorded?'LANL four-source excerpt':'Mixed-source replay',recorded?'Recorded public data':'Synthetic sample',recorded?'lanl-excerpt':'demo');
 }catch(e){if(ticket===st.ticket)feedback('Could not load sample. '+e.message+' Use the local server (npm start), or import logs.',true);}}
on('reload','click',()=>loadSample());on('lanl','click',()=>loadSample(true));on('import','click',()=>$('file').click());
on('file','change',async()=>{const f=$('file').files?.[0];if(!f)return;const ticket=++st.ticket;try{
 if(f.size>INPUT_LIMITS.bytes)throw Error('Files must be 2 MiB or smaller.');const input=await f.text();if(ticket!==st.ticket)return;
 const fmt=f.name.toLowerCase().endsWith('.csv')?'csv':/\.(ndjson|jsonl)$/i.test(f.name)?'ndjson':'auto';setdata(parseInput(input,fmt),f.name,'Local file','local');
 }catch(e){feedback('Import failed: '+e.message+' Previous dataset unchanged.',true);}finally{$('file').value='';}});
function refresh(){
 const take=st.cursor===null?st.base:st.base.slice(0,st.cursor),omit=$('missing').checked?$('missing-source').value:null;
 const rows=omit?take.filter(e=>e.source!==omit):take;st.ov=take.length-rows.length;
 st.result=correlate(rows,{expectedSources:st.sources});if(!omit&&st.cursor===null)st.baseline=st.result.metrics;
 const m=st.result.metrics;val('input-count',num(m.inputCount));val('unique-count',num(m.uniqueCount));val('case-count',num(m.incidentCount));val('source-count',num(new Set(rows.map(e=>e.source)).size));
 renderList();const notes=$('notes');notes.replaceChildren();
 const add=x=>notes.append(el('p','',x));
 add('Loaded '+num(st.base.length)+' normalized records; this run uses '+num(rows.length)+'. '+num(m.duplicateCount)+' duplicate record(s) collapsed. '+num(st.rejected.length)+' record(s) rejected during normalization.');
 if(st.kind==='Recorded public data')add('LANL recorded authentication, endpoint, DNS and flow excerpts. UTC times use a synthetic epoch to preserve relative order; no incident ground truth or attack verdict is claimed.');
 add('Reduction from accepted records to cases: '+pct(m.compression)+'. Local correlation runtime: '+m.runtimeMs+' ms (not a throughput guarantee).');
 if(omit){add(sName(omit)+' deliberately omitted: '+st.ov+' source record(s) not replayed. An absent source is not evidence that an event did not happen.');if(st.baseline)add('Full replay baseline: '+st.baseline.uniqueCount+' unique events and '+st.baseline.incidentCount+' cases.');}
 for(const n of [...st.ingestNotes,...st.result.warnings])add(String(n));for(const x of st.rejected.slice(0,15))add('Row '+(x.index==null?'?':x.index+1)+': '+x.reason);
 if(st.rejected.length>15)add('Showing the first 15 rejected rows.');
 $('play').disabled=!st.base.length;
}
function renderList(){const q=$('filter').value.trim().toLowerCase(),s=$('source-filter').value,prev=st.active;
 const show=st.result.incidents.filter(c=>(!s||c.events.some(e=>e.source===s))&&(!q||[c.title,c.id,c.severity,'severity '+c.severity,sevName(c.severity)].join(' ').toLowerCase().includes(q)));
 const sel=show.find(c=>c.id===st.caseId)??show[0]??null;st.active=sel;st.caseId=sel?.id??'';
 if(prev?.id!==sel?.id){st.selection=null;st.graphPage=0;st.tlLimit=75;$('review-note').value='';}
 const list=$('case-list');list.replaceChildren();val('queue-count',num(show.length));if(!show.length)list.append(el('p','quiet','No matching cases.'));
 for(const c of show.slice(0,st.caseLimit)){const b=el('button','casebutton');b.type='button';b.dataset.case=c.id;if(c===sel)b.setAttribute('aria-current','true');
 b.append(el('span','queue-caseid',c.id),el('strong','',c.title),el('small','',c.events.length+' event'+(c.events.length===1?'':'s')+' · '+sevName(c.severity)+' severity'));b.onclick=()=>{st.caseId=c.id;renderList();[...list.querySelectorAll('button')].find(x=>x.dataset.case===c.id)?.focus({preventScroll:true})};list.append(b);}
 if(show.length>st.caseLimit){const b=el('button','button subtle','More cases');b.onclick=()=>{st.caseLimit+=70;renderList()};list.append(b);}
 $('empty').hidden=!!sel;$('case-view').hidden=!sel;if(!sel){val('empty-text',st.result.incidents.length?'Clear the case or source filter to see more results.':'No observations remain in this replay. Restore the missing source or import another file.');return}renderCase();
}
function sevName(n){return n>=7?'High':n>=4?'Moderate':'Low'}
on('source-filter','change',()=>{st.caseLimit=70;renderList()});on('filter','input',()=>{st.caseLimit=70;renderList()});
function simChanged(){killReplay();$('missing-source').disabled=!$('missing').checked;st.selection=null;st.graphPage=0;$('review-note').value='';refresh();feedback($('missing').checked?'Replay recalculated without '+sName($('missing-source').value)+'.':'Full telemetry restored.');}
on('missing','change',simChanged);on('missing-source','change',simChanged);
on('play','click',()=>{
 if(st.replay!==null){killReplay();refresh();feedback('Replay stopped. Showing the complete dataset.');return;}
 st.cursor=0;val('play','Stop replay');const step=Math.max(1,Math.ceil(st.base.length/28));refresh();
 st.replay=setInterval(()=>{st.cursor=Math.min(st.base.length,st.cursor+step);if(st.cursor===st.base.length){killReplay();feedback('Replay complete.');}refresh();},300);
});
function renderCase(){
 const c=st.active,events=[...c.events].sort(sortTime),src=[...new Set(events.map(e=>e.source))];
 val('case-id',c.id);val('severity',sevName(c.severity)+' · '+c.severity+'/10');$('severity').className='badge '+(c.severity>=7?'high':c.severity<=3?'low':'');
 val('case-title',c.title);val('case-meta',day(events[0].timestamp)+' UTC · '+src.map(sName).join(' / ')+' · '+(c.edges.length?'Linkage score '+pct(c.confidence)+' (heuristic)':'No inferred links'));
 val('chain-count',events.length+' events / '+c.edges.length+' links');if(!st.selection)st.selection=c.edges.length?{edge:0}:{node:ids(events[0])};
 if(st.selection.node&&!events.some(e=>ids(e)===st.selection.node)||st.selection.edge!==undefined&&!c.edges[st.selection.edge])st.selection=c.edges.length?{edge:0}:{node:ids(events[0])};
 renderGraph(events,c.edges);inspect();timeline(events);reviewUI();panel();const stages=$('stages');stages.replaceChildren();
 for(const stage of c.stages||[]){const d=el('div','stage');d.append(el('strong','',nice(stage.label)),el('small','','Observed stage · '+stage.evidenceIds.length+' supporting event(s)'));const links=el('div','linklist');for(const id of stage.evidenceIds.slice(0,10)){const b=evidenceButton(id);if(b)links.append(b)}d.append(links);stages.append(d);}
 const tx=new Map();for(const e of events)for(const t of e.techniques||[])tx.set(t.id,t);
 for(const t of tx.values()){const d=el('div','stage');d.append(el('strong','',t.id+' · '+t.label),el('small','','Candidate technique'+(t.version?' v'+t.version:'')+(t.tactic?' · '+t.tactic:'')+' · '+(t.rationale||'Analyst validation required.')));const links=el('div','linklist');for(const id of [...new Set(events.flatMap(e=>(e.techniques||[]).filter(x=>x.id===t.id).flatMap(x=>x.evidenceIds||[ids(e)])))].slice(0,10)){const b=evidenceButton(id);if(b)links.append(b)}d.append(links);stages.append(d);}
 if(!tx.size)stages.append(el('p','quiet','No candidate ATT&CK technique assigned.'));
}
function label(e){return e.eventId||e.id}
function evTitle(e){return nice(e.action).replace(/^./,x=>x.toUpperCase())}
function choose(obj,focus=false){st.selection=obj;const c=st.active;if(!c)return;
 if(obj.node){const ix=c.events.findIndex(e=>ids(e)===obj.node);if(ix>=0)st.graphPage=Math.floor(ix/18);}
 renderGraph([...c.events].sort(sortTime),c.edges);inspect();if(focus)$('inspector').focus({preventScroll:false});}
function evidenceButton(id){const e=st.active?.events.find(e=>ids(e)===id);if(!e)return null;const b=el('button','chip',String(label(e)));b.title='Inspect '+e.source+' record '+label(e);b.onclick=()=>choose({node:id},true);return b;}
function attrs(e,sel,t,name){e.setAttribute('class','graphobj');e.setAttribute('role','button');e.setAttribute('tabindex','0');e.setAttribute('aria-label',name);e.setAttribute('aria-pressed',String(sel));e.append(sv('title',{},name));const act=()=>{choose(t);[...$('graph').querySelectorAll('g[role=button]')].find(x=>x.getAttribute('aria-label')===name)?.focus({preventScroll:true})};e.addEventListener('click',act);e.addEventListener('keydown',x=>{if(x.key==='Enter'||x.key===' '){x.preventDefault();act();}});}
function renderGraph(events,edges){
 const g=$('graph');g.replaceChildren();const n=events.length,pageSize=18;st.graphPage=Math.max(0,Math.min(Math.ceil(n/pageSize)-1,st.graphPage));const visible=events.slice(st.graphPage*pageSize,(st.graphPage+1)*pageSize),wide=Math.max(617,visible.length*107+29);
 g.setAttribute('viewBox','0 0 '+wide+' 162');g.setAttribute('width',wide);g.setAttribute('height','162');
 const hues=['#aecbff','#95d4c2','#f0c58f','#d8b8f5','#d8dce5'];const sources=[...new Set(events.map(e=>e.source))].sort();
 const positions=new Map();for(let i=0;i<visible.length;i++){const e=visible[i],si=sources.indexOf(e.source);positions.set(ids(e),{x:18+i*107,y:[26,70,107,48,91][si%5],e,si});}
 for(let i=0;i<edges.length;i++){const edge=edges[i],a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)continue;const x1=a.x+81,y1=a.y+17,x2=b.x,y2=b.y+17,mid=(x1+x2)/2;const path='M'+x1+' '+y1+' C'+mid+' '+y1+' '+mid+' '+y2+' '+x2+' '+y2;
 const group=sv('g');attrs(group,st.selection?.edge===i,{edge:i},'Inspect link '+(i+1)+': '+label(a.e)+' to '+label(b.e));
 group.append(sv('path',{d:path,stroke:'transparent','stroke-width':16,fill:'none'}),sv('path',{d:path,class:'line'}),sv('circle',{cx:mid,cy:(y1+y2)/2,r:4,fill:'#ddd0f1',stroke:'#2a2940','stroke-width':1.5}));g.append(group);}
 for(const [id,a] of positions){const {e,x,y,si}=a,group=sv('g');attrs(group,st.selection?.node===id,{node:id},'Inspect '+e.source+' event '+label(e));group.append(sv('rect',{x,y,width:81,height:35,rx:5,fill:'#3a384f',stroke:hues[si%hues.length],'stroke-width':1.5,class:'shape'}),sv('rect',{x:x+6,y:y+8,width:3,height:19,rx:1,fill:hues[si%hues.length]}),sv('text',{x:x+14,y:y+14,class:'graphtext','font-size':11,'font-weight':650},short(label(e),10)),sv('text',{x:x+14,y:y+27,class:'micro','font-size':9},short(e.source,10)),sv('text',{x:x+2,y:y+47,class:'micro','font-size':9},clock(e.timestamp)));g.append(group);}
 const gp=$('graph-pages');gp.replaceChildren();if(n>pageSize){const msg=el('span','','Events '+(1+st.graphPage*pageSize)+'–'+Math.min(n,(1+st.graphPage)*pageSize)+' of '+n+'. See all links in the inspector.');gp.append(msg);for(const [d,name] of [[-1,'Previous nodes'],[1,'Next nodes']]){const b=el('button','chip',name);b.disabled=st.graphPage+d<0||st.graphPage+d>=Math.ceil(n/pageSize);b.onclick=()=>{st.graphPage+=d;renderGraph(events,edges);$('graph-scroll').scrollLeft=0;};gp.append(b);}}
}
function detail(pairs){const d=$('inspect-data');d.replaceChildren();for(const [k,v] of pairs){if(v==null||v==='')continue;const line=el('div');line.append(el('dt','',k+':'),el('dd','',String(v)));d.append(line);}}
function inspect(){
 const c=st.active;if(!c)return;const sel=st.selection,links=$('inspect-links');links.replaceChildren();
 if(sel.node){const e=c.events.find(e=>ids(e)===sel.node);if(!e)return;val('inspect-kind','Observed source record');val('inspect-title',evTitle(e)+' · '+label(e));val('inspect-body',e.message||'No source description supplied.');detail([['Source',sName(e.source)],['UTC',e.timestamp],['Host',e.host],['User',e.user],['Session',e.session],['Source IP',e.sourceIp],['Destination',e.destinationIp||e.destinationHost],['Observations',e.observations],['Source rows',e.evidenceRefs?.slice(0,12).map(r=>r.row).join(', ')]]);
 }else{const edge=c.edges[sel.edge];if(!edge)return;val('inspect-kind','Inferred relationship');const a=c.events.find(e=>ids(e)===edge.from),b=c.events.find(e=>ids(e)===edge.to);val('inspect-title',(a?label(a):'Event')+' → '+(b?label(b):'Event'));val('inspect-body',edge.reason);detail([['Linkage score',pct(edge.confidence)+' · heuristic, not proof'],['Separation',Number.isFinite(edge.deltaMs)?(edge.deltaMs/1000)+' s':null]]);for(const id of edge.evidenceIds||[]){const b=evidenceButton(id);if(b)links.append(b);}}
 if(c.edges.length){const lab=el('label','edge-select','Inspect a link '),s=el('select');s.setAttribute('aria-label','Select inferred link');const m=new Map(c.events.map(e=>[ids(e),label(e)]));setopts(s,[['','Select a link'],...c.edges.map((e,i)=>[String(i),short(m.get(e.from),20)+' → '+short(m.get(e.to),20)])],sel.edge===undefined?'':String(sel.edge));s.onchange=()=>{if(s.value!=='')choose({edge:+s.value})};lab.append(s);links.append(lab);}
}
function timeline(es){const list=$('timeline');list.replaceChildren();for(const e of es.slice(0,st.tlLimit)){const b=el('button','timeline-row');b.setAttribute('aria-label','Inspect '+evTitle(e)+' at '+e.timestamp);b.title=e.timestamp;const tx=el('span');tx.append(el('strong','',evTitle(e)),el('small','',e.message||label(e)));b.append(el('span','timeline-clock',clock(e.timestamp)),el('i','dot'),tx,el('span','src source-tag',e.source==='auth'?'Auth':sName(e.source)));b.querySelector('.source-tag').title=sName(e.source);b.onclick=()=>choose({node:ids(e)},true);list.append(b);}
 if(es.length>st.tlLimit){const b=el('button','button subtle','Show more timeline events');b.onclick=()=>{st.tlLimit+=75;timeline(es)};list.append(b);}}
function panel(){const isT=st.tab==='timeline';$('timeline-panel').hidden=!isT;$('review-panel').hidden=isT;$('tab-timeline').setAttribute('aria-pressed',String(isT));$('tab-review').setAttribute('aria-pressed',String(!isT));}
on('tab-timeline','click',()=>{st.tab='timeline';panel()});on('tab-review','click',()=>{st.tab='review';panel()});
function reviewUI(){const c=st.active;if(!c)return;const key=scopeKey(c),log=st.review.get(key)||[];val('review-status',log.at(-1)?.state||'Awaiting review');$('actions').replaceChildren(...(c.recommendations||[]).map(v=>el('li','',v)));$('review-log').replaceChildren(...[...log].reverse().map(r=>el('p','review-entry',r.at+' · '+r.state+' (simulated)'+(r.note?' · '+r.note:''))));}
function decision(state){const c=st.active;if(!c||st.replay!==null){feedback('Finish replay before recording a decision.',true);return}
 const key=scopeKey(c),log=st.review.get(key)||[];log.push({at:new Date().toISOString(),state,note:$('review-note').value.trim(),execution:'none'});st.review.set(key,log);$('review-note').value='';reviewUI();feedback(state+' recorded locally. No action executed.');}
on('approve','click',()=>decision('Approved'));on('reject','click',()=>decision('Rejected'));
function exportCase(full){const c=st.active;if(!c)return;const log=st.review.get(scopeKey(c))||[];const counts={events:c.events.length,links:c.edges.length,sources:c.sources?.length??new Set(c.events.map(e=>e.source)).size,observedStages:c.stages?.length||0,reviewDecisions:log.length};
 const x=full?{schema:'tracesoc.evidence.v1',datasetType:st.kind,simulatedMissingSource:$('missing').checked?$('missing-source').value:null,case:c,review:log,execution:'none',limitations:'Observations are recorded facts; edges and technique mappings are hypotheses. No live response was performed.'}:{schema:'tracesoc.redacted.v1',counts,reviewState:log.at(-1)?.state??'Awaiting review',execution:'none'};
 const url=URL.createObjectURL(new Blob([JSON.stringify(x,null,2)],{type:'application/json'}));const a=el('a');a.href=url;a.download=full?'tracesoc-evidence.json':'tracesoc-redacted-summary.json';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);feedback(full?'Evidence JSON exported to this device.':'Redacted summary exported without identifiers, source details or notes.');}
on('export-summary','click',()=>exportCase(false));on('export-full','click',()=>exportCase(true));loadSample();
