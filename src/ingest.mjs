/* Read-only local event ingestion. No networking, evaluation or external packages. */
export const INPUT_LIMITS = Object.freeze({ bytes: 2 * 1024 * 1024, rows: 10000, columns: 64, fieldChars: 4096 });
const textEncoder = new TextEncoder();
const own = (o,k) => Object.hasOwn(o,k);
const plain = o => o !== null && typeof o === 'object' && !Array.isArray(o) && [Object.prototype,null].includes(Object.getPrototypeOf(o));
const fail = m => { throw new Error(m); };
const checkedRows = rows => { if (!Array.isArray(rows) || rows.length > INPUT_LIMITS.rows) fail('Expected <= 10,000 input records'); return rows; };
function checkedText(s) {
  if (typeof s !== 'string') fail('Input text required');
  if (s.length > INPUT_LIMITS.bytes || textEncoder.encode(s).length > INPUT_LIMITS.bytes) fail('Input exceeds 2 MiB');
  s=s.replace(/^\uFEFF/,'').trim();
  if (!s) fail('Empty input');
  return s;
}
function parseCSV(s){
  const records=[]; let row=[],cell='',q=false,closed=false;
  function put(){ if (row.length>=INPUT_LIMITS.columns) fail('CSV exceeds column limit'); row.push(cell);cell='';closed=false; }
  function end(){ put();if(row.some(value=>value!==''))records.push(row);row=[];if(records.length>INPUT_LIMITS.rows+1) fail('CSV exceeds row limit'); }
  for(let i=0;i<s.length;i++){
    const c=s[i];
    if(q){if(c==='"'){if(s[i+1]==='"'){cell+='"';i++;}else{q=false;closed=true;}}else cell+=c;}
    else if(c===',')put();
    else if(c==='\r'||c==='\n'){if(c==='\r'&&s[i+1]==='\n')i++;end();}
    else if(c==='"'){if(cell!==''||closed)fail('Unexpected quote in CSV');q=true;}
    else if(closed)fail('Unexpected text after quoted CSV field');
    else cell+=c;
    if(cell.length>INPUT_LIMITS.fieldChars)fail('CSV field exceeds 4,096 characters');
  }
  if(q)fail('Unclosed quote in CSV'); end();
  if(records.length<2)fail('CSV requires a header and at least one row');
  const header=records.shift().map(x=>x.trim());
  if(header.some(x=>!x||['__proto__','prototype','constructor'].includes(x))||new Set(header).size!==header.length)fail('Unsafe, empty, or duplicate CSV header');
  return records.map((r,i)=>{if(r.length!==header.length)fail('CSV column count mismatch on data row '+(i+1));return Object.fromEntries(header.map((k,j)=>[k,r[j]]));});
}
function JSONrows(s){let x;try{x=JSON.parse(s);}catch{fail('Invalid JSON');}
  return checkedRows(Array.isArray(x)?x:(plain(x)&&own(x,'events')?x.events:[x]));}
export function parseInput(text, format='auto'){
  const s=checkedText(text);
  format=String(format).toLowerCase().replace(/^\./,'');
  if(format==='auto'){
    if(s[0]==='[')format='json';
    else if(s[0]==='{'){try{return JSONrows(s);}catch{format='ndjson';}}
    else format='csv';
  }
  if(format==='json')return JSONrows(s);
  if(format==='csv')return parseCSV(s);
  if(format==='ndjson'||format==='jsonl'){
    const records=[];let line=0;
    for(const x of s.split(/\r?\n/)){line++;if(!x.trim())continue;if(records.length>=INPUT_LIMITS.rows)fail('NDJSON exceeds row limit');
      try{records.push(JSON.parse(x));}catch{fail('Invalid JSON on line '+line);}}
    return records;
  }
  fail('Unsupported format: use csv, json, or ndjson');
}
function take(row,...names){for(const k of names){if(!own(row,k))continue;const v=row[k];if(typeof v==='string'&&v.trim()!=='')return v.trim();if(typeof v==='number'&&Number.isFinite(v))return String(v);}return '';}
function clean(x,max=180){return x.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').replace(/\s+/g,' ').trim().slice(0,max);}
function timestampOf(row){
  const raw=take(row,'timestamp','time','@timestamp','event_time','TimeCreated','ts','start_time');
  if(!raw)fail('Missing timestamp');
  let ms;
  if(/^-?\d{10}(?:\.\d{1,6})?$/.test(raw))ms=Math.round(Number(raw)*1000);
  else if(/^\d{13}$/.test(raw))ms=Number(raw);
  else {
    const m=raw.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/i);
    if(!m)fail('Timestamp must include a time zone or be Unix seconds/milliseconds');
    const [y,month,d,h,min,sec]=m.slice(1,7).map(Number);
    if(y<1970||month<1||month>12||d<1||d>new Date(Date.UTC(y,month,0)).getUTCDate()||h>23||min>59||sec>59)fail('Invalid calendar timestamp');
    ms=Date.parse(raw.replace(' ','T'));
  }
  if(!Number.isFinite(ms))fail('Invalid timestamp');
  return new Date(ms).toISOString();
}
const alias={generic:'generic',auth:'auth',authentication:'auth',identity:'auth',endpoint:'endpoint',edr:'endpoint',sysmon:'endpoint',firewall:'firewall',fw:'firewall',network:'network',netflow:'network',dns:'network'};
const authActions={success:'login_success',succeeded:'login_success',accepted:'login_success',failure:'login_failure',failed:'login_failure',denied:'login_failure',logoff:'logout',logout:'logout','4624':'login_success','4625':'login_failure','4634':'logout'};
const epActions={'1':'process_start','4688':'process_start','4689':'process_stop','7045':'service_change','4697':'service_change',start:'process_start',end:'process_stop',create_process:'process_start',process_create:'process_start',service_install:'service_change'};
const fwActions={allow:'connection_allowed',accept:'connection_allowed',allowed:'connection_allowed',pass:'connection_allowed',drop:'connection_blocked',block:'connection_blocked',deny:'connection_blocked',denied:'connection_blocked',blocked:'connection_blocked'};
const netActions={dns:'dns_query',query:'dns_query',flow:'flow_observed',netflow:'flow_observed',transfer:'data_transfer'};
const recognized={auth:new Set(['login_success','login_failure','logout']),endpoint:new Set(['process_start','process_stop','service_change','file_access','file_change']),firewall:new Set(['connection_allowed','connection_blocked']),network:new Set(['dns_query','data_transfer','flow_observed','connection_observed'])};
const mapped=(d,key)=>own(d,key)?d[key]:'';
function actionOf(row,source){
  const x=take(row,'action','event_action','event_type','activity','operation').toLowerCase().replace(/[\s-]+/g,'_');
  if(source==='generic'){
    if(!/^[a-z][a-z0-9_:.]{0,63}$/.test(x))fail('Generic row needs a simple action name');return x;
  }
  if(recognized[source].has(x))return x;
  const d=source==='auth'?authActions:source==='endpoint'?epActions:source==='firewall'?fwActions:netActions;
  const relevant=source==='auth'?['outcome','result','status','eventCode','event_code','EventID']:
    source==='endpoint'?['eventCode','event_code','EventID','kind','result','status']:
    source==='firewall'?['decision','verdict','result','status','outcome']:['kind','query_type','direction','result','status'];
  for(const k of [x,...relevant.map(key=>take(row,key).toLowerCase())])if(mapped(d,k))return d[k];
  fail('Unrecognized action for '+source+' source');
}
function digest(s){let a=2166136261,b=5381;for(let i=0;i<s.length;i++){const v=s.charCodeAt(i);a=Math.imul(a^v,16777619)>>>0;b=(Math.imul(b,33)^v)>>>0;}return a.toString(16).padStart(8,'0')+b.toString(16).padStart(8,'0');}
function eventOf(row,datasetId,defaultSource){
  if(!plain(row))fail('Expected an object');
  const keys=Object.keys(row);if(keys.length>INPUT_LIMITS.columns)fail('Record exceeds field limit');
  for(const k of keys)if(k.length>128||typeof row[k]==='string'&&row[k].length>INPUT_LIMITS.fieldChars)fail('Record exceeds field size limit');
  const type=(take(row,'source','source_type','log_type')||defaultSource).toLowerCase();
  if(!own(alias,type))fail('Unsupported source (use auth, endpoint, firewall, network, or generic)');
  const source=alias[type], timestamp=timestampOf(row),action=actionOf(row,source);
  const severityRaw=take(row,'severity','severity_score','risk');
  if(severityRaw!==''&&!/^(?:[0-9](?:\.\d+)?|10(?:\.0+)?)$/.test(severityRaw))fail('Severity must be a number from 0 to 10');
  const read=(...keys)=>clean(take(row,...keys));
  const id0=(own(row,'eventId')&&row.eventId===''&&own(row,'id')&&typeof row.id==='string'&&/^(generic|auth|endpoint|firewall|network):[0-9a-f]{16}$/.test(row.id))
    ?'':read('eventId','event_id','record_id','EventRecordID','uid','id');
  const priors={login_failure:3,connection_blocked:2,service_change:3,data_transfer:2};
  const ev={datasetId,source,timestamp,tenant:read('tenant','tenant_id','organization'),host:read('host','hostname','device','computer','Computer','sensor_host','src_host'),
    user:read('user','username','user_name','account','TargetUserName','SubjectUserName'),session:read('session','session_id','logon_id','TargetLogonId'),action,
    severity:severityRaw!==''?Number(severityRaw):(own(priors,action)?priors[action]:1),
    message:clean(take(row,'message','description','summary')||action.replaceAll('_',' '),512),eventId:id0};
  for(const [name,alts] of Object.entries({sourceIp:['sourceIp','src_ip','source_ip','IpAddress'],destinationIp:['destinationIp','dst_ip','destination_ip'],eventCode:['eventCode','event_code','EventID'],destinationHost:['destinationHost','destination_host','dst_host'],processName:['processName','process_name','process','Image'],service:['service','service_name'],protocol:['protocol','proto','auth_protocol'],query:['query','dns_name']})){
    const value=read(...alts);if(value)ev[name]=value;
  }
  const bytes=take(row,'bytesOut','bytes_out','sent_bytes');if(bytes){const n=Number(bytes);if(!/^\d+$/.test(bytes)||!Number.isSafeInteger(n)||n<0)fail('Invalid outbound byte count');ev.bytesOut=n;}
  // Candidate mapping is the correlation engine's responsibility; ignore imported labels, techniques, stages, and ground truth.
  // Fingerprint only projected, bounded values; no passwords, packet bodies, nested records, or commands are copied.
  ev.id=source+':'+digest(JSON.stringify(ev));return ev;
}
export function normalize(input,{source='generic',datasetId='local'}={}){
  const events=[],rejected=[],warnings=[];
  let rows;
  try{
    if(typeof datasetId!=='string'||!datasetId.trim()||datasetId.length>96||/[\x00-\x1f]/.test(datasetId))fail('Invalid datasetId');
    if(typeof source!=='string'||!own(alias,source.toLowerCase()))fail('Unsupported source');
    rows=typeof input==='string'?parseInput(input):checkedRows(Array.isArray(input)?input:(plain(input)&&own(input,'events')?input.events:[input]));
  }catch(e){return {events,rejected:[{index:null,reason:e.message}],warnings};}
  let logicalBytes=0;
  for(let i=0;i<rows.length;i++){
    // For pre-parsed arrays, bound the projected scalar input too. Nested unknown fields are ignored, never traversed.
    if(plain(rows[i])){const keys=Object.keys(rows[i]); if(keys.length<=INPUT_LIMITS.columns){
      for(const k of keys){if(k.length>128)continue;const value=rows[i][k];logicalBytes+=k.length+(typeof value==='string'?Math.min(value.length,INPUT_LIMITS.fieldChars+1):8);
      } if(logicalBytes>INPUT_LIMITS.bytes)return {events:[],rejected:[{index:null,reason:'Input exceeds 2 MiB field budget'}],warnings:[]};
    }}
    try{const ev=eventOf(rows[i],datasetId.trim(),source);ev.inputRow=i+1;events.push(ev);}catch(e){rejected.push({index:i,reason:e.message});}}
  if(rejected.length)warnings.push(rejected.length+' invalid record(s) omitted');
  if(events.some(e=>!e.tenant))warnings.push('Some rows have no tenant; do not correlate unknown identity as shared evidence.');
  return {events,rejected,warnings};
}







