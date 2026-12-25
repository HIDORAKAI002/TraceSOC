/** Local evidence annotations, not classifications of malicious intent.
 * Ruleset 1.0.0, reviewed against the linked MITRE Enterprise ATT&CK technique
 * pages on 2026-12-26; "version" is the individual technique version, not a
 * claim to coverage of an entire ATT&CK release. No network access at runtime.
 */
export const rulepackVersion = 'TraceSOC capability annotations 1.0.0';
const catalog = Object.freeze({
  'T1059.001': ['PowerShell', 'Execution', '1.6'],
  'T1021.001': ['Remote Desktop Protocol', 'Lateral Movement', '1.4'],
  'T1543.003': ['Windows Service', 'Persistence / Privilege Escalation', '1.6'],
  T1110: ['Brute Force', 'Credential Access', '2.8']
});
function tag(id, rationale, evidenceIds) {
  const [label,tactic,version] = catalog[id];
  return {id,label,tactic,version,status:'candidate',rationale,evidenceIds,
    url:'https://attack.mitre.org/techniques/'+id.replace('.','/')+'/'};
}
const valid = v => typeof v==='string' && !/^(?:unknown|none|null|n\/a|-)$/i.test(v.trim()) && v.trim().length>0;
export function annotate(events) {
  // Deliberately ignore input technique IDs, labels, and benchmark ground truth.
  const failed = new Map();
  for (const e of events) {
    const msg=String(e.message||''); const action=e.action;
    const isNegative=/\b(?:no evidence|not observed|not detected|never executed|not executed|no powershell|blocked before)\b/i.test(msg);
    const techniques=[];
    const process=String(e.processName||e.process||'').trim(), protocol=String(e.protocol||'').trim();
    if (!isNegative && action==='process_start' &&
      (process ? /^(?:.*[\\/])?(?:powershell|pwsh)(?:\.exe)?$/i.test(process) : /\b(?:powershell|pwsh)(?:\.exe)?\s+(?:interpreter|process|started|launched|executed)|(?:started|launched|executed|observed)\s+(?:the\s+)?(?:powershell|pwsh)\b/i.test(msg)))
      techniques.push(tag('T1059.001','A process-start record names the PowerShell interpreter; this also occurs during legitimate administration.',[e.nodeId]));
    if (!isNegative && action==='login_success' &&
      (protocol ? /^(?:rdp|remote desktop protocol)$/i.test(protocol) : /\b(?:RDP|remote desktop protocol)\s+(?:logon|login|authentication|session)|(?:logged in|authenticated|signed in)\s+(?:over|via|using)\s+RDP\b/i.test(msg)))
      techniques.push(tag('T1021.001','A successful authentication record explicitly identifies RDP. Remote access alone is not compromise.',[e.nodeId]));
    if (!isNegative && action==='service_change' &&
      (/\bwindows service\b/i.test(msg)||(['7045','4697'].includes(String(e.eventCode)) && /^(?:endpoint|windows)$/i.test(e.source))))
      techniques.push(tag('T1543.003','Telemetry identifies a Windows service change. Check approved changes before attributing intent.',[e.nodeId]));
    if (action==='login_failure' && [e.tenant,e.datasetId,e.host,e.user].every(valid)) {
      const k=JSON.stringify([e.host,e.user,e.sourceIp||'',e.session||'']);
      const buf=failed.get(k)||[]; const t=Date.parse(e.timestamp);
      // Only the three most recent distinct normalized observations are needed.
      buf.push([t,e.nodeId]); if(buf.length>3)buf.shift(); failed.set(k,buf);
      if(buf.length===3 && t-buf[0][0]<=300000) techniques.push(tag('T1110','Three distinct failed authentications for the same account and host occurred within five minutes. Typing mistakes can look the same.',buf.map(x=>x[1])));
    }
    e.techniques=techniques;
  }
}
