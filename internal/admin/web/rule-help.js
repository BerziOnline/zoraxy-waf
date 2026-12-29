// Offline explanations describe operators, never the contents of a retained request.
export const TUNING_URL='https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/index.html';
export const FAMILY_HELP={
 911:'Checks whether this HTTP method is allowed.',
 913:'Looks for scanner names and known scanning behaviour.',
 920:'Checks HTTP syntax, headers and the allowed request format.',
 921:'Looks for request splitting, smuggling and other HTTP protocol attacks.',
 930:'Looks for paths and file names used to read files on the server.',
 931:'Looks for remote file references that an app could load or include.',
 932:'Looks for command syntax that an app could run on the server.',
 933:'Looks for PHP code or function calls that an app could execute.',
 934:'Looks for generic application attack patterns.',
 941:'Looks for browser script or HTML injection.',
 942:'Looks for SQL syntax that could change a database query.',
 943:'Looks for attempts to set or steal a session identifier.',
 944:'Looks for Java code and object patterns used to attack Java apps.',
 200:'Checks whether the WAF can parse the request body within its limits.'
};
export const SPECIFIC_HELP={
 920180:'Looks for an HTTP/1 POST without Content-Length or Transfer-Encoding; an empty app POST or missing forwarded framing headers can trigger it.',
 920420:'Checks Content-Type against the allowed media types; an app sending text/plain can trigger it even when its content is ordinary JSON or text.',
 930120:'Matches a list of operating-system file names in field names and values; JSON key names resembling dot-files or text discussing those files can trigger it.',
 932125:'Looks for PowerShell alias commands after separators; chat text quoting those commands can trigger it.',
 932230:'Looks for short Unix commands, including obfuscated spellings; chat text containing those command patterns can trigger it.',
 932235:'Looks for Unix command patterns without command-name evasion; pasted shell examples in chat can trigger it.',
 932250:'Looks for direct Unix command execution patterns, including at the start of input; a pasted command in a message can trigger it.',
 932340:'Looks for Unix commands that need no arguments; text quoting a standalone command can trigger it.',
 932370:'Looks for Windows command names after shell separators; titles, search terms or chat text quoting command lines can trigger it.',
 932380:'Looks for another set of Windows command names after shell separators; pasted administration commands can trigger it.',
 933210:'Looks for PHP variable-function call syntax; text discussing code with calls ending in a semicolon can trigger it.',
 942100:'Uses libinjection to recognise SQL-like tokens in names and values; random OAuth values such as state or code_challenge can resemble those tokens by chance.',
 942151:'Looks for SQL function-call names; messages quoting SQL or similar function syntax can trigger it.',
 942220:'Matches specific numbers associated with overflow attacks; a legitimate archive size at an integer boundary can match the same number.'
};

// Both the box and its buttons call this pure decision with identical inputs.
const FAMILY_NAME={sqli:'SQL injection',rce:'command injection',protocol:'request format','injection-php':'PHP injection',lfi:'file access',rfi:'remote file access',xss:'script injection'};
export function scoreReason(f){
 const e=f.evidence||{},n=e.samples||0;if(!n)return '';
 if(!(e.max_score>0))return 'Score not recorded in the stored requests.';
 const threshold=f.blocking_threshold,policy=!(threshold>0)?'The blocking threshold is not recorded.':f.mode==='learn'?`Learning: requests are not blocked now; after learning, blocking starts at score ${threshold}.`:f.mode==='report'?`Report only: requests are not blocked. The configured blocking threshold is ${threshold}.`:f.mode==='off'?`Inspection is off now. The configured blocking threshold is ${threshold}.`:f.mode==='block'?`A request is blocked from score ${threshold} on.`:`The configured blocking threshold is ${threshold}; the current host mode is not recorded.`;
 return `Score ${e.max_score} (maximum recorded in ${n} stored requests). ${e.scored_samples<n?'Some stored requests have no recorded score. ':''}${policy}`;
}
export function assessFinding(f, facts) {
 const n=Number(f.count)||0,login=Number(f.with_login)||0,local=f.local_ignored?0:Number(f.local)||0,e=f.evidence||{},samples=e.samples||0;
 if(n<=0)return {label:'Check',primary:'',reasons:['No stored evidence for this exception.','Check the original app input before creating an exception.']};
 const allLocal=local===n,allLogin=login===n,high=Number(e.max_score)>=10;
 const rules=f.rules||[],known=rules.length>0&&rules.every(r=>!!facts?.[r.id]?.family);
 const complete=samples>=n,scored=e.scored_samples>=samples&&e.max_score>0;
 const familySafe=e.facts_available===true&&!e.unknown_family&&!e.multi_family&&e.families?.length>0&&known;
 const protocol=e.protocol_only===true&&rules.length>0&&rules.every(r=>r.id>=920000&&r.id<921000&&!r.argument);
 const sustained=e.days>=2&&Date.parse(e.last_seen)-Date.parse(e.first_seen)>=86400000;
 const branchA=!f.local_ignored&&sustained&&allLocal&&e.local_samples>=n&&e.local_clients>=2&&e.families?.length===1;
 const branchB=!f.local_ignored&&sustained&&f.recurring_login_path===true&&allLogin&&e.login_samples>=n&&e.clients>=2&&e.families?.length===1&&((e.name_only===true&&e.plain_names===true)||protocol);
 const scanner=rules.some(r=>r.id>=913000&&r.id<914000);
 let label='Check',primary='',shape='',spread='';
 const gap=!complete?`Evidence incomplete: ${samples} of ${n} occurrences still stored`:'';
 const attackSignal=e.unknown_multi_family||e.multi_family||scanner||high;
 const rfiOnly=rules.length>0&&rules.every(r=>r.id===931120&&r.argument);
 const rfiSentence=rfiOnly&&samples>0&&e.rfi_value_spaces===true&&!e.multi_family&&!e.unknown_multi_family;
 const rfiBare=rules.some(r=>r.id===931120)&&e.rfi_value_spaces===false?'At least one flagged value was a bare link without spaces.':'';
 if(rfiSentence){
  label='Likely app behaviour';primary='exception';
  shape='The flagged value was a sentence (it contained spaces), not a bare link. Remote file inclusion needs a bare link to a file.';
 }else if(attackSignal&&(login>0||local>0)){
  shape=`mixed: ${e.app_samples??'unknown'} like the app, ${e.attack_samples??'unknown'} like an attack (stored request signals, not proof).`;
  spread=`In ${samples} stored requests: ${e.local_samples??'unknown'} from private addresses; ${e.login_samples??'unknown'} with a login header (not verified).`;
 }else if(attackSignal){
  label='Looks like an attack';primary='attack';
  shape=e.unknown_multi_family?'Unknown or several attack families matched the same request.':e.multi_family?'Several attack families matched the same request.':scanner?'A scanner rule matched.':'The recorded score is high (10 or more).';
  if(e.internet_no_login_samples>0)spread=`In ${samples} stored requests: ${e.internet_no_login_samples} came from internet or unknown clients without a login header.`;
 }else if(n>=2&&complete&&scored&&!high&&!scanner&&familySafe&&(branchA||branchB)){
  label='Likely app behaviour';primary='exception';
  const kinds=e.families.map(x=>FAMILY_NAME[x]||x).join(', ');
  shape=branchA?`Only one kind of rule matched${e.families.length>1?' per stored request':''} (${kinds}).`:protocol?'Only whole-request protocol rules matched in the stored requests.':'Only plain field names matched in the stored requests, not their values.';
  spread=branchA?`In ${samples} stored requests: ${e.local_samples} came from private addresses, from ${e.local_clients} distinct clients.`:`In ${samples} stored requests: ${e.login_samples} had a login header (not verified), from ${e.clients} clients on ${e.days} days.`;
 }else{
  if(f.local_ignored)shape='Private-address evidence is not trusted for this host.';
  else if(e.unknown_family||!known||e.facts_available!==true)shape='Rule-family evidence is incomplete; this cannot be treated as harmless.';
  else if(!sustained)shape='All stored requests are from one day or less than 24 hours apart; this needs two days at least 24 hours apart.';
  else if(e.families?.length>1)shape='More than one attack family matched across the stored requests.';
  else if(e.multi_family)shape='Several attack families matched the same request.';
  else if(samples&&e.local_samples<samples&&e.locations?.some(x=>/^field value(?: · |$)/.test(x)))shape='Value matches without trusted private-source evidence are not treated as harmless, even with a login header.';
  else if(rules.length&&rules.every(r=>r.id>=920000&&r.id<921000&&!r.argument)&&!protocol)shape='The stored matches do not prove that only whole-request protocol rules matched.';
  if(!shape&&!allLocal&&f.recurring_login_path!==true)shape='This host has no recorded recurring login path for this decision.';
  if(samples&&e.local_samples===samples&&e.local_clients===1)spread=`In ${samples} stored requests: only one client source (IPv6 grouped by /64) — this can be a proxy in front of Zoraxy.`;
  else if(samples)spread=`In ${samples} stored requests: ${e.local_samples??'unknown'} from private addresses; ${e.login_samples??'unknown'} with a login header (not verified); ${e.clients??'unknown'} distinct clients.`;
 }
 // Fixed slots keep the score even when several cautions apply. Never truncate
 // an appended score, and never repeat a gap or infer a login from a header.
 if(!shape&&!spread)spread='Check the original app input before creating an exception.';
 const reasons=[...new Set([gap,shape,spread,rfiBare,scoreReason(f)].filter(Boolean))];
 if(reasons.length<2)reasons.splice(reasons.length&&reasons[0].startsWith('Score')?0:reasons.length,0,'Check the original app input before creating an exception.');
 return {label,primary,reasons};
}

export function ruleExplanation(f){
 const rules=f.rules||[],args=[...new Set(rules.map(r=>r.argument).filter(Boolean))];
 if(f.app_context==='authentik'&&(f.path==='/application/o/authorize/'||/^\/if\/flow\/[^/]+\/$/.test(f.path||''))&&rules.some(r=>r.id===942100)&&args.length&&args.every(a=>['state','code_challenge'].includes(a)))return `Rule 942100 on ${args.join(' and ')}: random OAuth values can look like SQL by chance.`;
 if(f.app_context==='mattermost'&&f.path==='/api/v4/posts'&&rules.length>1&&args.length===1&&args[0]==='json.message'){
  const names={930:'file-access',931:'remote-file',932:'command',933:'PHP',941:'script',942:'SQL'};
  const families=[...new Set(rules.map(r=>names[Math.floor(r.id/1000)]||'other attack'))];
  return `These rules look for ${families.join(', ')} patterns; quoted commands or code in chat can trigger them.`;
 }
 const r=rules[0];if(!r)return 'No rule was recorded for this decision.';
 const explanation=r.id===942100?'Looks for SQL-like tokens with libinjection.':(SPECIFIC_HELP[r.id]?SPECIFIC_HELP[r.id].split(';')[0]+'.':'')||FAMILY_HELP[Math.floor(r.id/1000)]||'Checks this request against the inspection rules.';
 return `Rule ${r.id}${r.argument?' on '+r.argument:''}: ${explanation}`;
}
export function resolveFinding(hosts,ex,finding){
 const host=hosts?.find(h=>h.host===(finding?.host||ex.host));
 const exact=host?.findings?.find(f=>finding?.key&&f.key===finding.key);
 if(exact)return exact;
 return host?.findings?.find(f=>f.method===ex.method&&(f.path===ex.path||f.exception_path===ex.path)&&(f.rules||[]).some((r,i)=>Number(r.id)===Number(ex.rule_id)&&[(r.argument||''),(f.exception_arguments?.[i]??r.argument??'')].includes(ex.argument||'')));
}
export function selfTestAction(c,mode){
 if(c.error)return `not checked: ${c.error}`;
 if(c.action==='deny')return `blocked${/^waf-\d+$/.test(c.reason||'')?' (rule '+c.reason.slice(4)+')':''}`;
 if(c.name==='case-sqli'&&c.action==='allow')return c.detected&&/^waf-942\d+$/.test(c.reason||'')?`detected (rule ${c.reason.slice(4)}), ${mode==='learn'?'blocks after learning':mode==='report'?'report only':mode==='block'?'not blocked despite blocking mode':mode==='off'?'inspection is off':'host mode not recorded'}`:'not detected';
 return c.action==='allow'?'allowed':'result unknown';
}
const joinWords=xs=>xs.length<3?xs.join(' and '):xs.slice(0,-1).join(', ')+', and '+xs[xs.length-1];
export function exceptionActionLabel(rules){
 const ids=[...new Set(rules.map(r=>r.id))];
 if(!ids.length)return 'Exception details ›';
 if(ids.length===1&&ids[0]===931120&&rules.every(r=>r.argument))return new Set(rules.map(r=>r.argument)).size===1?'Allow this field ›':'Allow these fields ›';
 return rules.length===1?`Exception for ${ids[0]} ›`:ids.length===1?`Exceptions for rule ${ids[0]} ›`:`Exceptions for ${ids.length} rules ›`;
}
export function exceptionLoss(f,exceptionRules){
 if(exceptionRules!==undefined)f={...f,rules:exceptionRules,rule_resolved:[],exception_arguments:undefined};
 const byRule=new Map();for(const [i,r]of (f.rules||[]).entries()){if(f.rule_resolved?.[i])continue;if(!byRule.has(r.id))byRule.set(r.id,new Set());byRule.get(r.id).add((f.exception_arguments?.[i]??r.argument)||'the whole request')}
 const scopes=new Map();for(const [id,args]of byRule){const key=[...args].sort().join('\n');if(!scopes.has(key))scopes.set(key,{ids:[],fields:[...args]});scopes.get(key).ids.push(id)}
 return [...scopes.values()].map(({fields,ids})=>`If saved, ${ids.length===1?'rule':'rules'} ${joinWords(ids.map(String))} ${ids.length===1?'stops':'stop'} checking ${joinWords(fields)} on ${f.method} ${(f.exception_path??f.path)||'all paths'} for ${f.host}.`);
}
export function findingHelp(f,facts,{el,openOutside,reviewCommunity,showEvents,decisionActions,exceptionRules}) {
 const box=el('div','','finding-help'),a=assessFinding(f,facts),assessment=el('div','','rule-assessment');
 assessment.dataset.assessment=a.label;assessment.append(el('strong',a.label),el('p',ruleExplanation(f),'rule-decisive'));
 const ul=el('ul');for(const reason of a.reasons)ul.append(el('li',reason));assessment.append(ul);
 const n=f.count||0,ev=f.evidence||{},samples=ev.samples||0,fmtDate=s=>s?new Date(s).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'}):'date not recorded';
 if(n>0){
  assessment.append(el('p',`${samples?`Stored request dates: ${fmtDate(ev.first_seen)} – ${fmtDate(ev.last_seen)}. `:''}Lifetime totals for this decision: ${n} occurrences.`,'finding-stats'));
  const differences=[];
  if(Number.isFinite(ev.local_samples)&&f.local!==null&&(Number(f.local)||0)!==ev.local_samples&&samples===n)differences.push(`Lifetime totals for this decision: ${Number(f.local)||0} of ${n} from private addresses; the ${samples} stored requests show ${ev.local_samples}.`);
  if(Number.isFinite(ev.login_samples)&&Number.isFinite(f.with_login)&&f.with_login!==ev.login_samples&&samples===n)differences.push(`Lifetime totals for this decision: ${f.with_login} of ${n} with a login header; the ${samples} stored requests show ${ev.login_samples}.`);
  if(Number.isFinite(ev.clients)&&Number.isFinite(f.client_count)&&f.client_count!==ev.clients&&samples===n)differences.push(`Lifetime distinct clients (up to 32): ${f.client_count}; the stored requests show ${ev.clients}.`);
  for(const difference of differences)assessment.append(el('p',difference,'finding-stats'));
 }
 if(ev.private_addresses?.length)assessment.append(el('p',`Private addresses: ${ev.private_addresses.join(', ')}.`));
 for(const [label,values,more] of [['User-Agent',ev.user_agents,ev.user_agents_more],['Content-Type',ev.content_types,ev.content_types_more]])if(values?.length){const clean=values.slice(0,3).map(v=>Array.from(String(v).replace(/[\p{Cc}\p{Cf}]/gu,'')).slice(0,120).join(''));const rest=(Number(more)||0)+Math.max(0,values.length-3);assessment.append(el('p',`${label} (claimed by the client): ${clean.join(' · ')}${rest?` · and ${rest} more`:''}`,'client-claims'));}
 if(f.local_ignored&&!a.reasons.some(r=>r.includes('Private-address evidence is not trusted')))assessment.append(el('p','Private-address evidence is not trusted for this host; a proxy may hide the real clients.'));
 if(a.label==='Check'&&samples){
  const args=[...new Set((f.rules||[]).map(r=>r.argument).filter(Boolean))];
  const missing='Request bodies and matched field values are not stored. User-Agent and Content-Type may be stored; both are claimed by the client.';
  const guidance=f.app_context==='mattermost'&&args.includes('json.message')&&f.path==='/api/v4/posts'?'open those posts in Mattermost: quoted commands or code can trigger these rules.':args.length?`check ${joinWords(args)} in the app or its own logs at those times.`:'check the request format in the app or its own logs at those times.';
  assessment.append(el('p',`${missing} The ${samples} stored requests show when it happened; ${guidance}`,'rule-next-step'));
 }
 if(showEvents){const b=el('button',`Open ${samples} stored requests`,'ui small button');b.type='button';b.disabled=samples===0;if(b.disabled)b.title='No stored requests in this evidence window.';b.addEventListener('click',showEvents);assessment.append(b)}
 const recommendation=el('div','','rule-recommendation');
 if(a.primary==='exception')for(const loss of exceptionLoss(f,exceptionRules))recommendation.append(el('p',loss,'exception-protection'));
 if(decisionActions)recommendation.append(decisionActions);
 assessment.append(recommendation);
 box.append(assessment);
 const details=el('details','','rule-about');details.append(el('summary','About this rule'));
 if(ev.samples){
  details.append(el('p',`Match location in ${ev.samples} stored requests: ${(ev.locations||[]).join(', ')||'not recorded'}.`));
  if(ev.families?.length)details.append(el('p',`Attack families in ${ev.samples} stored requests: ${ev.families.join(', ')}${ev.multi_family?' (several in the same request)':''}.`));
 }
 const link=(label,url)=>{const a=el('a',label);a.href=url;a.target='_blank';a.rel='noopener';a.addEventListener('click',e=>{e.preventDefault();openOutside(url)});return a};
 const groups=new Map();for(const r of f.rules||[]){if(!groups.has(r.id))groups.set(r.id,[]);if(r.argument&&!groups.get(r.id).includes(r.argument))groups.get(r.id).push(r.argument)}
 for(const [id,args]of groups){
  const fact=facts?.[id],section=el('div','','rule-fact');section.append(el('strong',`Rule ${id}${args.length?' · '+args.join(', '):''}`));
  section.append(el('p',SPECIFIC_HELP[id]?SPECIFIC_HELP[id].split(';')[0]+'.':FAMILY_HELP[Math.floor(id/1000)]||'Checks this request against the inspection rules.'));
  if(fact){
   const links=el('div','','rule-links'),version=/^OWASP_CRS\/(\d+\.\d+\.\d+)$/.exec(fact.version||'');
   if(version&&/^REQUEST-[A-Z0-9-]+\.conf$/.test(fact.file)){
    const base=`https://github.com/coreruleset/coreruleset/blob/v${version[1]}`;
    links.append(link('Rule source'+(fact.source_line?' · line '+fact.source_line:''),`${base}/rules/${fact.file}${fact.source_line?'#L'+fact.source_line:''}`));
    if(fact.has_tests===true)links.append(link('Test examples',`${base}/tests/regression/tests/${fact.file.slice(0,-5)}/${id}.yaml`));
   }
   if(fact.capec)links.append(link(`Attack pattern (CAPEC-${fact.capec})`,`https://capec.mitre.org/data/definitions/${fact.capec}.html`));
   section.append(links,el('small',`${fact.version} · ${fact.file} · paranoia level ${fact.paranoia||'not set'} · severity ${fact.severity||'not set'}`,'rule-metadata'));
  }else section.append(el('p','Embedded details are unavailable for this rule.'));
  details.append(section);
 }
 const general=el('div','','rule-links');general.append(link('Handling false positives (general CRS guidance)',TUNING_URL));details.append(general);box.append(details);
 if(f.community&&reviewCommunity){const p=el('p',`A reviewed community rule exists for ${f.community.name||f.community.service} and covers all matched rules. `);const b=el('button','Review and apply','ui small button');b.type='button';b.addEventListener('click',()=>reviewCommunity(f.community));p.append(b);box.append(p)}
 return box;
}
