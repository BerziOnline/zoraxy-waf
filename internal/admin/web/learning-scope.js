import {fieldWords,checkName} from './check-words.js';

// Keep the evidence, displayed scope, preview payload and saved scope together.
export const date=t=>new Date(t).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'});
export const readable=p=>p.replaceAll('{id}','(any ID)').replaceAll('{any}','(any name)');
// Long paths wrap after a slash, never inside a word (phone: '/api/import/northwind/batch').
export function wrapPath(node){if(typeof document==='undefined'||!/\S{20,}/.test(node.textContent))return node;const text=node.textContent;node.replaceChildren(...text.split(/(?<=\/)/).flatMap((part,i)=>i?[document.createElement('wbr'),part]:[part]));return node;}
export const ips=f=>f.client_count?`${f.client_count}${f.client_count>=32?'+':''} IP${f.client_count===1?'':'s'}`:'IP count not recorded';
export function suggestAllow(kind,f,trusted,broad=false){
 return !broad&&!f.scanner&&(trusted||kind!=='structured'&&!!f.app_context);
}
// Safe protocol variants for request-format checks without a field (engine:
// protocolscope): 920420 accepts any content-type label but still checks the
// content as JSON or form data; 920180 accepts a missing length only when the
// request has no content.
export const protocolFor=(rule,argument)=>argument?'':rule===920420?'body-form':rule===920180?'empty-body':'';
export const PROTOCOL_WORDS={'body-form':'content-type label accepted; the content is still checked','empty-body':'missing length accepted for requests without content'};
export function scopeFor(r,f,data,enabled,addressReview=()=>({})){
 const trusted=!r.local_ignored&&!f.local_ignored&&f.count>0&&f.verified_local===f.count;
 const uncertain=!trusted&&((f.local||0)>0||(f.verified_local||0)>0);
 const source=trusted?'From your network (confirmed)':uncertain?'Source not confirmed':'From the internet';
 const kind=f.limit_kind==='body'?f.content_class:f.limit_kind==='fields'?'fields':null;
 const path=kind?f.path:f.example||f.path;
 const parts=(f.rules||[]).flatMap((rule,i)=>{
  const argument=f.exception_arguments?.[i]??rule.argument??'',protocol=protocolFor(rule.id,argument);
  if(!enabled||!rule.id||!rule.argument&&rule.id!==911100&&!protocol||!path||/[{}*]/.test(path)||f.rule_resolved?.[i]||[200004,200005].includes(rule.id)||rule.id===911100&&['TRACE','CONNECT'].includes(f.method))return [];
  return [{rule_id:rule.id,method:f.method,host:r.host,exact_host:true,path,path_syntax:2,argument,...(protocol?{protocol}:{})}];
 });
 const v=data.field_budgets?.find(v=>v.host===r.host&&v.method===f.method&&v.path===(f.example||f.path));
 const safe=kind!=='fields'||(v?.n&&!v.byte_limit&&!v.observed_max_incomplete&&!f.counts_incomplete&&v.n>=Math.max(f.max_body_fields||0,f.max_url_fields||0));
 const address=safe&&['fields','upload','structured'].includes(kind)?{host:r.host,method:f.method,path:f.path,kind,n:kind==='fields'?v.n:0}:null;
 const review=address&&addressReview(address);
 if(address?.kind==='fields'&&review.row&&!review.replace)address.n=Math.max(address.n,review.row.body_max_fields||0,review.row.url_max_fields||0);
 return {trusted,source,kind,parts,address,safe,review};
}
export const broadScope=(parts,a)=>parts.some(p=>!p.argument&&!p.protocol||!p.exact_host||/[*{]/.test(p.path)||p.argument.includes('{')||/(?:^\*|\.\*|\[\*\])$/.test(p.argument))||!!a&&(a.kind==='structured'||/[{*]/.test(a.path));
// Several attack types in one field of one request (named by the server); '' otherwise.
export const familyName=s=>s==='Cross-site scripting (XSS)'?'Script injection':s;
export function mixedAttack(f){
 const l=(f.mixed||[]).map(familyName);
 return l.length>1?`${l.slice(0,-1).join(', ')} and ${l.at(-1)}`:'';
}
// Several checks of one attack type in one field of one request (named by the server); '' otherwise.
export const strongAttack=f=>f.strong?`${f.strong.checks} ${familyName(f.strong.type)} checks`:'';
export function suggestion(f,s,parts,a){
 if(broadScope(parts,a))return 'Keep blocking — the exception would be broad';
 if(!s.safe||!parts.length&&!a)return 'Keep blocking — no safe exception is available';
 if(f.scanner)return 'Keep blocking — possible scanner';
 if(mixedAttack(f))return `Keep blocking — ${mixedAttack(f)} in one field`;
 if(strongAttack(f))return `Keep blocking — ${strongAttack(f)} hit one field`;
 if(suggestAllow(s.kind,f,s.trusted))return `Allow — ${s.trusted?'from your network (confirmed)':'app profile matches'}`;
 return `Keep blocking — origin not confirmed · ${ips(f)}`;
}
// Why the suggestion is what it is: every recommendation states its reason.
// Same order and inputs as suggestion(), so the reasons never contradict the suggested button.
const plural=(n,w)=>`${n} ${w}${n===1?'':'s'}`;
const APPS={mattermost:'Mattermost',immich:'Immich',authentik:'Authentik',nextcloud:'Nextcloud',vaultwarden:'Vaultwarden',gitea:'Gitea'};
export const appName=id=>APPS[id]||(id?id[0].toUpperCase()+id.slice(1):'');
export function broadWhy(parts,a){
 if(parts.some(p=>!p.argument&&!p.protocol))return 'the check would stop for the whole request';
 if(parts.some(p=>/(?:^\*|\.\*|\[\*\])$/.test(p.argument)||p.argument.includes('{')))return 'every field of that part of the request would skip the check';
 if(parts.some(p=>/[*{]/.test(p.path))||a&&/[{*]/.test(a.path))return 'it would cover several addresses, not just this one';
 if(parts.some(p=>!p.exact_host))return "it would also cover the route's other host names";
 if(a?.kind==='structured')return 'large app requests would pass partly unchecked';
 return 'it would cover more than this request';
}
function narrow(parts,a){
 const fields=new Set(parts.filter(p=>p.argument).map(p=>p.argument));
 if(fields.size)return `The exception is narrow: ${fields.size===1?'one field':plural(fields.size,'field')} at this one address.`;
 if(parts.some(p=>p.protocol))return 'The exception is narrow: this one address, and the content is still checked.';
 return 'The setting covers this one address only.';
}
export function verdict(f,s,parts,a){
 const keep=(...reasons)=>({allow:false,label:'Keep blocking',reasons:reasons.filter(Boolean)}),allow=(...reasons)=>({allow:true,label:'Allow',reasons:reasons.filter(Boolean)});
 if(f.handled_variant)return keep(`The ${f.handled_by?f.handled_by+' profile':'saved exception'} already accepts this check for requests ${f.handled_variant==='empty-body'?'without a body':'with an empty body, a complete JSON object or array, or plain form data'}.`,'These requests were none of those, so blocking them is right.');
 if(broadScope(parts,a))return keep(`An exception here would be broad: ${broadWhy(parts,a)}.`,'Narrow it under “Change scope”, or keep blocking.');
 if(!parts.length&&!a)return keep(s.safe?'Nothing here can be excepted narrowly: the check has no single field to skip.':'No narrow exception is possible: no safe field limit is known for this address.');
 if(!s.safe)return keep('No narrow exception is possible: no safe field limit is known for this address.');
 const origin=s.source==='From the internet'?'The requests came from the internet, not from your network.':'Not every request is confirmed to come from your network.';
 if(f.scanner)return keep('Only scanner rules matched: the requests name a known scanning tool.',s.trusted?'':origin);
 if(mixedAttack(f)||strongAttack(f))return keep(`${mixedAttack(f)?`One request showed ${mixedAttack(f)} in the same field`:`${strongAttack(f)} of one request hit the same field`}. Real attacks look like this, normal apps rarely do.`,'Allow it only if you know the request: a test, or text with program code.',s.trusted?'It came from your own network. If you do not know it, check the device that sent it.':'');
 if(s.trusted)return allow(`All ${plural(f.count||0,'request')} came from your own network, confirmed on the connection itself.`,narrow(parts,a));
 if(suggestAllow(s.kind,f,s.trusted))return allow(`${appName(f.app_context)} uses this address: the ${appName(f.app_context)} profile on this host covers it.`,narrow(parts,a),`${origin.replace(/\.$/,'')}; the app profile decides here.`);
 return keep(origin,s.kind==='structured'&&f.app_context?'Large app requests from outside your network need more than a profile match.':'No app profile on this host covers this address.','An exception would let the same request through from anyone.');
}
// The checks that flagged the request, grouped by field: "SQL injection and Command injection · field “message” (JSON data)".
export function checkLines(f){
 const groups=new Map();(f.rules||[]).forEach((rule,i)=>{const field=fieldWords(f.exception_arguments?.[i]??rule.argument);if(!groups.has(field))groups.set(field,new Set());groups.get(field).add(checkName(rule.id));});
 return [...groups].map(([field,checks])=>`${[...checks].join(', ')} · ${field}`);
}
export function effects(parts,a){
 const groups=new Map(),formats=new Set();for(const p of parts){if(p.protocol){formats.add(PROTOCOL_WORDS[p.protocol]);continue;}const name=fieldWords(p.argument);if(!groups.has(name))groups.set(name,new Set());groups.get(name).add(checkName(p.rule_id));}
 const notes=[...formats,...[...groups].map(([field,checks])=>`${[...checks].join(' and ')} checks skip ${field}`)];
 if(a)notes.push(a.kind==='fields'?`check up to ${a.n} fields and reject requests with more fields`:`check the start of large ${a.kind==='upload'?'uploads':'app requests'}; the rest can pass unchecked`);
 return notes.join('; ');
}
// "Technical details" in words, one line per saved part (never a raw "[]").
export function scopeWords(parts,a){
 const lines=parts.map(p=>`Rule ${p.rule_id} · ${p.method} ${p.host}${p.path} · ${p.protocol?PROTOCOL_WORDS[p.protocol]:`${checkName(p.rule_id)} check skips ${fieldWords(p.argument)}`}`);
 if(a)lines.push(`${a.method} ${a.host}${readable(a.path)} · ${effects([],a)}`);
 return lines.length?lines:['Nothing changes: no exception is selected.'];
}
// Who sent the requests: apps keep name and version, browsers become "Browser".
export function clientNames(agents=[],more=0){
 const names=[...new Set(agents.map(a=>/^Mozilla\//.test(a)?'Browser':String(a).split(' (')[0].trim()).filter(Boolean))];
 return names.length?names.join(', ')+(more?` · ${more} more`:''):'';
}
