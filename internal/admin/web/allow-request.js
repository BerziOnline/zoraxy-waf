import {FAMILY_HELP,SPECIFIC_HELP} from './rule-help.js';
import {broadScope,date,effects,protocolFor,scopeWords,wrapPath} from './learning-scope.js';

export const sourceLabel=ev=>ev.unconfirmed?'Source not confirmed':ev.scanner?'Possible scanner':ev.trusted?'From your network (confirmed)':'From the internet';
export const sourceHelp='The address came from a forwarding header. A client can fake it, so this request is treated like one from the internet.';
export const requests=n=>`${n} request${n===1?'':'s'}`;
export const familyName=s=>s==='Cross-site scripting (XSS)'?'Script injection':s;

// Inline draft. The caller owns navigation, the revision check and Undo.
export async function allowRequest({card,technical,ev,rows,address,review,api,el,button,revision,legitimate,expiryPolicy,commit}) {
 const title=wrapPath(el('h2',`${ev.method} ${ev.path}`)),head=el('div','','decision-title'),help=el('p',rows.length?'Allow fixes a false alarm, but real attacks in this field are no longer caught by this check. Other checks stay active.':'Allow changes the limit only for the selected address.');help.id='allow-help';help.hidden=true;
 const info=el('button','','field-info-button');info.type='button';info.setAttribute('aria-label','About allowing this request');info.setAttribute('aria-controls',help.id);info.setAttribute('aria-expanded','false');info.onclick=()=>{help.hidden=!help.hidden;info.setAttribute('aria-expanded',String(!help.hidden));};head.append(title,info);
 const list=el('div','','decision-parts'), widen=el('details','','decision-disclosure'),preview=el('p'),effect=el('p'),suggest=el('p','','decision-suggestion');
 widen.append(el('summary','Change scope (advanced)'));
 let sequence=0,writing=false,ready=false;
 const check=(parent,text,checked)=>{const label=el('label'),c=el('input');c.type='checkbox';c.checked=checked;c.addEventListener('change',refresh);label.append(c,el('span',text));parent.append(label);return c;};
 const choices=[];
 if(rows.length===1&&!address){
  const s=rows[0],sentence=(SPECIFIC_HELP[s.rule_id]||FAMILY_HELP[Math.floor(s.rule_id/1000)]||'Checks the request for a possible attack').split(';')[0].replace(/\.$/,'');
  if(s.rule_id===911100)list.append(el('p','Extra method'));list.append(el('p',`Why it was blocked: ${sentence} in ${s.description.replace(/^Field /,'field ')}.`));choices.push({s});
 }else if(rows.length){
  list.append(el('h3','Why it was blocked'));const groups=new Map();
  for(const s of rows){const key=s.argument||'';if(!groups.has(key))groups.set(key,[]);groups.get(key).push(s);}
  for(const group of groups.values()){const box=check(list,group[0].argument?group[0].description:'Whole request',true);box.nextElementSibling.append(el('small',[...new Set(group.map(s=>familyName(s.family)))].join(' · '),'muted'));for(const s of group)choices.push({s,box});}
 }
 const addressBox=address&&!review.blocked&&check(list,address.kind==='fields'?`Many fields (up to ${address.n})`:address.kind==='upload'?'Large uploads':'Large app data',!ev.unconfirmed&&!ev.scanner&&(address.kind!=='structured'||ev.trusted===true));
 const route=rows[0]?.widen_host&&check(widen,`All host names of this route (${rows[0].widen_host})`,false);
 const paths=new Map(),fields=new Map();for(const {s} of choices){if(s.widen_path&&!paths.has(s.widen_path))paths.set(s.widen_path,check(widen,`Similar addresses (${s.widen_path}; * = any one part)`,false));if(s.widen_field&&!fields.has(s.widen_field))fields.set(s.widen_field,check(widen,`All fields of these entries (${s.widen_field})`,false));}
 const selected=()=>choices.filter(x=>!x.box||x.box.checked).map(({s})=>({rule_id:s.rule_id,method:s.method,host:route?.checked?s.widen_host:s.host,exact_host:!route?.checked,path:paths.get(s.widen_path)?.checked?s.widen_path:s.path,path_syntax:2,argument:fields.get(s.widen_field)?.checked?s.widen_field:s.argument||'',...(protocolFor(s.rule_id,s.argument||'')?{protocol:protocolFor(s.rule_id,s.argument||'')}:{})}));
 const allow=button('Allow for 1 year',async()=>{if(!ready||writing||!card.isConnected)return;writing=true;allow.disabled=true;try{await commit(selected(),addressBox?.checked?address:null);}catch(e){preview.textContent=e.message;}finally{writing=false;allow.disabled=!ready;}},true);
 const warning=el('p','Includes traffic from outside your network.','event-network-warning');warning.hidden=true;
 const note=el('p',review?.note||''),words=el('ul','','scope-words'),scoped=el('pre','','scope-preview');technical.append(words,scoped);
 async function refresh(){const id=++sequence,parts=selected(),a=addressBox?.checked?address:null;words.replaceChildren(...scopeWords(parts,a).map(t=>el('li',t)));scoped.textContent=JSON.stringify(parts,null,2);scoped.hidden=!parts.length;note.hidden=!review?.note||(!review.blocked&&!a);ready=false;allow.disabled=true;allow.hidden=true;warning.hidden=true;
  const broad=broadScope(parts,a)||[...fields.values()].some(c=>c.checked);
  const primary=!broad&&!ev.scanner&&!ev.unconfirmed&&(ev.trusted===true||legitimate);
  suggest.textContent='Suggested: '+(!parts.length&&!a?'Keep blocking — no exception selected':broad?'Keep blocking — the exception would be broad':primary?'Allow — '+(ev.trusted?'from your network (confirmed)':'app profile matches'):ev.scanner?'Keep blocking — possible scanner':'Keep blocking — origin not confirmed');allow.classList.toggle('primary',primary);
  if(!parts.length&&!a){preview.textContent=!rows.length&&!address?'This check has no single field to allow. Keep blocking, or add a manual exception in Settings › Advanced.':review?.blocked?'':'Select a check to allow.';effect.textContent='';return;}
  const duration=a&&review.row&&!review.replace&&!review.renew?`until ${date(review.row.expires_at)}`:'for 1 year';allow.textContent=!parts.length&&duration!=='for 1 year'?`Allow ${duration}`:'Allow for 1 year';
  const target=parts.find(p=>p.exact_host===false)||parts[0]||a;effect.textContent=`If you allow: ${effects(parts,null)}${parts.length?` at ${target.method} ${target.exact_host===false?'all host names of ':''}${target.host}${target.path} for 1 year. `:''}${a?`${effects([],a)} at ${a.method} ${a.host}${a.path} ${duration}. `:''}Other checks stay active.`;
  preview.textContent='Checking stored events.';try{const result=await api('api/exceptions/preview',{method:'POST',body:JSON.stringify({parts,address:a})});if(id!==sequence||!card.isConnected)return;if(result.revision!==revision)throw Error('Settings changed. Reopen this request before saving.');preview.textContent=result.since?`Checked against stored events since ${date(result.since)}: ${result.would_pass} blocked request${result.would_pass===1?'':'s'} would now pass, ${result.still_blocked} stay${result.still_blocked===1?'s':''} blocked by other rules.`:'There are no stored requests to compare.';if(a)preview.append(' Only recorded checks can be compared.');warning.hidden=!result.untrusted;if(result.existing_coverage)preview.append(' A saved exception already covers a recorded hit.');ready=true;allow.hidden=false;allow.disabled=writing;}catch(e){if(id===sequence)preview.textContent=e.message;}}
 const source=[sourceLabel(ev)];if(!ev.trusted&&ev.client_ip)source.push(ev.client_ip);source.push(requests(ev.count||1));
 card.replaceChildren(head,help,el('p',ev.host),el('p',source.join(' · ')));if(!ev.trusted)card.append(el('p','Check the source before allowing this request.'));
 if(ev.unconfirmed){const details=el('details','','decision-disclosure');details.append(el('summary','About this source ⓘ'),el('p',sourceHelp));card.append(details);}
 card.append(list,suggest,effect,preview,el('p',expiryPolicy==='keep'?'Your settings keep exceptions active after review is due.':''),note,technical);if(widen.childElementCount>1)card.append(widen);
 const footer=el('div','','event-actions');footer.append(el('p',ev.action==='blocked'||ev.status>=400?'Nothing to do to keep it blocked.':'No change is needed to keep the current protection.'),allow);card.append(warning,footer);await refresh();
}
