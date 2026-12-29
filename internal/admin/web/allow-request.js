import {FAMILY_HELP,SPECIFIC_HELP} from './rule-help.js';
import {broadScope,broadWhy,date,effects,familyName,mixedAttack,strongAttack,protocolFor,readable,scopeWords,wrapPath} from './learning-scope.js';

export const sourceLabel=ev=>ev.unconfirmed?'Source not confirmed':ev.scanner?'Possible scanner':ev.trusted?'From your network (confirmed)':'From the internet';
export const sourceHelp='The address came from a forwarding header. A client can fake it, so this request is treated like one from the internet.';
export const requests=n=>`${n} request${n===1?'':'s'}`;
const upper=t=>t&&t[0].toUpperCase()+t.slice(1);
const when=t=>new Date(t).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});
const device=x=>x.client_name?`${x.client_name} (${x.client_ip||x.client})`:x.client_ip||x.client||'unknown address';
// A security test or scan (named by the server): many different attacks of one device at once.
export const scanWords=p=>`${requests(p.requests)} from ${p.client_name||p.client} hit ${p.kinds} different kinds of check within ${p.seconds===1?'1 second':p.seconds+' seconds'}`;

// Refused because the WAF cannot check all of it: no exception covers that.
export const uncheckable=ev=>[400,414,431].includes(ev.status)&&({json_depth:'JSON is nested too deep to check to the end',json_memory:'JSON unpacks to more than the WAF can check in time',request_head:'Method, address or headers are too long to check'}[ev.inspection_limit]||'');

// Inline draft. The caller owns navigation, the revision check and Undo.
// choices: the addresses a large upload can be allowed at (the first one is this request's own).
export async function allowRequest({card,technical,ev,rows,address,review,choices:places=[],reviewAddress=()=>review,api,el,button,revision,legitimate,expiryPolicy,commit}) {
 const title=wrapPath(el('h2',`${ev.method} ${ev.path}`)),head=el('div','','decision-title'),help=el('p',rows.length?'Allow fixes a false alarm, but real attacks in this field are no longer caught by this check. Other checks stay active.':'Allow changes the limit only for the selected address.');help.id='allow-help';help.hidden=true;
 const info=el('button','','field-info-button');info.type='button';info.setAttribute('aria-label','About allowing this request');info.setAttribute('aria-controls',help.id);info.setAttribute('aria-expanded','false');info.onclick=()=>{help.hidden=!help.hidden;info.setAttribute('aria-expanded',String(!help.hidden));};head.append(title,...uncheckable(ev)?[]:[info]);
 // One fact per line: a name on the left, the answer on the right.
 const fact=(facts,term,value,note='')=>{const dt=el('dt',term),dd=el('dd'),v=el('span',value),n=el('small',note,'muted');dd.append(v,n);facts.append(dt,dd);return {set(text,more=''){v.textContent=text;n.textContent=more;},hide(yes){dt.hidden=dd.hidden=yes;}};};
 const seen=el('dl','','decision-facts'),change=el('dl','','decision-facts'),outcome=el('h3','If you allow it');
 const list=el('div','','decision-parts'), widen=el('details','','decision-disclosure'),preview=el('p'),suggest=el('div','','decision-suggestion');
 widen.append(el('summary','Change scope (advanced)'));
 let sequence=0,writing=false,ready=false;
 const check=(parent,text,checked)=>{const label=el('label'),c=el('input');c.type='checkbox';c.checked=checked;c.addEventListener('change',refresh);label.append(c,el('span',text));parent.append(label);return c;};
 const choices=[];
 const groups=new Map();for(const r of rows){const key=r.argument||'';if(!groups.has(key))groups.set(key,[]);groups.get(key).push(r);}
 const names=group=>[...new Set(group.map(r=>familyName(r.family)))].join(', ');
 if(groups.size===1&&!address){
  const [group]=groups.values(),r=group[0],sentence=(SPECIFIC_HELP[r.rule_id]||FAMILY_HELP[Math.floor(r.rule_id/1000)]||'Checks the request for a possible attack').split(';')[0].replace(/\.$/,'');
  fact(seen,'Reason',names(group)+(r.argument?` in ${r.description.replace(/^Field /,'field ')}`:''),group.length>1?`${group.length} different checks agree.`:r.rule_id===911100?`${ev.method} is not among this host’s allowed methods.`:sentence+'.');
  for(const s of group)choices.push({s});
 }else if(rows.length){
  list.append(el('h3','Blocked because'));
  for(const group of groups.values()){const box=check(list,group[0].argument?group[0].description:'Whole request',true);box.nextElementSibling.append(el('small',names(group),'muted'));for(const s of group)choices.push({s,box});}
 }else if(address)fact(seen,'Reason',address.kind==='fields'?`More than ${ev.field_limit||'the allowed number of'} fields`:`Larger than the check limit${ev.body_limit_bytes?` of ${Math.round(ev.body_limit_bytes/1024)} KiB`:''}`,'No attack was found in the checked part.');
 if(uncheckable(ev))fact(seen,'Reason',uncheckable(ev),'An attack could hide in the unchecked rest.');
 fact(seen,'Sent by',device(ev),sourceLabel(ev)+(ev.trusted?'':'. Check the source before allowing this request.'));
 fact(seen,'Seen',requests(ev.count||1),ev.time?`${ev.count>1?'Last ':''}${when(ev.time)}`:'');
 const facts={where:fact(change,'Where',''),what:fact(change,'What changes',''),long:fact(change,'How long',''),stored:fact(change,'Stored requests','')};
 const addressBox=address&&!review.blocked&&check(list,address.kind==='fields'?`Many fields (up to ${address.n})`:address.kind==='upload'?'Large uploads':'Large app data',!ev.unconfirmed&&!ev.scanner&&(address.kind!=='structured'||ev.trusted===true));
 // An app often takes uploads at one address per item: allow the whole place once instead of each name.
 let place=address;
 if(addressBox&&places.length>1){
  const label=el('label','','upload-place'),pick=el('select');for(const c of places){const o=el('option',c.path===address.path?'Only this address':c.name?`Any name instead of “${c.name}”`:`Any ID: ${readable(c.path)}`);o.value=c.path;pick.append(o);}
  pick.value=address.path;pick.addEventListener('change',()=>{place={...address,path:pick.value};review=reviewAddress(place);return refresh();});
  label.append(el('span','Allow them at'),pick);list.append(label);
 }
 const route=rows[0]?.widen_host&&check(widen,`All host names of this route (${rows[0].widen_host})`,false);
 const paths=new Map(),fields=new Map();for(const {s} of choices){if(s.widen_path&&!paths.has(s.widen_path))paths.set(s.widen_path,check(widen,`Similar addresses (${s.widen_path}; * = any one part)`,false));if(s.widen_field&&!fields.has(s.widen_field))fields.set(s.widen_field,check(widen,`All fields of these entries (${s.widen_field})`,false));}
 const selected=()=>choices.filter(x=>!x.box||x.box.checked).map(({s})=>({rule_id:s.rule_id,method:s.method,host:route?.checked?s.widen_host:s.host,exact_host:!route?.checked,path:paths.get(s.widen_path)?.checked?s.widen_path:s.path,path_syntax:2,argument:fields.get(s.widen_field)?.checked?s.widen_field:s.argument||'',...(protocolFor(s.rule_id,s.argument||'')?{protocol:protocolFor(s.rule_id,s.argument||'')}:{})}));
 const allow=button('Allow for 1 year',async()=>{if(!ready||writing||!card.isConnected)return;writing=true;allow.disabled=true;try{await commit(selected(),addressBox?.checked?place:null);}catch(e){preview.textContent=e.message;}finally{writing=false;allow.disabled=!ready;}},true);
 const warning=el('p','Includes traffic from outside your network.','event-network-warning');warning.hidden=true;
 // The suggestion and the highlighted button always agree; 'check' highlights none.
 const suggestion=(what,reason)=>{(suggest.dataset||={}).suggest=what;suggest.replaceChildren(el('strong',{allow:'Suggested: Allow',keep:'Suggested: Keep blocking',check:'Check this first'}[what]),el('p',reason));suggest.classList.toggle('allow',what==='allow');allow.classList.toggle('primary',what==='allow');card.querySelector?.('.keep-blocking')?.classList.toggle('primary',what==='keep');};
 const note=el('p'),words=el('ul','','scope-words'),scoped=el('pre','','scope-preview');technical.append(words,scoped);
 async function refresh(){const id=++sequence,parts=selected(),a=addressBox?.checked?place:null,wide=!!a&&a.path!==address.path;words.replaceChildren(...scopeWords(parts,a).map(t=>el('li',t)));scoped.textContent=JSON.stringify(parts,null,2);scoped.hidden=!parts.length;note.textContent=review?.note||'';note.hidden=!review?.note||(!review.blocked&&!a);ready=false;allow.disabled=true;allow.hidden=true;warning.hidden=true;
  const broad=broadScope(parts,wide?null:a)||[...fields.values()].some(c=>c.checked);
  const mixed=mixedAttack(ev),strong=strongAttack(ev),known='Real attacks look like this. Allow it only if you know the request.';
  outcome.hidden=change.hidden=!parts.length&&!a;
  if(!parts.length&&!a)suggestion('keep',uncheckable(ev)?'Normal apps do not send such requests.':'No exception is selected.');
  else if(ev.probe)suggestion('keep',`This looks like a security test or a scan: ${scanWords(ev.probe)}.${ev.trusted?' If this was not your own test, check that device.':''}`);
  else if(broad)suggestion('keep',`The exception would be broad: ${broadWhy(parts,wide?null:a)}.`);
  else if(ev.scanner)suggestion('keep','Possible scanner: the request names a known scanning tool.');
  else if(ev.unconfirmed||ev.trusted!==true&&!legitimate)suggestion('keep','The origin is not confirmed.');
  else if(mixed)suggestion('keep',`${mixed} in one field. ${known}`);
  else if(strong)suggestion('keep',`${strong} hit the same field. ${known}`);
  else if(a&&review?.blocked)suggestion('check','This place cannot be allowed here.');
  else if(wide)suggestion('check','Allow only if every name in this place takes uploads, including future ones.');
  else suggestion('allow',ev.trusted?`It came from your own network (confirmed).${parts.length?' A single hit like this is usually a false alarm there.':''}`:'The app profile of this host covers it.');
  if(!parts.length&&!a){preview.textContent=uncheckable(ev)?'No exception covers this.'+(ev.inspection_limit==='json_memory'?' If your app needs such requests, raise the field limit for this address in the host settings.':''):!rows.length&&!address?'This check has no single field to allow. Keep blocking, or add an exception under Exceptions.':review?.blocked?'':'Select a check to allow.';return;}
  const duration=a&&review.row&&!review.replace&&!review.renew?`until ${date(review.row.expires_at)}`:'for 1 year';allow.textContent=!parts.length&&duration!=='for 1 year'?`Allow ${duration}`:'Allow for 1 year';
  const target=parts.find(p=>p.exact_host===false)||parts[0]||a,once=t=>upper(t.replace(/^for /,''));
  facts.where.set(`${target.method} ${target.exact_host===false?'all host names of ':''}${target.host}${readable(target.path)}`,[parts.length&&a&&a.path!==target.path?`The limit setting: ${a.method} ${a.host}${readable(a.path)}.`:'',a&&review.replaces?`Replaces ${review.replaces} single address${review.replaces===1?'':'es'}.`:''].filter(Boolean).join(' '));
  facts.what.set(upper([effects(parts,null),a?effects([],a):''].filter(Boolean).join('; '))+'.','All other checks stay active.');
  facts.long.set(once(parts.length?'for 1 year':duration),parts.length&&a&&duration!=='for 1 year'?`The address setting: ${duration}.`:'');
  preview.textContent='';facts.stored.hide(false);facts.stored.set('Checking stored events.');try{const result=await api('api/exceptions/preview',{method:'POST',body:JSON.stringify({parts,address:a})});if(id!==sequence||!card.isConnected)return;if(result.revision!==revision)throw Error('Settings changed. Reopen this request before saving.');const upTo=parts.some(p=>p.protocol)?'Up to ':'',kept=result.still_blocked;if(result.since)facts.stored.set(`${upTo}${result.would_pass} blocked request${result.would_pass===1?'':'s'} would now pass${kept?`, ${kept} stay${kept===1?'s':''} blocked by other rules`:''}.`,`Checked against stored events since ${date(result.since)}.${upTo?' Whether their content fits is not recorded.':''}${a?' Only recorded checks can be compared.':''}`);else facts.stored.set('There are no stored requests to compare.');warning.hidden=!result.untrusted;if(result.existing_coverage)preview.textContent='A saved exception already covers a recorded hit.';ready=!(a&&review.blocked);allow.hidden=!ready;allow.disabled=writing;}catch(e){if(id===sequence){facts.stored.hide(true);preview.textContent=e.message;if(suggest.dataset.suggest==='allow')suggestion('check','The effect could not be checked, see below.');}}}
 card.replaceChildren(head,help,el('p',ev.host,'decision-host'),suggest,seen);
 if(ev.unconfirmed){const details=el('details','','decision-disclosure');details.append(el('summary','About this source ⓘ'),el('p',sourceHelp));card.append(details);}
 card.append(list,outcome,change,preview,el('p',expiryPolicy==='keep'?'Your settings keep exceptions active after review is due.':''),note,technical);if(widen.childElementCount>1)card.append(widen);
 const footer=el('div','','event-actions');footer.append(el('p',ev.action==='blocked'||ev.status>=400?'Nothing to do to keep it blocked.':'No change is needed to keep the current protection.'),allow);card.append(warning,footer);await refresh();
}
