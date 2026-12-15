import {scopeFor,verdict,checkLines,date,readable,ips,effects,scopeWords,clientNames,wrapPath} from './learning-scope.js';
import {fieldWords,checkName} from './check-words.js';
export {suggestAllow} from './learning-scope.js';
import {hostState,openCount} from './host-states.js';
import {pageBack} from './page-back.js';
import {replaceStable} from './stable.js';
export const waitingHosts=rows=>rows.filter(r=>hostState(r)==='waiting');
const plural=(n,word)=>`${n} ${word}${n===1?'':'s'}`;
function completion(r,seconds,n){
 if(r.dropped_login)return 'Some requests could not be stored for a decision. Restart learning in Advanced settings for this host.';
 const prefix=`All ${n} decided · ${r.host}`;
 if(!r.protected||r.disabled||r.mode!=='learn')return `${prefix} ${r.mode==='block'&&r.protected&&!r.disabled?'is now blocking':'is not learning'}`;
 if(seconds<=0)return `${prefix} is not blocking. Automatic checks are not running.`;
 if(r.learning?.state==='ready')return `${prefix} starts blocking at the next check (within ${seconds===60?'1 minute':plural(seconds,'second')}).`;
 if(r.learning?.until)return `${prefix} starts blocking automatically when learning ends on ${date(r.learning.until)}.`;
 return `${prefix} starts learning on its first request.`;
}
export function hostReview({getHosts,el,button,api,enabled,flip,notice,tab,revision,addressReview,save,openHost,events,expiryPolicy}){
 const panel=document.getElementById('host-review'),anchor=panel.querySelector('h2');
 const receipts=new Map(),drafts=new Map();let host='',active='',writing=false;
 // Stored-events checks per selection: a rebuilt card shows its last answer at once instead of
 // "checking" and moving its buttons when the answer arrives.
 const previews=new Map();
 // A link clicked while a decision is still being saved runs once that save is done, instead of being dropped.
 let idle=Promise.resolve();
 const link=(text,fn,href='#host-review')=>{const a=el('a',text,'decision-link');a.href=href;a.onclick=e=>{e.preventDefault();idle.then(fn).catch(e=>notice(e.message,true,null,anchor));};return a;};
 const back=link('',()=>openHost(host),'#host-page');back.className='page-back';anchor.before(back);
 const key=f=>JSON.stringify([host,f.key,f.first_seen]);
 function open(h){if(host!==h)panel.querySelector('.inline-notice')?.remove();host=h;pageBack(back,host);active='';tab('host-review');render();anchor.tabIndex=-1;anchor.focus();}
 async function change(action){if(writing)return;writing=true;let done;idle=new Promise(r=>done=r);panel.setAttribute('aria-busy','true');try{await action();}catch(e){notice(e.message,true,null,anchor);}finally{writing=false;panel.removeAttribute('aria-busy');previews.clear();try{render();}finally{done();}}}
 function render(){
  if(panel.hidden||writing)return;
  const data=getHosts(),r=data.hosts.find(r=>r.host===host),next=waitingHosts(data.hosts).find(h=>h.host!==host),rev=revision();
  const findings=(r?.findings||[]).filter(f=>['open','resolved','dismissed'].includes(f.status)),pending=findings.filter(f=>f.status==='open'),n=findings.length;
  if(!pending.some(f=>f.key===active))active=pending[0]?.key||'';
  // Built aside and swapped in only when what it shows changed (stable.js): a request counter
  // that ticks on every poll must not close disclosures, move buttons or take the focus.
  const list=document.createElement('div'),shown=document.getElementById('review-findings');
  const finish=()=>replaceStable(shown,[...list.childNodes],{key:JSON.stringify([host,rev,active])});
  if(!r){anchor.textContent='Host no longer listed.';finish();return;}
  const learning=r.mode==='learn'&&r.protected&&!r.disabled;
  anchor.textContent=host;
  list.append(el('p',`${n-pending.length} of ${n} decisions made`));
  if(learning&&pending.length)list.append(el('p','This host does not block until all are decided.','muted'));
  if(!pending.length)list.append(el('p',n||r.dropped_login?completion(r,data.maintenance_seconds,n):'No decisions open.'));
  if(!pending.length&&next)list.append(link(`Next host: ${next.host} (${openCount(next)} open) ›`,()=>open(next.host)));
  // Every decision is one card of the same make, not a box of text:
  // head (request + suggestion chip), what was flagged, facts as label/value rows, the reasons
  // for the suggestion, the effect of allowing, details, and the two buttons in fixed places.
  for(const f of findings){
   const title=`${f.method} ${readable(f.path)}`,card=el('article','','card learning-decision');card.dataset.key=f.key;list.append(card);
   const id=key(f),history=receipts.get(id)||[],current=history.filter(entry=>entry.matches());
   const head=(chip,kind,opener)=>{const h=el('div','','decision-head'),t=wrapPath(opener?link(title+' ›',opener):el('h3',title)),c=el('span',chip,'decision-chip chip-'+kind);h.append(t,c);card.append(h);for(const line of checkLines(f))card.append(el('p',line,'decision-check'));return c;};
   function showSaved(){for(const entry of current){const line=el('div','','decision-result'),text=el('span',`Allowed until ${date(entry.until)}`);line.append(text);if(f.status!=='resolved'||current.length>1)text.append(`: ${entry.scope}.`);if(entry.undo)line.append(button('Undo',()=>change(async()=>{await entry.undo();receipts.set(id,history.filter(x=>x!==entry));active=f.key;})));else text.append(' Undo is not available because the change history could not be written.');card.append(line);}}
   if(f.status!=='open'){
    card.classList.add('decided-decision');
    const line=el('div','','decision-result');head('Decided','done');showSaved();
    if(f.status==='dismissed'){
     card.append(line);if(r.mode==='block'){line.append(el('span','Kept blocking'),link('To allow it later, open it in Events ›',()=>events({...f,host}),'#events'));}
     else line.append(el('span','Kept blocking'),button('Undo',()=>change(async()=>{active=f.key;await flip(host,f.key,false);})));
    }else if(!current.length)card.append(el('p','Resolved by current settings.'));
    continue;
   }
   const s=scopeFor(r,f,data,enabled(),addressReview);s.parts=s.parts.filter(p=>!current.some(entry=>entry.parts.some(x=>JSON.stringify(x)===JSON.stringify(p))));
   const review=s.review,address=review?.blocked||current.some(entry=>entry.address&&JSON.stringify(entry.address)===JSON.stringify(s.address))?null:s.address;
   if(f.key!==active){const v=verdict(f,s,s.parts,address);head('Suggested: '+v.label,v.allow?'allow':'keep',()=>{active=f.key;render();});card.append(el('p','Why: '+v.reasons[0],'decision-why-line'));continue;}
   card.classList.add('open-decision');const chip=head('','keep');chip.classList.add('decision-suggestion');showSaved();if(current.length)card.append(el('p','The selected scope was saved. This decision still has uncovered requests or checks.'));
   const days=f.evidence?.days||0,oneDay=f.first_seen&&f.first_seen.slice(0,10)===f.last_seen?.slice(0,10);
   const facts=el('dl','','decision-facts'),fact=(name,value)=>{if(!value)return;const row=el('div');row.append(el('dt',name),el('dd',value));facts.append(row);};
   fact('Requests',`${f.count} · ${days?plural(days,'day'):oneDay?'1 day':'days not recorded'} · ${ips(f)}`);fact('Last seen',date(f.last_seen));fact('Source',s.source);
   fact('Sent by',clientNames(f.evidence?.user_agents||[],f.evidence?.user_agents_more||0));
   if(s.kind==='structured'||s.kind==='upload')fact('Largest request',`${Math.ceil(f.max_body_bytes/1024)} KiB · check limit ${Math.ceil(f.body_limit_bytes/1024)} KiB`);
   if(f.scanner)fact('Looks like','Possible scanner');
   card.append(facts);
   if(f.exception_path?.endsWith('*')&&!s.kind)card.append(el('p',`Allow applies only to ${f.example}, not the other addresses in this group.`,'decision-note'));
   const why=el('section','','decision-why'),whyTitle=el('h4'),reasons=el('ul','','decision-reasons'),effect=el('p','','decision-effect'),comparison=el('p','','muted');comparison.setAttribute('role','status');why.append(whyTitle,reasons,effect,comparison);card.append(why);
   const disclosure=label=>{const d=el('details','','decision-disclosure');d.append(el('summary',label));card.append(d);return d;};
   const tech=disclosure('Technical details'),words=el('ul','','scope-words'),scope=el('pre','','scope-preview');tech.append(words,scope,link('Stored events for this request ›',()=>events({...f,host}),'#events'));
   const advanced=disclosure('Change scope (advanced)'),options=[],draft=drafts.get(id)||{};
   advanced.open=!!draft.open;advanced.ontoggle=()=>{if(card.isConnected){draft.open=advanced.open;drafts.set(id,draft);}};
   // Remember the selected scopes, not their positions. A newly arrived rule must
   // not silently join a selection the administrator has narrowed.
   const choose=(text,value,initial)=>{const label=el('label'),box=el('input');box.type='checkbox';box.checked=draft.selected?draft.selected.has(JSON.stringify(value)):initial;label.append(box,' '+text);advanced.append(label);options.push({box,value});box.onchange=()=>{draft.selected=new Set(options.filter(x=>x.box.checked).map(x=>JSON.stringify(x.value)));drafts.set(id,draft);preview();};};
   if(s.parts.length+Number(!!address)>1||draft.selected){for(const p of s.parts)choose(`${checkName(p.rule_id)} — matched ${fieldWords(p.argument)} at ${p.path}`,p,true);if(address)choose(`${readable(address.path)} — ${verdict(f,s,[],address).allow?'suggested':'not suggested'}`,address,verdict(f,s,[],address).allow);}else advanced.append(el('p','Only the scope shown above is changed.'));
   if(review?.note)card.append(el('p',review.note,'decision-note'));if(!s.safe)card.append(el('p','No safe field limit is available. Ask the sender to split this request.','decision-note'));
   if(pending.length===1&&learning){card.append(el('p',r.learning?.state==='held'&&!r.dropped_login&&data.maintenance_seconds>0?'Last decision – blocking starts right after. The switch runs at the next automatic check. Once the host blocks, use Events to allow this request later.':r.learning?.until&&r.learning.state==='learning'?`Last decision – blocking starts after learning ends on ${date(r.learning.until)}.`:'Last decision. Check the host status before expecting it to block.','decision-warning'));}
   let sequence=0,ready=null;
   const keep=button('Keep blocking',()=>change(()=>flip(host,f.key,true))),allow=button('Allow for 1 year',()=>{if(!ready||!card.isConnected)return;const {parts,a}=ready;return change(async()=>{const receipt=await save(rev,parts,a);const where=parts[0]||a;receipts.set(id,[...current,{...receipt,parts,address:a,scope:`${effects(parts,a)} at ${where.method} ${where.host}${readable(where.path)}`}]);active=pending.find(x=>x.key!==f.key)?.key||f.key;});},true);
   const actions=el('div','','row-actions');actions.append(keep,allow);const foot=el('div','','decision-foot');foot.append(...card.querySelectorAll(':scope > .decision-warning'),actions);card.append(foot);
   async function preview(){
    const seq=++sequence,selected=options.filter(v=>v.box.checked).map(v=>v.value),parts=options.length?s.parts.filter(p=>selected.includes(p)):s.parts,a=address&&(!options.length||selected.includes(address))?address:null;
    const until=a&&review?.row&&!review.replace&&!review.renew&&review.row.expires_at;ready=null;allow.disabled=true;
    const v=verdict(f,s,parts,a);chip.textContent='Suggested: '+v.label;chip.classList.toggle('chip-allow',v.allow);chip.classList.toggle('chip-keep',!v.allow);why.classList.toggle('why-allow',v.allow);
    whyTitle.textContent=v.allow?'Why allow':'Why keep blocking';reasons.replaceChildren(...v.reasons.map(t=>el('li',t)));keep.classList.toggle('primary',!v.allow);allow.classList.toggle('primary',v.allow);
    tech.querySelector('.address-preview')?.remove();words.replaceChildren(...scopeWords(parts,a).map(t=>el('li',t)));scope.textContent=JSON.stringify(parts,null,2);scope.hidden=!parts.length;if(a)scope.after(el('pre',JSON.stringify(a,null,2),'address-preview'));
    if(f.handled_variant){effect.textContent='Keep blocking closes this decision and changes no exception.';}
    if(!parts.length&&!a){allow.hidden=true;if(!f.handled_variant)effect.textContent='No exception selected. Keeping this blocked does not change settings.';comparison.textContent='';comparison.hidden=true;return;}
    allow.hidden=false;const where=parts[0]||a;allow.textContent=until&&!parts.length?`Allow until ${date(until)}`:'Allow for 1 year';
    if(!f.handled_variant)effect.textContent=`If you allow: ${effects(parts,a)} at ${where.method} ${where.host}${readable(where.path)}${until&&!parts.length?' until '+date(until):' for 1 year'}. Other checks stay active.`+(until&&parts.length?` The address setting keeps its date: ${date(until)}.`:'')+(expiryPolicy()==='keep'?' After the review date your settings keep the exception active until you decide.':'');
    if(!f.handled_variant)wrapPath(effect);
    const wanted=JSON.stringify([id,rev,parts,a]),cached=previews.get(wanted);comparison.hidden=true;comparison.textContent='';
    try{
     const result=cached||await api('api/exceptions/preview',{method:'POST',body:JSON.stringify({parts,address:a})});previews.set(wanted,result);
     if(seq!==sequence||!cached&&!card.isConnected)return;if(result.revision!==rev)throw Error('Settings changed. Reload before saving.');
     comparison.hidden=!result.host_has_block;
     comparison.textContent=result.since?(learning&&result.would_pass===0&&!result.still_blocked?`No stored block since ${date(result.since)} matches this selection.`:`Checked against stored events since ${date(result.since)}: ${plural(result.would_pass,'blocked request')} would now pass, ${result.still_blocked} stay${result.still_blocked===1?'s':''} blocked by other rules.`):'There are no stored requests to compare.';
     if(learning)comparison.append(' This check compares blocked requests, not requests recorded during learning.');
     if(a)comparison.append(' Only recorded checks can be compared.');if(result.untrusted)comparison.append(' The selection includes traffic from outside your network.');if(result.existing_coverage)comparison.append(' A saved exception already covers a recorded hit.');
     ready={parts,a};allow.disabled=false;
     // The next build shows this answer at once; build it now, before the reader acts, not on the next poll.
     if(!cached)setTimeout(render);
    }catch(e){if(seq===sequence){allow.hidden=true;comparison.hidden=false;comparison.textContent=e.message;}}
   }
   preview();
  }
  list.append(link('Host settings ›',()=>openHost(host),'#host-page'));if(!pending.length&&!next)list.append(link('Back to Overview ›',()=>tab('overview'),'#overview'));
  finish();
 }
 return {open,render};
}
