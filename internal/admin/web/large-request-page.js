import {defaultExpiry} from './limit-policy.js';
import {date,wrapPath} from './learning-scope.js';
import {pageBack} from './page-back.js';

const kinds={structured:'App data (riskier)',upload:'File upload',fields:'Many fields (fully checked)'};
const quantity=(n,one,many=one+'s')=>`${n} ${n===1?one:many}`;
const key=r=>JSON.stringify([r.host,r.method,r.path]);

// A reason belongs to a single kind on a single address. Upload evidence must
// never preselect an exception for the app data at the same address.
export function largeRecommendation(r,kind,review){
 if(r['previously_strict_'+kind])return ['none','Already strict.'];
 // An upload address may carry {id} for IDs in its path (the server groups them);
 // any other wildcard, and {id} on app data or field counts, is too broad.
 const exact=kind==='upload'?r.path.split('/').filter(s=>s!=='{id}').join('/'):r.path;
 if(!r.path.startsWith('/')||/[{}*?#]/.test(exact))return ['block',`Too broad to keep allowed (${r.path.includes('{id}')?'the path matches any {id}':'the path is not a single exact address'}) – will be blocked.`,true];
 if(review.blocked)return ['block',review.note,true];
 if(kind==='fields'&&!(Number.isInteger(r.n)&&r.n>=r.fields&&r.n<=10000))return ['block','No safe field limit is available. Ask the sender to split this request.',true];
 if(r.trusted)return ['keep','from your network (confirmed)'];
 if(kind!=='structured'&&r.profile_match)return ['keep','app profile matches'];
 if(kind==='upload'&&r.upload_days>=2)return ['keep',`uploads on ${quantity(r.upload_days,'day')}`];
 return ['block',kind==='structured'?'origin not confirmed; the rest of the app data would pass unchecked':'no confirmed source or matching app profile'];
}

export function largeRequestPage({page,before,next,data,el,button,cancel,commit,addressReview,addAddressPart,sizeGap}){
 const now=new Date(),expiry=defaultExpiry(now),choices=[],groups={block:[],keep:[],none:[]};
 for(const r of data.addresses)for(const kind of Object.keys(kinds))if(r[kind]){
  const review=addressReview(next,{...r,kind},now),[group,reason,fixed]=largeRecommendation(r,kind,review);
  groups[group].push({r,kind,review,reason,choice:!fixed&&group!=='none',keep:group==='keep'});
 }
 for(const r of data.unchanged||[])groups.none.push({r,kind:r.kind,reason:r.kind==='fields'?`${quantity(r.fields,'field')}, ${r.at_limit?'within':'below'} the limit.`:'Already strict.'});
 const title=el('h2','Large requests');title.tabIndex=-1;const head=el('div','','decision-title'),help=el('p','An address is a method and a path, e.g. POST /upload. Blocks requests too large to check completely, except at addresses you keep. Rare uploads may be blocked until you allow them.');help.hidden=true;help.id='gap-help';
 const back=pageBack(el('a','','page-back'),page.dataset.parent==='settings'?'Settings':'Overview',el);back.href='#'+(page.dataset.parent||'overview');back.onclick=e=>{e.preventDefault();if(!pending)cancel();};
 const info=button('',()=>{help.hidden=!help.hidden;info.setAttribute('aria-expanded',String(!help.hidden));});info.className='field-info-button';info.setAttribute('aria-label','About blocking oversized requests');info.setAttribute('aria-expanded','false');info.setAttribute('aria-controls',help.id);head.append(title,info);page.replaceChildren(back,head,help);
 page.append(el('p',sizeGap?`Now: requests over ${before.max_body_kb} KiB pass with the rest unchecked.`:'Now: the current size and field limits apply.'),el('p',sizeGap?'After: they are rejected – except at addresses you keep allowed.':'After: requests over the new limits are rejected – except at addresses you keep allowed.'),el('p',`${sizeGap?'Shown while a size setting is looser than the safe default.':'Shown when reviewing stricter limits.'} ${data.since?`Based on traffic since ${date(data.since)}.`:'No stored size or field events are available.'}`));
 for(const [k,l] of [['max_body_kb','Check limit (KiB)'],['max_fields','Field limit']])if(before[k]!==next[k])page.append(el('p',`${l}: ${before[k]} → ${next[k]}.`));
 if(data.omitted_events||data.undisplayed_events)page.append(el('p',`${quantity(data.omitted_events||0,'older event')} omitted; ${quantity(data.undisplayed_events||0,'event')} on further addresses not shown.`));
 page.append(el('p',`Plugin suggestion: block ${quantity(groups.block.length,'choice')}, keep ${groups.keep.length} allowed.`),el('p',`The choices below follow this suggestion. You can change each choice${[...groups.block,...groups.keep].some(i=>!i.choice)?'; addresses without a choice are blocked':''}.`));
 for(const [id,heading] of [['block','Suggested: block'],['keep','Suggested: keep allowed'],['none','Nothing to decide']]){
  const section=el(id==='none'?'details':'section','','large-group'+(id==='none'?' decision-disclosure':''));section.append(el(id==='none'?'summary':'h3',`${heading} (${groups[id].length})`));page.append(section);
  for(const item of groups[id]){const {r,kind,reason,choice,keep,review}=item,row=el('article','','large-address');row.append(wrapPath(el('strong',`${r.host} · ${r.method} ${r.path}`)),el('div',kinds[kind]),el('p',reason.charAt(0).toUpperCase()+reason.slice(1).replace(/\.?$/,'.'),'large-reason'));section.append(row);
   if(!choice)continue;
   const pair=el('div','','large-choice'),name=`large-choice-${choices.length}`;pair.setAttribute('role','radiogroup');pair.setAttribute('aria-label',`${r.method} ${r.path} · ${kinds[kind]}`);
   const limit=Math.max(r.n||0,review.row&&!review.replace?review.row.body_max_fields||0:0,review.row&&!review.replace?review.row.url_max_fields||0:0);
   const note=el('p',review.note||'');row.append(el('p',kind==='fields'?`Keeps: all fields checked, up to ${limit}.`:'Keeps: the start is checked, the rest passes.'),note,pair);
   const until=review.row&&!review.replace&&!review.renew&&review.row.expires_at;
   for(const [val,text] of [[false,'Block'],[true,until?`Keep allowed · until ${date(until)}`:'Keep allowed · 1 year']]){const label=el('label'),radio=el('input');radio.type='radio';radio.name=name;radio.checked=val===keep;label.append(radio,el('span',text));pair.append(label);radio.onchange=()=>{item.keep=val;update();};}
   item.note=note;choices.push(item);
  }
 }
 const hosts=data.looser_hosts||[];
 if(hosts.length){const list=el('ul');for(const h of hosts){const changes=[];for(const [k,name] of [['structured_oversize','large app data'],['upload_oversize','large uploads'],['field_overflow','extra app fields'],['url_field_overflow','extra URL fields']]){const v=before.hosts[h]?.[k];if(!v||v===next.hosts[h]?.[k])continue;const fields=k.includes('field'),limit=fields?`${before.hosts[h].max_fields||before.max_fields} fields`:`${before.hosts[h].max_body_kb||before.max_body_kb} KiB`;const own=before.hosts[h][fields?'max_fields':'max_body_kb'];changes.push(`${own?'own':'default'} limit ${limit}, ${name} pass partly unchecked → safe default: reject${k==='field_overflow'?' and report':''}`);}list.append(el('li',`${h}: ${changes.join('; ')}.`));}page.append(el('h3','Hosts reset to the safe default'),list);}
 if(data.addresses.some(r=>r.learning)||next.mode!=='block')page.append(el('p','Learning and report-only hosts record these decisions without blocking.'));
 if(next.path_budgets?.length||next.exceptions?.some(e=>[200004,200005].includes(e.rule_id)))page.append(el('p','Other saved address settings and field exceptions are unchanged.'));
 const sentence=el('p','','large-summary'),error=el('p','','bad-text'),actions=el('div','','ask-actions');error.setAttribute('role','alert');
 const radios=page.querySelectorAll('.large-choice input');
 let pending=false;const save=button('',async()=>{
  if(pending)return;pending=true;save.disabled=true;for(const r of radios)r.disabled=true;page.setAttribute('aria-busy','true');
  try{const selected=structuredClone(next),at=new Date();for(const {r,kind,keep,review} of choices)if(keep){
   const fresh=addressReview(next,{...r,kind},at);if(date(defaultExpiry(at))!==date(expiry)||fresh.blocked||fresh.replace!==review.replace||fresh.renew!==review.renew)throw Error('The review date has changed. Reopen this page before saving.');
   addAddressPart(selected,{...r,findingPattern:r.path.split('/').includes('{id}')},kind,r.n,at);
  }await commit(selected);}catch(e){error.textContent=e.message;}finally{pending=false;save.disabled=false;for(const r of radios)r.disabled=false;page.removeAttribute('aria-busy');}
 },false,'primary');
 function update(){const kept=choices.filter(x=>x.keep),b=new Set(kept.map(x=>key(x.r))).size;const earlier=kept.some(x=>x.review.row&&!x.review.replace&&!x.review.renew&&x.review.row.expires_at);for(const x of choices){const old=x.review.row&&!x.review.replace&&!x.review.renew&&x.review.row.expires_at;const text=[x.review.note,earlier?`Review on ${date(old||expiry)}.`:''].filter(Boolean).join(' ');x.note.textContent=text;x.note.hidden=!x.keep||!text;}
  sentence.textContent=`You are about to: reject oversized requests on all hosts · keep ${quantity(b,'address','addresses')} allowed until ${earlier?'the review dates shown above':date(expiry)} · reset ${quantity(hosts.length,'host')} to the safe default. Nothing gets looser.`;save.textContent=`Block oversized requests · keep ${b} allowed`;
 }
 update();actions.append(save);page.append(error,sentence,actions);title.focus();
}
