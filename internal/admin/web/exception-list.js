import {inventory,matchesView,changeRows} from './exception-inventory.js';

export function exceptionList({getConfig,getActivity,routeFor,el,button,ask,editor,details,commit,afterRemove,policy}){
 const byId=id=>document.getElementById(id),search=byId('exception-search'),filter=byId('exception-filter'),out=byId('exception-list'),hostsNav=byId('exception-hosts');
 const selected=new Set(),removeButton=byId('remove-selection'),extendButton=byId('extend-selection');
 const error=el('p','','bad-text');error.setAttribute('role','alert');extendButton.parentElement.after(error);
 let visible=[],forHost='',selectionRevision=null,pending=false;
 const title=r=>r.host+' · '+r.text;
 const canSelect=r=>!r.risk&&!r.removalLoosens;
 function selectionBar(){
  const n=selected.size,rows=visible.filter(r=>selected.has(r.key));
  removeButton.hidden=!n;extendButton.hidden=!n||rows.some(r=>!r.extendable||r.shared);
  removeButton.disabled=extendButton.disabled=pending;
  const k=rows.filter(r=>r.reactivates).length;
  removeButton.textContent=`Remove ${n}`;extendButton.textContent=`Extend ${n} for 1 year`+(k?` · ${k} apply again`:'');
 }
 async function changeSelection(action){
  if(pending||!selected.size)return;
  const rows=visible.filter(r=>selected.has(r.key));if(rows.length!==selected.size||rows.some(r=>!canSelect(r)))return;
  const extending=action==='bulkExtend',revision=selectionRevision,k=rows.filter(r=>r.reactivates).length;
  if(extending&&rows.some(r=>!r.extendable||r.shared))return;
  pending=true;selectionBar();error.textContent='';
  try{if(extending&&k&&!await ask(`Extend ${rows.length} for 1 year? ${k} exception${k===1?' applies':'s apply'} again.`,'Extend for 1 year'))return;
   await commit(revision,c=>changeRows(c,rows,action),action==='remove'?'Selected exceptions removed.':'Review date extended.');selected.clear();if(action==='remove')afterRemove();}
  catch(e){error.textContent=e.message;}finally{pending=false;render();}
 }
 function review(r,action){
  const revision=getConfig().revision,remove=action==='remove';let saving=false;
  const d=el('dialog','','decision-sheet'),h=el('h2',remove?'Remove the selected exceptions?':'Extend 1 year');h.id='exception-action-title';d.setAttribute('aria-labelledby',h.id);d.append(h);
  d.append(el('p',remove?'Removing restores the broader settings for these requests. Removing a profile keeps its extra methods.':'Review again one year from today. Later dates stay unchanged.'));
  const msg=[title(r),r.review,remove&&r.removalLoosens?'Removing makes this address less strict.':'',!remove&&r.due&&getConfig().expired_exceptions==='disable'?'Applies again for 1 year.':'',r.shared&&!remove?'All parts at this address share one date.':''].filter(Boolean).join(' · ');
  d.append(el('p',msg));
  const save=button(remove?'Remove':'Extend 1 year',async()=>{if(saving)return;saving=true;save.disabled=cancel.disabled=true;try{await commit(revision,c=>changeRows(c,[r],action),remove?'Selected exceptions removed.':'Review date extended.');d.close();if(remove)afterRemove();}catch(e){message.textContent=e.message;}finally{saving=false;save.disabled=cancel.disabled=false;}},false,'primary');
  const cancel=button('Cancel',()=>d.close()),message=el('p','','bad-text'),actions=el('div','','ask-actions');message.setAttribute('role','alert');actions.append(save,cancel);d.append(message,actions);d.addEventListener('cancel',e=>{if(saving)e.preventDefault();});d.onclose=()=>d.remove();document.body.append(d);d.showModal();
 }
 // Laid out like Settings, so a long list never becomes one endless page:
 // an overview with one equal card per host, a page per host with one box per kind of exception,
 // and compact rows (what, when, the suggestion with its reason, actions; the rest under Details).
 const KINDS=[['Needs review',r=>r.due||r.soon],['App profiles',r=>!!r.profile],['Own exceptions',r=>!r.profile&&!r.address&&!r.method],['Address settings',r=>!!r.address],['Extra methods',r=>!!r.method]];
 const why=r=>r.risk&&!r.method?'Review individually — broad: covers more than one address, so extend or remove it on its own.':r.suggestion==='Suggested: Extend'?'Suggested: Extend — still in use.':r.suggestion==='Suggested: Remove'?'Suggested: Remove — no stored request needed it.':r.suggestion==='No extension needed.'?'No extension needed — already valid for a year or more.':r.suggestion;
 function row(body,r){
  // Settings-like row: select | facts, suggestion with its reason, what each button does, links | buttons.
  const tr=body.insertRow(),cell=tr.insertCell(),wrap=el('div','','ex-row'),pick=el('div','','ex-select'),main=el('div','','ex-main');tr.dataset.key=r.key;
  if(canSelect(r)){const label=el('label',undefined,'review-select'),box=el('input');box.type='checkbox';box.setAttribute('aria-label','Select '+title(r));box.checked=selected.has(r.key);
   box.onchange=()=>{if(box.checked)selected.add(r.key);else selected.delete(r.key);selectionBar();};label.append(box,el('span',' Select','ex-select-word'));pick.append(label);}
  const reach=r.items.some(x=>x.rule_id&&!x.exact_host&&!x.source)?' · includes route aliases':'';
  main.append(el('strong',r.text,'ex-title'),el('p',`${r.review}${reach} · ${r.usage}${r.address&&r.last?' (address setting)':''}`,'ex-meta'));
  if(r.items[0]?.reason)main.append(el('p',r.items[0].reason,'muted ex-reason'));
  main.append(el('p',why(r),'ex-why'+(r.suggestion?.startsWith('Suggested: ')?' ex-suggested':'')),el('p',r.effect,'exception-effect'));
  if(r.extendEffect)main.append(el('p',r.extendEffect,'exception-effect'));
  const notes=[r.risk&&r.method?'Broad – extend or remove it on its own.':'',r.removalLoosens?'Removing makes this address less strict.':'',r.shared?'All parts at this address share one date.':''].filter(Boolean);
  if(notes.length)main.append(el('p',notes.join(' '),'ex-note'));
  if(r.profile){const d=el('details','','decision-disclosure ex-details');d.append(el('summary','Profile details'),details(r.items));main.append(d);}
  main.append(editor(r));
  const acts=el('div','','row-actions');acts.append(button('Remove exception',()=>review(r,'remove'),false,r.suggestion==='Suggested: Remove'?'primary':''));if(r.extendable)acts.append(button('Extend for 1 year',()=>review(r,'extend'),false,r.suggestion==='Suggested: Extend'?'primary':''));
  wrap.append(pick,main,acts);cell.append(wrap);
 }
 function box(heading,n){const b=el('section','','settings-box exception-box'),h=el('h3',heading,'exception-host');h.append(el('span',` · ${n}`,'muted'));const t=el('table','','ui compact unstackable table exception-group');b.append(h,t);out.append(b);return t.createTBody();}
 function hostCards(rows){
  const hosts=new Map();for(const r of rows){if(!hosts.has(r.host))hosts.set(r.host,[]);hosts.get(r.host).push(r);}
  const cards=[...hosts].sort(([a,x],[b,y])=>Number(y.some(r=>r.due||r.soon))-Number(x.some(r=>r.due||r.soon))||a.localeCompare(b)).map(([host,list])=>{
   const due=list.filter(r=>r.due||r.soon).length,b=el('button','','settings-item exception-host-card'),text=el('span','','settings-item-text');b.type='button';b.dataset.key=host;
   const kinds=KINDS.slice(1).map(([name,test])=>[name,list.filter(test).length]).filter(([,n])=>n).map(([name,n])=>`${n} ${n===1?name.toLowerCase().replace(/s$/,''):name.toLowerCase()}`);
   const status=el('span','','settings-item-status');if(due)status.append(el('span',`${due} need${due===1?'s':''} review`,'warn-text'),kinds.length?' · ':'');status.append(kinds.join(' · '));text.append(el('span',host,'settings-item-title'),status);
   b.append(text,el('span','›','settings-item-go'));b.onclick=()=>view(filter.value,host);return b;});
  hostsNav.replaceChildren(...cards);
 }
 function render(){const c=getConfig();if(!c)return;policy(forHost);const all=inventory(c,getActivity()||{},new Date(),routeFor),rows=all.filter(r=>!forHost||r.host===forHost);for(const opt of filter.options){const n=rows.filter(r=>matchesView(r,opt.value,search.value)).length;opt.textContent=`${opt.dataset.label} (${n})`;}
  if(selectionRevision!==c.revision){selected.clear();selectionRevision=c.revision;}
  const listing=!!(forHost||filter.value||search.value.trim());
  byId('exception-back').hidden=!forHost;byId('exception-page-title').textContent=forHost||'Exceptions';byId('exception-hint').hidden=!listing;hostsNav.hidden=listing;out.hidden=!listing;
  visible=listing?rows.filter(r=>matchesView(r,filter.value,search.value)).sort((a,b)=>a.host.localeCompare(b.host)||a.at-b.at||a.text.localeCompare(b.text)):[];
  for(const key of selected)if(!visible.some(r=>r.key===key&&canSelect(r)))selected.delete(key);
  out.replaceChildren();
  if(!listing){hostCards(all);if(!all.length)hostsNav.replaceChildren(el('p','No exceptions yet.'));selectionBar();return;}
  if(forHost){for(const [name,test] of KINDS){const list=visible.filter(r=>test(r)&&!KINDS.slice(0,KINDS.findIndex(k=>k[0]===name)).some(([,t])=>t(r)));if(!list.length)continue;const body=box(name,list.length);for(const r of list)row(body,r);}}
  else{let host=null,body;const counts=new Map();for(const r of visible)counts.set(r.host,(counts.get(r.host)||0)+1);for(const r of visible){if(r.host!==host){host=r.host;body=box(host,counts.get(host));}row(body,r);}}
  if(!visible.length)out.append(el('p','No matching exceptions.'));selectionBar();
 }
 for(const opt of filter.options)opt.dataset.label=opt.textContent;
 const reset=()=>{selected.clear();error.textContent='';render();};
 search.oninput=filter.onchange=reset;extendButton.onclick=()=>changeSelection('bulkExtend');removeButton.onclick=()=>changeSelection('remove');
 const view=(f='',host='')=>{filter.value=f;forHost=host;search.value='';reset();};
 byId('exception-back').onclick=e=>{e.preventDefault();view('');byId('exception-page-title').focus?.();};
 // After a save the exception must be in sight: its host page, unless a search or filter list is open.
 const reveal=host=>{if(forHost===host||(!forHost&&(filter.value||search.value.trim())))render();else view('',host);};
 return {render,view,reveal,host:()=>forHost};
}
