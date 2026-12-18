// Display helpers never alter the canonical body or fingerprint returned by the server.
export const prettyProposal = body => JSON.stringify(JSON.parse(body), null, 2);
export function proposalSummary(p) {
 const classes = {sqli:'SQL injection',xss:'Script injection',command:'Command injection',traversal:'File access',rfi:'Remote file',php:'PHP injection',protocol:'Request format'};
 return {service:p.service,method:p.method,path:p.path,field:p.argument || 'Whole request',rules:p.rules.map(id=>`${id} · ${classes[p.target_class] || 'Request check'}`).join(', ')};
}
export function pathParts(path, hidden) {
 return path.split('/').map((s,i)=>({index:i,text:hidden.has(i)?'* hidden':s,pressed:hidden.has(i),automatic:s==='*',label:`Hide part ${i} of the path`}));
}
export const communityDate = seconds => new Date(seconds*1000).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});
const shieldSent = e => e?.state==='sent'||!!(e?.fingerprint&&e.last_sent===e.fingerprint);
export const shieldLabel = e => shieldSent(e) ? (e.display_state==='In catalogue'?'In catalogue':'Sent') : e.excluded ? 'Local — you chose not to share' : e.display_state==='Stays local' ? `Local — ${e.reason||'not eligible for sharing'}` : e.display_state==='Not sent'&&e.failure ? e.failure : (e.display_state==='Shared tonight'?'Queued for tonight':e.display_state || 'Local') + (e.display_state==='Waiting'&&e.next>0?`, retries ${communityDate(e.next)}`:'');
export const shieldBadge = e => shieldSent(e)?(e.display_state==='In catalogue'?'In catalogue':'Shared ✓'):e?.excluded?'Local':e?.display_state==='In catalogue'?'In catalogue':e?.display_state==='Shared tonight'?'Queued for tonight':e?.display_state==='Later night'?'Later night':e?.display_state==='Paused'?'Paused':e?.display_state==='Waiting'?'Waiting':e?.display_state==='Not sent'?'Not sent':'Local';
// Receipt precedence is identical for badges, rows and both count views.
export const shieldTone = e => shieldSent(e)||e.display_state==='In catalogue' ? 'shared' : e.excluded ? 'local' : e.state==='failed'||e.failure ? 'attention' : ['Shared tonight','Later night','Waiting'].includes(e.display_state) ? 'tonight' : 'local';
const exactHosts = hosts => Object.entries(hosts||{}).filter(([name])=>name!=='/'&&!name.includes('*'));
const updateHosts = (hosts,p) => hosts.filter(([,h])=>(h.profiles||[]).some(x=>x.id===p.id&&x.version<p.version));
export function shieldCounts(s,hosts) {
 const counts={shared:0,tonight:0,local:0,updates:0};
 if(s.catalogue_ready){const saved=exactHosts(hosts);for(const p of s.offers||[])counts.updates+=updateHosts(saved,p).length;}
 for(const e of s.entries||[]){const tone=shieldTone(e);counts[tone==='shared'?'shared':tone==='tonight'?'tonight':'local']++;}
 return counts;
}
// One line per host for "Your apps": its app and what its own exceptions do.
// Only exceptions you add yourself are shared; profile exceptions come from the
// catalogue. Hosts without an app profile and without own exceptions are left out.
export function appStatus(config,entries,profileName=id=>id){
 const own=new Map((config?.exceptions||[]).filter(x=>!x.source?.startsWith('profile:')).map(x=>[x.id,x.host]));
 const hosts=new Map();
 for(const [name,h] of Object.entries(config?.hosts||{}))if((h.profiles||[]).length&&name!=='/'&&!name.includes('*'))hosts.set(name,[]);
 for(const e of entries||[]){const host=own.get(e.exception_id);if(!host)continue;if(!hosts.has(host))hosts.set(host,[]);hosts.get(host).push(e);}
 return [...hosts].sort((a,b)=>a[0].localeCompare(b[0])).map(([host,list])=>{
  const profiles=config?.hosts?.[host]?.profiles||[],app=profiles.length?profiles.map(p=>profileName(p.id)).join(', '):'No app profile';
  if(!list.length)return {host,app,tone:'none',text:'Ready to share · no own exceptions yet'};
  const n={shared:0,tonight:0,local:0};for(const e of list){const t=shieldTone(e);n[t==='shared'?'shared':t==='tonight'?'tonight':'local']++;}
  let text=[n.shared&&`${n.shared} shared`,n.tonight&&`${n.tonight} queued`,n.local&&`${n.local} ${n.local===1?'stays':'stay'} local`].filter(Boolean).join(' · ');
  if(!n.shared&&!n.tonight)text+=!profiles.length?' · choose an app profile':profiles.length>1?' · choose the app':'';
  return {host,app,tone:n.shared?'shared':n.tonight?'tonight':'local',text};
 });
}
export function overviewText(entries) {
 const pending=entries.filter(e=>shieldTone(e)==='tonight').sort((a,b)=>a.next-b.next);
 if(!pending.length){
  if(!entries.length)return 'Sharing exception patterns: on. Patterns appear here when you save an exception.';
  if(entries.every(e=>shieldSent(e)||e.excluded||e.display_state==='Stays local')){
   const shared=entries.filter(shieldSent).length,local=entries.length-shared;
   return 'Sharing exception patterns: on. '+[shared?`${shared} shared`:'',local?`${local} ${local===1?'stays':'stay'} local`:''].filter(Boolean).join(' · ')+'.';
  }
  return `Sharing exception patterns: on. Review ${entries.length} ${entries.length===1?'pattern':'patterns'} in Community.`;
 }
 const normalized=e=>e.schedule||'a later night (02:00–04:00)';
 const schedule=normalized(pending[0]),first=pending.filter(e=>normalized(e)===schedule).length;
 return `Sharing exception patterns: on · `+(pending.length>first?`${pending.length} patterns queued. `:'')+`${first} ${first===1?'pattern':'patterns'} ${schedule==='tonight (02:00–04:00)'?'queued for tonight':`queued for ${schedule}`}.`+(pending.length>first?` ${pending.length-first} more to follow on later nights.`:'');
}

// Community controls do not save WAF policy. Automatic sharing is driven by
// the server, not browser navigation or an open tab.
export function initCommunity({api, getConfig, reviewProfile, invalidateReviews, removeExceptions, profileName=id=>id, isBundled=()=>false}) {
 const $=id=>document.getElementById(id);
 const node=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;};
 const icon=name=>{const svg=document.createElementNS('http://www.w3.org/2000/svg','svg'),use=document.createElementNS(svg.namespaceURI,'use');svg.classList.add('shield-icon');svg.setAttribute('aria-hidden','true');use.setAttribute('href',`shield-icons.svg#${name}`);svg.append(use);return svg;};
 const empty=(tag,text,name)=>{const box=node(tag,undefined,'shield-empty');box.append(icon(name),node('span',text));return box;};
 const metrics=[['shared','Shared','check','Sent to the community'],['tonight','Queued','clock','Shared at night'],['local','Stays local','local','Not shared'],['updates','Community updates','updates','']];
 let state=null,working=false,refreshing=null,refreshAgain=false,generation=0,overviewAllowed=false;
 function presence(s){
  const available=!!(s.configured&&s.broker_url),on=available&&!!s.enabled,paused=on&&!!s.error,active=on&&!paused,counts=shieldCounts(s,getConfig()?.hosts),label=paused?'Paused':active?'Active':'Off';
  $('community-share-card').classList.toggle('is-active',active);
  for(const id of ['community-active-state','community-overview-state']){const chip=$(id);if(chip){chip.hidden=!available||id==='community-active-state';chip.textContent=label;chip.classList.toggle('is-active',active);chip.classList.toggle('is-paused',paused);}}
  const pill=$('community-header-pill');if(pill){pill.hidden=!available;pill.classList.toggle('is-active',active);pill.classList.toggle('is-paused',paused);$('community-header-label').textContent='Community Shield · '+label;const dot=pill.querySelector('.shield-live-dot');dot.hidden=!on;dot.classList.toggle('is-paused',paused);$('community-brand-plus').hidden=!active;$('brand-title').setAttribute('aria-label',active?'Zoraxy WAF plus Community Shield':'Zoraxy WAF');}
  $('community-switch-state').textContent=on?'On':'Off';
  const dot=document.querySelector('[data-tab="community"] .shield-dot');if(dot){dot.hidden=!on;dot.classList.toggle('is-paused',paused);}
  const status=document.querySelector('#settings-menu [data-status="community"]');if(status)status.textContent=available?[label,counts.updates?`${counts.updates} update${counts.updates===1?'':'s'}`:''].filter(Boolean).join(' · '):'Not available';
  const tile=$('community-overview-tile');if(tile)tile.hidden=!available;
  const stats=$('community-stats'),compact=$('community-overview-counts');stats.replaceChildren();if(compact)compact.replaceChildren();
  for(const [key,label,symbol,hint] of metrics){
   const stat=node('div',undefined,'card shield-stat'),badge=node('span',undefined,'shield-stat-icon');badge.append(icon(symbol));stat.dataset.count=key;stat.append(node('strong',String(counts[key])),badge,node('span',label,'shield-stat-label'),node('small',key==='updates'?(counts.updates>0?'Ready to apply':'None right now'):hint));stats.append(stat);
   if(compact){const value=node('span');value.append(node('b',String(counts[key])),node('span',label));compact.append(value);}
  }
 }
 const openCommunity=()=>{document.querySelector('[data-tab="community"]').click();$('community-share-card').scrollIntoView({block:'start'});};
 for(const id of ['community-header-pill','community-overview-open'])$(id)?.addEventListener('click',openCommunity);
 $('community-info').addEventListener('click',()=>{const panel=$('community-privacy');panel.hidden=!panel.hidden;$('community-info').setAttribute('aria-expanded',String(!panel.hidden));});
 const post=async(path,body)=>{generation++;try{return await api(path,{method:'POST',body:JSON.stringify(body)});}finally{generation++;}};
 const message=(text,error=false)=>{$('community-message').textContent=text;$('community-message').setAttribute('role',error?'alert':'status');};
 const button=(text,fn)=>{const b=node('button',text,'ui button');b.type='button';b.disabled=working;b.addEventListener('click',()=>act(fn));return b;};
 const choose=async(e,choice)=>render(await post('api/community/item',{exception_id:e.exception_id,choice}));
 const item=id=>state?.entries?.find(e=>e.exception_id===id);
 function controls(){for(const el of document.querySelectorAll('#community button, #community select, #community-switch'))el.disabled=working||!state;for(const card of $('community-updates').children){const select=card.querySelector('select'),b=card.querySelector('button');if(select&&b)b.disabled=working||!select.value;}$('community-check').disabled=working||!state?.configured||!state?.catalogue_url;$('community-switch').disabled=working||!state?.configured||!state?.broker_url;$('community-info').disabled=working;$('community-refresh').disabled=working;}
 function overview(){
  if(!overviewAllowed)return;
  let box=$('community-overview-notice');
  if(!box){box=node('div',undefined,'community-overview-notice');box.id='community-overview-notice';($('community-overview-tile')||$('overview')).append(box);}
  box.replaceChildren();box.hidden=!(state?.configured&&state?.broker_url&&state?.enabled&&!state?.error&&state?.shield_notice&&(state.entries||[]).some(e=>shieldTone(e)==='tonight'));
  if(box.hidden)return;
  const line=node('p',undefined,'shield-tonight-line');line.append(icon('clock'),node('span',overviewText(state.entries||[])));box.append(line);
  const actions=node('div',undefined,'shield-overview-actions');box.append(actions);
  const review=button('View',async()=>{document.querySelector('[data-tab="community"]').click();await refresh();$('community-shared-card').scrollIntoView({block:'start'});});actions.append(review);
  actions.append(button("Turn sharing off",async()=>render(await post('api/community/consent',{enabled:false,broker_url:state?.broker_url}))));
 }
 function groupLabel(ids){const labels=[...new Set(ids.map(id=>shieldBadge(item(id))))];return 'Community: '+(labels.length===1?labels[0]:`Mixed (${ids.length})`);}
 function badges(){for(const b of document.querySelectorAll('[data-shield-exception]')){b.textContent=groupLabel(JSON.parse(b.dataset.shieldIds));b.disabled=working||!state;}}
 async function parts(e,box){
  try{
   const preview=await api('api/community/preview?'+new URLSearchParams({exception_id:e.exception_id,service:e.proposal.service,hide:'[]'}));
   if(!box.isConnected)return;
   const hidden=new Set(e.choice?.hide||[]),path=JSON.parse(preview.body).path;
   box.replaceChildren(node('p','Tap a path part to hide it as *. Tap again to show it.'));
   const group=node('div',undefined,'community-segments');group.setAttribute('role','group');group.setAttribute('aria-label','Path parts');box.append(group);
   for(const part of pathParts(path,hidden)){
    if(part.index)group.append(document.createTextNode('/'));if(!part.text)continue;
    if(part.automatic){group.append(node('span','* hidden automatically','community-auto'));continue;}
    const b=button(part.text,async()=>{if(hidden.has(part.index))hidden.delete(part.index);else hidden.add(part.index);await choose(e,{...e.choice,hide:[...hidden]});});
    b.className='community-part';b.setAttribute('aria-label',part.label);b.setAttribute('aria-pressed',String(part.pressed));group.append(b);
   }
  }catch(err){box.textContent=err.message;}
 }
 function renderApps(s){
  const card=$('community-apps-card');if(!card)return;
  const on=!!(s.configured&&s.broker_url&&s.enabled),list=$('community-apps');card.hidden=!on;list.replaceChildren();if(!on)return;
  for(const r of appStatus(getConfig(),s.entries,profileName)){
   const li=node('li',undefined,'community-app'),who=node('span',undefined,'community-app-name'),badge=node('span',undefined,'community-badge '+r.tone);
   who.append(node('strong',r.host),node('span',r.app,'muted'));badge.append(icon({shared:'check',tonight:'clock',local:'local',none:'info'}[r.tone]),node('span',r.text));li.append(who,badge);list.append(li);
  }
  if(!list.children.length)list.append(empty('li','No host has an app profile yet.','patterns'));
 }
 function renderEntries(){
  const list=$('community-queue'),opened=new Set([...list.querySelectorAll('li > details[open]')].map(d=>d.parentElement.dataset.exception));list.replaceChildren();
  for(const e of state.entries||[]){
   const row=node('li');row.dataset.exception=e.exception_id;
   const head=node('div',undefined,'shield-pattern-head'),main=node('div',undefined,'shield-pattern-main'),tone=shieldTone(e),label=node('span',undefined,'community-badge '+tone);label.append(icon({shared:'check',tonight:'clock',local:'local',attention:'warning'}[tone]),node('span',shieldLabel(e)));main.append(label);head.append(main);row.append(head);
   const p=e.proposal,hasBody=!!e.body;
   const local=(getConfig()?.exceptions||[]).find(ex=>ex.id===e.exception_id);
   const summaryLine=node('div',undefined,'shield-pattern-summary');
   const s=hasBody?proposalSummary(p):local?{service:e.choice?.service||'Local app',method:local.method||'Any method',path:local.path||'/',field:local.argument||'Whole request',rules:local.rule_id+' · Request check'}:null;
   if(s){summaryLine.append(node('span',s.service,'shield-app-chip'),node('span',s.method,'shield-method'),node('code',s.path,'shield-path'),node('code',s.field,'shield-field'),node('span',s.rules,'shield-rule-chip'));}
   else summaryLine.append(node('span','Local exception'));
   main.append(summaryLine);const actions=node('div',undefined,'shield-pattern-actions');head.append(actions);
   if(!shieldSent(e)&&(!e.excluded||(hasBody&&(!e.reason||e.reason==='you chose not to share')&&e.state!=='failed'&&!e.failure))){const localOnly=e.state==='local'||e.display_state==='Stays local'||!!e.reason;const share=button(e.excluded?'Share':localOnly?'Never share':"Don't share",()=>choose(e,{...e.choice,excluded:!e.excluded}));share.dataset.communityAction='share';share.classList.add(e.excluded?'shield-primary-ghost':'shield-ghost-danger');actions.append(share);}
   if(e.state==='failed'&&!e.excluded){const retry=button('Try again',()=>choose(e,{...e.choice,retry:true}));retry.dataset.communityAction='retry';actions.append(retry);}
   const detail=node('details'),summary=node('summary','Details');detail.append(summary);detail.open=opened.has(e.exception_id);row.append(detail);
   // Exclusion masks the server's reason. A missing body is never shareable;
   // recover the existing app picker only if no app is selected or applied.
   const profiles=getConfig()?.hosts?.[local?.host]?.profiles||[];
   const needsApp=['App not recognised','Choose which app this pattern belongs to (optional)'].includes(e.reason)||(e.excluded&&!hasBody&&e.reason==='you chose not to share'&&!e.choice?.service&&profiles.length!==1);
   if(needsApp&&e.services?.length){
    const label=node('label','App (optional — without it this pattern stays local)'),select=node('select');select.dataset.communityAction='app';select.setAttribute('aria-label','App (optional — without it this pattern stays local)');select.add(new Option('Choose an app',''));
    for(const id of e.services||[])select.add(new Option(id,id));select.value=e.choice?.service||'';
    select.addEventListener('change',()=>act(()=>choose(e,{...e.choice,service:select.value})));label.append(select);detail.append(label);
   }
   if(hasBody){
    const s=proposalSummary(p),dl=node('dl',undefined,'community-summary');
    for(const [key,value] of Object.entries(s)){dl.append(node('dt',key[0].toUpperCase()+key.slice(1)),node('dd',value));}detail.append(dl);
    if(p.protocol==='empty-body')detail.append(node('p','Only requests without a body.'));
    if(p.protocol==='body-form')detail.append(node('p','Any content-type label is accepted. The content itself is still checked as JSON or form data; anything else stays blocked.'));
    const exact=node('details');exact.append(node('summary','Show exact text'),node('pre',prettyProposal(e.body),'community-exact'));detail.append(exact);
    if(shieldSent(e))detail.append(node('p','Sent patterns cannot be retracted here. Before approval, the maintainer can reject a pattern and close and empty its issue.'));
    else{const path=node('div');detail.append(path);let loaded=false;const load=()=>{if(detail.open&&!loaded){loaded=true;void parts(e,path);}};detail.addEventListener('toggle',load);if(detail.open)queueMicrotask(load);}
   }
   list.append(row);
  }
  if(!state.entries?.length)list.append(empty('li','Patterns appear here when you save an exception.','patterns'));
  controls();
 }
 function render(s){
  invalidateReviews(s.catalogue_ready?s.catalogue_token:'');state=s;
  const available=!!(s.configured&&s.broker_url);
  $('community-switch-field').hidden=!available;$('community-switch-field').closest('.shield-switch-wrap').hidden=!available;$('community-default').hidden=!available;$('community-unavailable').hidden=available;$('community-switch').checked=available&&!!s.enabled;
  $('community-unavailable').textContent=s.error||'Community Shield is not configured.';
  const fault=$('community-sharing-error');fault.textContent=available&&s.enabled?(s.error||''):'';fault.hidden=!fault.textContent;
  presence(s);
  $('community-provider').textContent=s.broker_url?`Destination: ${s.broker_url}`:'';
  $('community-example').textContent=s.example?prettyProposal(s.example):'';
  $('community-status').textContent=available?(s.error||''):'';
  renderApps(s);renderEntries();overview();badges();
  $('community-catalogue-status').textContent=s.catalogue_ready?`Verified catalogue v${s.catalogue_version}. Checked ${communityDate(s.verified_at)}.`:'';
  renderWithdrawn(s);
  renderOffers(s);
  $('community-check').disabled=working||!s.configured||!s.catalogue_url;
 }
 function renderOffers(s){
  const updates=$('community-updates');updates.replaceChildren();
  // Signed, but refused by this plugin's own attack test: shown, never offered.
  for(const r of s.catalogue_ready?(s.refused||[]):[]){const row=node('p',undefined,'shield-refused');row.append(icon('info'),node('span',`${r.name} v${r.version}: ${r.reason}`));updates.append(row);}
  // What this plugin can apply (a bundled app: its profile plus the reviewed additions).
  const offers=s.catalogue_ready?(s.offers||[]):[];
  if(!offers.length&&!(s.catalogue_ready&&s.refused?.length))updates.append(empty('div','No verified updates right now.','updates'));
  if(s.catalogue_ready){const offered=new Set(offers.map(p=>p.id));for(const [name,h] of Object.entries(getConfig()?.hosts||{}))for(const p of h.profiles||[])if(!offered.has(p.id)&&!isBundled(p.id))updates.append(node('p',`${name}: the ${p.id} profile is not offered in this catalogue. Your policy is unchanged. Keep it, or review removal in Hosts.`));}
  const hosts=exactHosts(getConfig()?.hosts);
  for(const p of offers){
   const box=node('div',undefined,'card');box.dataset.offer=p.id;
   // Hosts with an older version: the update is also a task in To do.
   for(const [name] of updateHosts(hosts,p)){const row=node('div',undefined,'shield-offer');row.append(node('span',`${p.name} update for ${name}`),button('Review update',()=>reviewProfile(name,p.id,s.catalogue_token)));box.append(row);}
   const others=hosts.filter(([,h])=>!(h.profiles||[]).some(x=>x.id===p.id));
   if(others.length){const label=node('label',`${p.name} profile for another host `),host=node('select');host.setAttribute('aria-label',`${p.name} profile host`);host.add(new Option('Choose an exact saved host',''));for(const [name] of others)host.add(new Option(name,name));
    const b=button('Preview for this host',()=>reviewProfile(host.value,p.id,s.catalogue_token));b.disabled=true;host.addEventListener('change',()=>{b.disabled=!host.value;});label.append(host);box.append(label,b);}
   updates.append(box);
  }
 }
 // A withdrawn line is a line of an app profile that turned out to be wrong.
 // Nothing is removed on its own: the admin removes it here with one click.
 function renderWithdrawn(s){
  const box=$('community-withdrawn'),list=$('community-withdrawn-list'),hits=s.catalogue_ready?(s.withdrawn_hits||[]):[];
  box.hidden=!hits.length;list.replaceChildren();
  for(const h of hits){
   const l=h.line,row=node('li',undefined,'shield-withdrawn-row'),text=node('div');
   text.append(node('strong',`${h.host} · ${profileName(l.service)}`),node('span',`${l.method} ${l.path} ${l.argument||'whole request'}\u00a0· rule${l.rules.length===1?'':'s'}\u00a0${l.rules.join(', ')}`,'shield-withdrawn-scope'),node('span',l.reason,'shield-withdrawn-reason'));
   const remove=button(`Remove from ${h.host}`,async()=>{await removeExceptions(h.exception_ids,`Removed the withdrawn ${profileName(l.service)} line from ${h.host}.`);await refresh(true);});remove.classList.add('primary');
   row.append(text,remove);
   list.append(row);
  }
 }
 async function refresh(fresh=false){
  if(refreshing){if(fresh)refreshAgain=true;return refreshing;}
  refreshing=(async()=>{do{refreshAgain=false;const version=generation;try{const s=await api('api/community');if(version===generation&&!refreshAgain)render(s);}catch(e){if(!refreshAgain&&version===generation){if(e.status===404){render({configured:false,enabled:false,entries:[],profiles:[],error:'Not available in this build'});}else throw e;}}}while(refreshAgain);})();
  try{await refreshing;}finally{refreshing=null;}
 }
 async function act(fn){
  if(working)return;
  const focused=document.activeElement,sourceRow=focused?.closest('#community-queue > li'),rowID=sourceRow?.dataset.exception,key=focused?.dataset.communityAction;
  working=true;controls();message('');
  try{await fn();}catch(e){message(e.message,true);}finally{
   working=false;controls();badges();overview();
   // Do not steal focus if the user moved elsewhere during the request.
   if(rowID&&(document.activeElement===document.body||document.activeElement===focused)){
    const row=[...$('community-queue').children].find(e=>e.dataset.exception===rowID);
    const action=key&&[...(row?.querySelectorAll('[data-community-action]')||[])].find(e=>e.dataset.communityAction===key&&!e.disabled);
    (action||row?.querySelector('details > summary'))?.focus({preventScroll:true});
   }
  }
 }
 $('community-switch').addEventListener('change',()=>act(async()=>{try{render(await post('api/community/consent',{enabled:$('community-switch').checked,broker_url:state?.broker_url}));}catch(e){$('community-switch').checked=!!state?.enabled;throw e;}}));
 $('community-refresh').addEventListener('click',()=>act(()=>refresh(true)));
 $('community-check').addEventListener('click',()=>act(async()=>{let failure='';try{await post('api/community/refresh',{});}catch(e){failure=e.message;}await refresh(true);if(failure)$('community-status').textContent='Catalogue check failed: '+failure;}));
 document.querySelectorAll('[data-tab]').forEach(b=>b.addEventListener('click',()=>{if(b.dataset.tab==='community')void act(refresh);}));
 async function showItems(ids){await refresh();const rows=[...$('community-queue').children].filter(n=>ids.includes(n.dataset.exception));for(const row of rows)row.querySelector('details').open=true;if(rows.length)rows[0].scrollIntoView({block:'center'});else message('Profile exceptions already come from the catalogue.');}
 presence({});controls();
 return {
  refresh,
  // The saved host config changed, not the verified catalogue.
  renderProfileUpdates(){if(state){presence(state);renderOffers(state);}},
  async saved(ids=[]){generation++;try{await refresh(true);const entries=ids.map(item);if(!state?.configured)return 'Sharing is not configured; these patterns stay local.';if(!state.enabled)return 'Sharing is off; nothing is sent while it stays off.';if(entries.length&&entries.every(e=>e?.display_state==='Shared tonight'))return 'Queued for tonight.';if(entries.length&&entries.every(e=>['Shared tonight','Later night'].includes(e?.display_state)))return 'Queued for a later night, at least 12 hours after saving.';return 'Check the sharing status in Community Shield.';}catch(e){message(e.message,true);return 'Sharing status could not be loaded; check Community Shield.';}},
  overview(allowed=true){overviewAllowed=allowed;if(!allowed){const box=$('community-overview-notice');if(box)box.hidden=true;}void refresh().catch(()=>{});},
  badge(ids){ids=Array.isArray(ids)?ids:[ids];const b=button(groupLabel(ids),async()=>{document.querySelector('[data-tab="community"]').click();await showItems(ids);});b.className='community-status-pill';b.dataset.shieldException=ids[0];b.dataset.shieldIds=JSON.stringify(ids);b.disabled=working||!state;return b;},
  share(id){return act(()=>showItems([id]));}
 };
}
