import {suggest} from './suggest.js';
import {checkName,fieldWords} from './check-words.js';
import {FAMILY_HELP,SPECIFIC_HELP} from './rule-help.js';
import {broadScope,broadWhy,date,mixedAttack,strongAttack,protocolFor,PROTOCOL_WORDS,wrapPath} from './learning-scope.js';
import {requests} from './allow-request.js';
import {beyond,canWiden,duplicates,fieldParts,fieldSentence,isScoring,joinField,joinPath,pathParts,pathProblem,pathWords,ruleName,scopeLines,validPath} from './exception-scope.js';

// Adding an exception is a page of its own: first the blocked request, then
// what is allowed for it. Editing one, its review date, and the exceptions for
// a decision use the second page alone.
const PAGE=30,DAY=864e5,LIMITS=[200004,200005];
const upper=t=>t&&t[0].toUpperCase()+t.slice(1);
const when=t=>new Date(t).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});
const local=t=>{const d=new Date(t);return new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16);};
const outcome=r=>r.action==='blocked'?'Blocked':r.mode==='learn'?'Not blocked (learning)':r.mode==='report'?'Not blocked (report only)':'Not blocked';
const origin=r=>r.local===r.count?'From your network (confirmed)':r.unconfirmed?'Source not confirmed':r.local?'Partly from your network':'From the internet';
const families=checks=>[...new Set(checks.map(c=>checkName(c.rule_id)))].join(', ');

export function initExceptionWizard({api,el,button,ask,notice,tab,getConfig,getHosts,getFacts,strictness,fieldLimit,badge,help,newID,commit,commitDates,refreshConfig}){
 const $=id=>document.getElementById(id),val=id=>$(id).value.trim(),section=$('exception-wizard'),form=$('exception-form'),save=form.querySelector('[type=submit]');
 const back=$('wizard-back'),title=$('exception-title'),step=$('wizard-step'),pick=$('wizard-pick'),editor=$('exception-editor');
 let home=null,d=null,baseline='',seen=null,seenAt=0,seenHost='',loading=false,failed='',loads=0,shown=PAGE,check=0,timer=0,writing=false;

 // ---- shared ----
 const facts=()=>getFacts()||{},nameOf=id=>ruleName(facts()[id]?.msg);
 const named=id=>`${id}${nameOf(id)?` · ${nameOf(id)}`:''}`;
 const known=()=>getHosts()?.hosts||[];
 // The route of a host and how many names it has; '' when nothing says it has more than one.
 function routeOf(host){
  const own=known().find(h=>h.host===host),route=own?.route||(known().some(h=>h.route===host)?host:'')||(seen?.requests||[]).find(r=>r.host===host&&r.route_id)?.route_id||'';
  return {route,names:route?known().filter(h=>(h.route||h.host)===route).length:0};
 }
 function heading(text,label,go,stepText=''){
  title.textContent=text;back.replaceChildren(el('span','‹','page-back-icon'),' '+label);back.onclick=e=>{e.preventDefault();Promise.resolve().then(go).catch(x=>notice(x.message,true));};
  step.textContent=stepText;step.hidden=!stepText;
 }
 function show(which){pick.hidden=which!=='pick';editor.hidden=which!=='edit';tab('exception-wizard');title.focus({preventScroll:true});scrollTo({top:0});}
 const values=()=>JSON.stringify([...form.querySelectorAll('input,select')].map(n=>n.type==='checkbox'?n.checked:n.value));
 const dirty=()=>!!d&&values()!==baseline;
 function close(){check++;clearTimeout(timer);compared='';d=null;baseline='';editor.hidden=pick.hidden=true;form.reset();form.querySelector('.inline-notice')?.remove();}
 const plain=m=>/field placeholder scope/.test(m)?'This field cannot be widened like that. Use the recorded field name, or enter it by hand without *.':m;
 // true when the page may be left; entries are never dropped without a question.
 async function leave(){
  if(section.hidden)return true;if(writing)return false;
  if(dirty()&&!await ask(d.dates?'Discard the new review date? It is not saved.':'Discard this exception? Your entries are not saved.','Discard',true))return false;
  close();return true;
 }
 async function goHome(){if(await leave())home.go();}

 // ---- step 1: the blocked request ----
 async function load(host=''){
  const id=++loads;loading=true;failed='';renderPick();
  try{const a=await api('api/exceptions/seen'+(host?`?host=${encodeURIComponent(host)}`:''));if(id!==loads)return;seen=a;seenHost=host;seenAt=Date.now();const chosen=$('wizard-host').value;if(a.truncated&&!host&&chosen)return load(chosen);}
  catch(e){if(id===loads)failed=e.message;}
  finally{if(id===loads){loading=false;renderPick();if(d){fields.forEach(f=>f.refresh());update();}}}
 }
 const fresh=()=>seen&&Date.now()-seenAt<30000;
 const hiddenByDefault=r=>r.tests===r.count||!r.open;
 function requestRow(r){
  const b=el('button','','settings-item wizard-request'),text=el('span','','settings-item-text'),line=(t,cls='settings-item-status')=>{const n=el('span',t,cls);text.append(n);return n;};b.type='button';b.dataset.key=`${r.host} ${r.method} ${r.path}`;
  wrapPath(line(`${r.method} ${r.path}`,'settings-item-title'));line(r.host);
  if(r.checks.length===1){line(named(r.checks[0].rule_id),'wizard-check');line(r.checks[0].argument||'Whole request',r.checks[0].argument?'wizard-check mono':'wizard-check');}
  else{const n=new Set(r.checks.map(c=>c.argument||'')).size,all=r.checks.length+(r.more_checks||0);line(`${all} checks in ${n} field${n===1?'':'s'} · ${families(r.checks)}`,'wizard-check');}
  line(`${outcome(r)} · ${requests(r.count)} · ${when(r.last)} · ${origin(r)}`);
  const tags=[r.tests===r.count&&'Security test or scan',!r.open&&'Already allowed'].filter(Boolean);if(tags.length)line(tags.join(' · '),'wizard-tag');
  b.append(text,el('span','›','settings-item-go'));b.onclick=()=>choose(r).catch(e=>notice(e.message,true));return b;
 }
 function renderPick(){
  const list=$('wizard-requests'),state=$('wizard-state'),host=$('wizard-host').value,words=val('wizard-search').toLowerCase().split(/\s+/).filter(Boolean),more=$('wizard-more'),retry=$('wizard-retry');
  retry.textContent=failed?'Try again':'Refresh list';retry.disabled=loading;more.hidden=true;$('wizard-all-row').hidden=true;
  if(!seen||failed){list.replaceChildren();state.textContent=loading?'Loading requests.':failed?`The requests could not be loaded: ${failed.replace(/\.$/,'')}. You can still enter the rule and address by hand.`:'';return;}
  const hosts=seen.hosts.some(h=>h.host===host)||!host?seen.hosts:[{host,requests:0},...seen.hosts];
  $('wizard-host').replaceChildren(new Option('All hosts',''),...hosts.map(h=>new Option(`${h.host} (${h.requests})`,h.host)));$('wizard-host').value=host;
  const text=r=>`${r.method} ${r.path} ${r.host} ${r.checks.map(c=>`${c.rule_id} ${nameOf(c.rule_id)} ${checkName(c.rule_id)} ${c.argument||''}`).join(' ')}`.toLowerCase();
  const matching=seen.requests.filter(r=>(!host||r.host===host)&&(!words.length||(t=>words.every(w=>t.includes(w)))(text(r)))),quiet=matching.filter(hiddenByDefault).length,all=$('wizard-all').checked;
  const rows=all?matching:matching.filter(r=>!hiddenByDefault(r));
  $('wizard-all-row').hidden=!quiet&&!all;$('wizard-all-text').textContent=`Also show scanners, security tests and requests that are already allowed (${quiet})`;
  list.replaceChildren(...rows.slice(0,shown).map(requestRow));more.hidden=rows.length<=shown;more.textContent=`Show ${Math.min(PAGE,rows.length-shown)} more`;
  const by=' Enter the rule and address by hand.';
  state.textContent=loading?'Loading requests.':rows.length?`${rows.length===1?'1 request':`${rows.length} requests`}, newest first${seen.since?` · stored events since ${date(seen.since)}`:''}${seen.truncated?`. Only the newest ${seen.requests.length} of ${seen.total} are shown${seenHost?'':'; choose a host to see more of its requests'}.`:''}`
   :!seen.hosts.length?'No flagged requests are stored.'+by:words.length?'No request matches. Clear the search, or enter the rule and address by hand.':quiet?'Only scanners, security tests or requests that are already allowed are stored here.':host?`No flagged requests are stored for ${host}. Choose All hosts, or enter the rule and address by hand.`:'No flagged requests are stored.'+by;
 }
 function start({host='',from}){
  close();home=from;shown=PAGE;$('wizard-search').value='';$('wizard-all').checked=false;$('wizard-host').replaceChildren(new Option('All hosts',''),...(host?[new Option(host,host)]:[]));$('wizard-host').value=host;
  openPick();if(!fresh()||seenHost||host&&seen.truncated)load(seen?.truncated?host:'');else renderPick();
 }
 function openPick(){heading('Add exception',home.label,goHome,'Step 1 of 2 · Choose the request');show('pick');}
 async function choose(r){
  if(d&&(d.request?.host===r?.host&&d.request?.method===r?.method&&d.request?.path===r?.path)){openEdit();return;} // back to the same request: the entries are still there
  if(dirty()&&!await ask('Replace your entries? What you entered for the other request is not saved.','Replace',true))return;
  const one=r?.checks.length===1&&r.checks[0];
  fill({request:r,step:true,checks:r&&!one?r.checks.map(c=>({...c,argument:c.argument||''})):[],picked:new Set()},r?{rule_id:one?.rule_id,host:r.host,method:r.method,path:r.path,argument:one?.argument||'',exact_host:true}:{host:$('wizard-host').value,exact_host:true});
 }
 $('exception-manual').onclick=()=>choose(null).catch(e=>notice(e.message,true));
 for(const id of ['wizard-search','wizard-all'])$(id).addEventListener('input',()=>{shown=PAGE;renderPick();});
 $('wizard-host').addEventListener('change',()=>{shown=PAGE;const h=$('wizard-host').value;if(seen?.truncated||seenHost)load(h);else renderPick();});
 $('wizard-more').onclick=()=>{const at=shown;shown+=PAGE;renderPick();$('wizard-requests').children[at]?.focus();};
 $('wizard-retry').onclick=()=>load(seen?.truncated||seenHost?$('wizard-host').value:'');

 // ---- step 2: what is allowed ----
 // state: {request|null, step, checks[], picked:Set, previous, finding, evidence}, or {dates} for the review date alone
 const parts=dates=>{for(const id of ['exception-where','exception-which','exception-reason-field'])$(id).hidden=dates;$('exception-long').textContent=dates?'How long':'How long and why';};
 function fill(state,ex){
  d={checks:[],picked:new Set(),names:{},...state};d.origin??=d.request;
  const previous=d.previous,many=d.checks.length>0;parts(false);form.reset();form.querySelector('.inline-notice')?.remove();
  for(const [id,v] of Object.entries({rule:ex.rule_id,host:ex.host,method:ex.method,path:ex.path,argument:ex.argument,reason:previous?ex.reason:''}))$('exception-'+id).value=v||'';
  $('exception-reach').value=ex.exact_host?'host':'route';$('exception-protocol').value=previous&&!previous.protocol?'off':'safe';
  $('exception-never').checked=!!ex.no_expiry;$('exception-expiry').value=local(ex.expires_at||Date.now()+365*DAY);
  $('exception-rules').hidden=!many;$('exception-rule-field').hidden=many;renderChecks();
  $('exception-community').replaceChildren(...(previous?[badge([previous.id])]:[]));
  const r=d.request,ev=d.evidence||(r?`From the ${r.action==='blocked'?'blocked':'recorded'} request: ${r.method} ${r.path} · ${requests(r.count)} · last ${when(r.last)} · ${origin(r)}`:d.step?'Entered by hand. No recorded request stands behind it.':'');$('exception-evidence').textContent=ev;$('exception-evidence').hidden=!ev;
  const h=d.finding?help(ex,d.checks.length?d.checks:[{rule_id:ex.rule_id,argument:ex.argument}],d.finding):null;d.primary=!!h?.primary;$('exception-rule-help').replaceChildren(...(h?[h.node]:[]));$('exception-rule-help').hidden=!h;
  d.title=previous?`Edit exception for rule ${ex.rule_id}`:d.finding?many?'New exceptions for this decision':'New exception for this decision':'New exception';
  update();baseline=values();openEdit();if(!fresh()&&!loading)load();
 }
 function openEdit(){heading(d.title,d.step?'Requests':home.label,d.step?()=>{openPick();renderPick();}:goHome,d.step?'Step 2 of 2 · Set what is allowed':'');show('edit');}
 // Several checks flagged the request: one box per field, single rules below it. A loosening choice starts empty.
 function renderChecks(){
  const box=$('exception-rule-list'),groups=new Map();d.checks.forEach((c,i)=>groups.set(c.argument,[...(groups.get(c.argument)||[]),i]));
  box.replaceChildren(...[...groups].map(([field,list])=>{
   const group=el('div','','rule-group'),tick=(text,on,small)=>{const l=el('label','','rule-check'),c=el('input');c.type='checkbox';c.checked=on;l.append(c,el('span',text));if(small)l.lastChild.append(el('small',small,'muted'));return [l,c];};
   const single=list.length===1&&named(d.checks[list[0]].rule_id),[head,all]=tick(upper(fieldWords(field)),list.every(i=>d.picked.has(i)),single||`${list.length} checks · ${families(list.map(i=>d.checks[i]))}`);
   if(field)head.lastChild.append(el('small',field,'muted mono'));group.append(head);
   if(single){all.value=String(list[0]);all.onchange=()=>{all.checked?d.picked.add(list[0]):d.picked.delete(list[0]);changedChecks();};return group;}
   const more=el('details','','decision-disclosure');more.append(el('summary',`Single rules (${list.length})`));
   const boxes=list.map(i=>{const [l,c]=tick(named(d.checks[i].rule_id),d.picked.has(i));c.value=String(i);c.onchange=()=>{c.checked?d.picked.add(i):d.picked.delete(i);sync();changedChecks();};more.append(l);return c;});
   const sync=()=>{const n=boxes.filter(c=>c.checked).length;all.checked=n===boxes.length;all.indeterminate=n>0&&n<boxes.length;};
   all.onchange=()=>{boxes.forEach((c,j)=>{c.checked=all.checked;all.checked?d.picked.add(list[j]):d.picked.delete(list[j]);});all.indeterminate=false;changedChecks();};sync();group.append(more);return group;
  }));
 }
 // The review date of a line in the list, for all its rules together.
 function dates(line,from){
  home=from;d={dates:line,checks:[],picked:new Set(),names:{},title:`Review date of ${line.what}`};parts(true);form.reset();form.querySelector('.inline-notice')?.remove();
  $('exception-never').checked=false;$('exception-expiry').value=local(Math.max(Date.now()+365*DAY,latest(line.items))); // one year from today, like a new exception, but never earlier than now set
  $('exception-evidence').textContent=line.about;$('exception-evidence').hidden=false;$('exception-community').replaceChildren();for(const id of ['exception-rule-help','exception-stored','exception-twin'])$(id).hidden=true;$('exception-notes').textContent='';compared='';
  update();baseline=values();openEdit();
 }
 const latest=items=>Math.max(...items.map(e=>Date.parse(e.expires_at)||0));
 function updateDates(){
  const {items,what,suggested}=d.dates,c=getConfig(),never=$('exception-never').checked,exp=new Date($('exception-expiry').value),one=items.length===1,stopped=c.expired_exceptions!=='keep'&&items.some(e=>!e.no_expiry&&Date.parse(e.expires_at)<=Date.now()),ok=suggested&&!never&&exp>new Date()&&exp>latest(items);
  tell([never?`Saving removes the review date of ${what}.`:isNaN(exp)?'Choose a review date, or tick “No review date”.':`Saving sets the review date of ${what} to ${date(exp)}.`,
   ...(stopped?[one?'It is not applied now. After saving it applies again at once.':'They are not applied now. After saving they apply again at once.']:[]),
   ...(never&&items[0].all_rules?[`No rule inspects this field. With a date you are reminded once a year to check that the service behind ${items[0].host} still only compares this value and never interprets it.`]:[])]);
  howLong(never,c);suggestSave(ok,ok?`${one?'It is':'They are'} still in use.`:'');save.hidden=false;save.textContent='Save review date';
 }
 const picked=()=>[...d.picked].sort((a,b)=>a-b).map(i=>d.checks[i]);
 // Ticked checks of one field share the field below, so it can be widened once for all of them.
 const oneField=()=>{const f=new Set(picked().map(c=>c.argument));return f.size===1?[...f][0]:null;};
 function changedChecks(){const f=oneField();if(f!==d.shared){d.shared=f;delete d.names.field;$('exception-argument').value=f||'';}update();}
 function recordedField(){
  if(d.checks.length)return oneField()??undefined;if(d.previous)return d.previous.argument||'';const id=Number(val('exception-rule')),c=(d.origin?.checks||[]).filter(c=>c.rule_id===id);
  return c.length===1?c[0].argument||'':undefined;
 }
 function read(){
  const host=val('exception-host').toLowerCase(),{route}=routeOf(host),previous=d.previous,exact=$('exception-reach').value==='host',method=val('exception-method').toUpperCase(),path=val('exception-path'),field=val('exception-argument'),many=d.checks.length>0,shared=many&&oneField();
  const base={host:exact||!route||previous&&!previous.exact_host&&previous.host===host?host:route,...(exact?{exact_host:true}:{}),method,path,...(!previous||exact?{path_syntax:2}:previous.path_syntax?{path_syntax:previous.path_syntax}:{})};
  const narrow=!!method&&!path.endsWith('*'),items=(many?picked().map(c=>({rule_id:c.rule_id,argument:shared!==null&&c.argument===shared?field:c.argument})):/^\d+$/.test(val('exception-rule'))&&Number(val('exception-rule'))>0?[{rule_id:Number(val('exception-rule')),argument:field}]:[]).map(i=>{
   if(LIMITS.includes(i.rule_id)||i.rule_id===911100)i.argument='';const p=narrow?protocolFor(i.rule_id,i.argument):'';return p&&(many||$('exception-protocol').value==='safe')?{...i,protocol:p}:i;});
  return {base,items,exact,route,host,method,path,parts:items.map(i=>({...base,...i}))};
 }
 // One button per part: a tap lets any name stand in its place, another brings the name back.
 // Leaving a typed field updates the page before the click lands: what stays the same is not drawn again, or the click would be lost.
 const drawn=new Map();
 function pieces(box,input,key,parts,join,original,can,words){
  const names=d.names[key]||={},same=JSON.stringify([parts,original,names,!!d.origin,parts.map((p,i)=>can(i))]),last=drawn.get(box);if(last?.same===same)return last.words;
  const at=[...box.querySelectorAll('.piece')].indexOf(document.activeElement),back=[];
  box.replaceChildren(...parts.map((p,i)=>{
   const text=p.text,star=text==='*',name=names[i]??(original?.[i]?.text!=='*'?original?.[i]?.text:undefined),sep=el('span',p.sep==='['?'[':p.sep,'piece-sep');
   let n;if(star&&!name||!star&&!can(i))n=el('span',text,'piece fixed'+(star?' any':''));
   else{if(star)back.push(name);n=el('button',text,'piece');n.type='button';n.setAttribute('aria-pressed',String(star));n.setAttribute('aria-label',star?`${words(i)} instead of ${name}. Tap to use only ${name}`:`${text}. Tap to allow ${words(i).toLowerCase()} here`);
    n.onclick=()=>{if(!star)(d.names[key]||={})[i]=text;const next=parts.map((x,j)=>j===i?{...x,text:star?name:'*'}:x);input.value=join(next);update();};}
   const pair=el('span','','piece-pair');if(p.sep)pair.append(sep);pair.append(n);if(p.sep==='[')pair.append(el('span',']','piece-sep'));return pair;
  }));
  if(at>=0)box.querySelectorAll('.piece')[at]?.focus({preventScroll:true});
  const spoken={tap:box.querySelector('button')?' Tap a part to allow any name in its place.':'',back:back.length?` ${d.origin?'Wider than recorded: tap':'Tap'} * again for only ${back.map(b=>`“${b}”`).join(', ')}.`:''};
  drawn.set(box,{same,words:spoken});return spoken;
 }
 function ruleState(id,host){
  if(!val('exception-rule'))return '';if(!id)return 'Enter the rule as a number, or choose it from the list.';
  const f=facts()[id],sentence=(SPECIFIC_HELP[id]||FAMILY_HELP[Math.floor(id/1000)]||'').split(';')[0].replace(/\.$/,'');
  if(isScoring(id))return `Rule ${id} does not inspect the request; it evaluates the score of other rules. Enter the rule that flagged the request.`;
  if(!getFacts())return 'Rule names could not be loaded. The number can still be saved.';
  if(!f)return `No rule ${id} in this plugin’s rule list. Check the number; it can still be saved.`;
  const level=strictness(host);if(level&&f.paranoia>level)return `${nameOf(id)||`Rule ${id}`}: runs from inspection strictness ${f.paranoia}; ${host||'this host'} uses ${level}. The exception has no effect until that changes.`;
  return [nameOf(id)||`Rule ${id} has no description in the rule list`,checkName(id)].join(' · ')+(sentence?`. ${sentence}.`:'.');
 }
 function advice(x,wider){
  const r=d.request,lost=`The exception no longer matches the ${r?'request you chose':'decision'}.`,known='Real attacks look like this. Allow it only if you know the request.',check=text=>({ok:false,text});
  if(!x.items.length||!validPath(x.path))return {ok:false,text:''};
  if(d.previous){const p=d.previous,b=x.parts[0],same=['host','method','path'].every(k=>(p[k]||'')===(b[k]||''))&&Number(p.rule_id)===b.rule_id&&(p.argument||'')===b.argument&&!!p.exact_host===!!b.exact_host&&(p.protocol||'')===(b.protocol||'');return same?check(''):check('You changed what this exception covers. Read the sentence above before saving.');}
  if((r||d.finding)&&wider===null)return check(lost);
  if(wider.length)return check('The exception covers more than the recorded request. Save it only if you know what sends these requests.');
  if(broadScope(x.parts))return check(`The exception would be broad: ${broadWhy(x.parts)}.`);
  if(d.finding)return {ok:d.primary,text:''};
  if(!r)return check('Entered by hand: no recorded request stands behind this exception.');
  if(r.tests)return check('A security test or a known scanner sent requests like this one.');
  if(mixedAttack(r))return check(`${mixedAttack(r)} in one field. ${known}`);if(strongAttack(r))return check(`${strongAttack(r)} hit the same field. ${known}`);
  if(r.local!==r.count)return check('Not every request is confirmed to come from your network. An exception lets the same request through from anyone.');
  return {ok:true,text:'It came from your own network (confirmed), and the exception covers only what was recorded.'};
 }
 // Only when it says something new: a screen reader reads the whole box again.
 function tell(lines){if(lines.join('\n')===said)return;said=lines.join('\n');$('exception-scope').replaceChildren(...lines.flatMap((t,i)=>[el('p',t,i&&t.startsWith('Wider')?'scope-wider':''),' ']));}
 function howLong(never,c){$('exception-expiry').disabled=never;$('exception-expiry-help').textContent=never?'The exception applies until you remove it.':c.expired_exceptions==='keep'?'After this date the exception keeps applying and is marked for review.':'After this date the rule checks again.';}
 function suggestSave(ok,text){const box=$('exception-advice');box.hidden=!text;box.classList.toggle('allow',ok);box.replaceChildren(el('strong',ok?'Suggested: Save':'Check this first'),el('p',text));save.classList.toggle('primary',ok);}
 function update(){
  if(!d||writing)return;if(d.dates)return updateDates();const oldRoute=d.previous&&!d.previous.exact_host;if(!oldRoute&&!routeOf(val('exception-host').toLowerCase()).route)$('exception-reach').value='host';
  const c=getConfig(),x=read(),many=d.checks.length>0,id=Number(val('exception-rule'))||0,ids=x.items.map(i=>i.rule_id),{route,names}=routeOf(x.host),keeps=c.expired_exceptions==='keep',never=$('exception-never').checked,exp=new Date($('exception-expiry').value);
  // Where
  const knownHost=known().some(h=>h.host===x.host)||(seen?.hosts||[]).some(h=>h.host===x.host);$('exception-host-state').textContent=!x.host||knownHost?'':'Not a known host. It can still be saved.';
  $('exception-reach-field').hidden=!(route||oldRoute);$('exception-reach-help').textContent=`The route ${route||x.host} ${names>1?`has ${names} known host names`:'may have further host names'}.`;
  const p=pathParts(x.path),fine=validPath(x.path),recorded=pathParts(d.origin?.path);
  const pp=pieces($('exception-path-pieces'),$('exception-path'),'path',fine&&p.every(s=>s)?p.map(text=>({sep:'/',text})):[],l=>joinPath(l.map(s=>s.text)),recorded.length===p.length?recorded.map(text=>({text})):null,()=>true,i=>i===p.length-1?'Everything below':'Any name');
  $('exception-path-words').textContent=!x.path?'':fine?pathWords(x.path)+'.'+pp.back:pathProblem(x.path);
  $('exception-path-help').textContent='The address the request was sent to.'+(pp.tap&&' Tap a part to allow any name in its place; the last part then covers everything below.');
  // Which check
  $('exception-rule-state').textContent=many?'':ruleState(id,x.host);
  const none=ids.length>0&&ids.every(i=>LIMITS.includes(i)||i===911100),shared=many?oneField():undefined,showField=!none&&(!many||shared!==null&&shared!==''),field=val('exception-argument');
  $('exception-argument-field').hidden=!showField;const note=$('exception-field-note');
  note.textContent=ids.includes(911100)&&none?`Allows this method at this address only. To allow it on the whole host, use Allowed methods on the host page.`:none?'These rules count the fields of the whole request; there is no field to choose.':many&&picked().length&&shared===null?'The fields are saved as recorded. To widen a field, tick the checks of one field only.':many&&shared===''?'These checks named no field: the exception stops them for the whole request at this address.':'';note.hidden=!note.textContent;
  const was=recordedField(),fp=fieldParts(field),fr=fieldParts(was);
  const pf=pieces($('exception-field-pieces'),$('exception-argument'),'field',fp,joinField,fr.length===fp.length?fr:null,i=>canWiden(fp,i),()=>'Any name');
  const entry=fp.slice(1).find(q=>/^\d+$/.test(q.text))?.text;
  $('exception-field-words').textContent=!showField?'':field?upper(fieldSentence(field))+'.'+(entry?` ${entry} is one entry of a list; use * for every entry.`:'')+pf.back:x.items.some(i=>i.protocol)?'':'No field: the rule stops for the whole request at this address.';
  $('exception-argument-help').textContent=(x.items.length>1?'The field these rules should skip.':'The field the rule should skip.')+pf.tap;
  const whole=$('exception-whole');whole.hidden=!showField||many||!field&&!d.fieldBefore;whole.textContent=field?'Use the whole request instead':'Name the field again';
  const variant=!many&&protocolFor(id,field);$('exception-protocol-field').hidden=!variant;$('exception-protocol').disabled=!variant||!x.method||x.path.endsWith('*');$('exception-protocol-help').textContent=!variant?'':!x.method||x.path.endsWith('*')?'The safe variant needs one method and a path without a final *. The rule is switched off here instead.':`Safe variant: ${PROTOCOL_WORDS[variant]}.`;
  // If you save
  const wider=d.origin&&fine?beyond({...x,exact:x.exact},d.origin):[];
  const own=x.parts.map(i=>({...i,id:d.previous?.id})),twin=duplicates(own,c.exceptions),there=twin?0:own.filter(i=>duplicates([i],c.exceptions)).length;
  const lines=scopeLines({items:x.items,host:x.base.host,exact:x.exact,reach:x.exact?'':route,method:x.method,path:x.path,expires:isNaN(exp)?null:exp,never,keeps,name:nameOf,limit:fieldLimit(x.host),wider:wider||[],dateText:date});if(!lines.length)lines.push(many?'Tick at least one check.':'Choose a rule to see what this exception stops checking.');
  if(there)lines.push(`${there} of these ${there===1?'exists':'exist'} already and will not be saved again.`);
  tell(lines);
  const same=$('exception-twin'),twinText=twin?JSON.stringify(twin[0]):'';same.hidden=!twin;if(twin&&drawn.get(same)!==twinText){drawn.set(same,twinText);same.replaceChildren(el('span',`This exception already exists${twin[0].source?.startsWith('profile:')?' in the app profile of this host':''} (${twin[0].no_expiry?'no review date':`review on ${date(twin[0].expires_at)}`}). `),...twin[0].source?.startsWith('profile:')?[]:[button('Open it ›',async()=>{const e=twin[0];if(await leave())edit(e,home);},false,'basic')]);}
  // How long
  howLong(never,c);const a=advice(x,wider);suggestSave(a.ok,twin?'':a.text);
  save.hidden=!!twin;save.textContent=x.items.length-there>1?`Save ${x.items.length-there} exceptions`:'Save exception';
  preview(x);
 }
 let compared='',said='';
 function preview(x){
  const out=$('exception-stored'),notes=$('exception-notes'),key=JSON.stringify([x.parts,getConfig().revision]);if(key===compared&&out.textContent)return;compared=key;
  const id=++check;clearTimeout(timer);notes.textContent='';const say=t=>{out.textContent=t;out.hidden=!t;};
  if(!x.items.length||!x.host||!validPath(x.path)||x.items.some(i=>LIMITS.includes(i.rule_id)))return say('');
  if(x.items.some(i=>isScoring(i.rule_id)))return say('Not compared with stored requests: this rule only evaluates other rules.');
  if(!x.method||x.path.endsWith('*'))return say('Not compared with stored requests: that needs one method and a path without a final *.');
  say('Checking stored events.');
  timer=setTimeout(async()=>{try{
   const r=await api('api/exceptions/preview',{method:'POST',body:JSON.stringify({parts:x.parts.map(p=>({...p,path_syntax:2})),address:null})});if(id!==check)return;
   if(r.revision!==getConfig().revision){await refreshConfig();if(id===check)update();return;}
   const upTo=x.items.some(i=>i.protocol)?'Up to ':'',pass=r.would_pass,stay=r.still_blocked;
   say(!r.since?'There are no stored requests to compare.':!pass&&!stay?'No stored blocked request is affected. Requests that were only recorded, not blocked, are not compared.':`${upTo}${pass} blocked request${pass===1?'':'s'} would now pass${stay?`, ${stay} stay${stay===1?'s':''} blocked by other rules`:''}. Checked against stored events since ${date(r.since)}.`);
   notes.textContent=[r.untrusted?'Includes traffic from outside your network.':'',r.existing_coverage?'A saved exception already covers a recorded hit.':''].filter(Boolean).join(' ');
  }catch(e){if(id===check)say(`Not checked: ${plain(e.message)}`);}},400);
 }
 $('exception-whole').onclick=()=>{const input=$('exception-argument');if(input.value.trim()){d.fieldBefore=input.value.trim();input.value='';}else{input.value=d.fieldBefore||'';}update();};
 form.addEventListener('input',e=>{if(!d)return;if(e.target.id==='exception-path')delete d.names.path;if(e.target.id==='exception-argument')delete d.names.field;update();});
 form.addEventListener('change',()=>update());
 // Enter never saves here: it belongs to the suggestion lists.
 form.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target instanceof HTMLInputElement)e.preventDefault();});form.addEventListener('submit',e=>e.preventDefault());

 // ---- suggestions: what is stored and known ----
 const stored=()=>seen?.requests||[],ruleOption=(id,detail='')=>({value:String(id),title:named(id),detail:[checkName(id),detail].filter(Boolean).join(' · '),more:SPECIFIC_HELP[id]||''});
 const flagged=rows=>rows.every(r=>r.action==='blocked')?'Blocked recently':rows.some(r=>r.action==='blocked')?'Blocked or flagged recently':'Flagged recently';
 const missing=()=>seen||loading?'':'Recorded requests could not be loaded. Enter the value by hand.';
 const collect=(rows,key,value)=>{const m=new Map();for(const r of rows)for(const [k,n,last] of value(r)){const o=m.get(k)||{key:k,count:0,last:''};o.count+=n;if(last>o.last)o.last=last;m.set(k,o);}return [...m.values()].sort((a,b)=>b.last.localeCompare(a.last));};
 const lastSeen=o=>`${requests(o.count)}, last ${when(o.last)}`;
 const fields=[
  suggest($('exception-host'),{label:'Host suggestions',empty:'No known host matches. The name can still be entered.',note:missing,groups:()=>{const hit=new Set((seen?.hosts||[]).map(h=>h.host)),alias=h=>{const r=known().find(k=>k.host===h)?.route;return r?`Alias of ${r}`:'';};
   return [{title:'Hosts with flagged requests',options:(seen?.hosts||[]).map(h=>({value:h.host,detail:[alias(h.host),`${h.requests} flagged address${h.requests===1?'':'es'} stored`].filter(Boolean).join(' · ')}))},{title:'Other hosts',options:known().filter(h=>!hit.has(h.host)).map(h=>({value:h.host,detail:alias(h.host)})).sort((a,b)=>a.value.localeCompare(b.value))}];}}),
  suggest($('exception-method'),{label:'Method suggestions',empty:'No known method matches. It can still be entered.',groups:()=>{const x=read(),rows=stored().filter(r=>r.host===x.host&&(!x.path||r.path===x.path));
   return [{title:'Recorded here',options:collect(rows,'',r=>[[r.method,r.count,r.last]]).map(o=>({value:o.key,detail:lastSeen(o)}))},{title:'Common',options:['GET','POST','PUT','PATCH','DELETE'].map(value=>({value}))},{title:'Broader',options:[{value:'',title:'Any method',detail:'The exception then applies to every method'}]}];}}),
  suggest($('exception-path'),{label:'Path suggestions',empty:'No recorded path matches. The path can still be entered.',note:()=>missing()||(val('exception-host')?'':'Choose a host to see its recorded paths.'),groups:()=>{const x=read();if(!x.host)return [];
   return [{title:`Recorded on ${x.host}`,options:collect(stored().filter(r=>r.host===x.host&&(!x.method||r.method===x.method)),'',r=>[[r.path,r.count,r.last]]).map(o=>({value:o.key,detail:lastSeen(o),mono:true}))}];}}),
  suggest($('exception-rule'),{label:'Rule suggestions',empty:'No rule matches. A number can still be entered.',note:()=>getFacts()?'':'Rule names could not be loaded. Enter the rule number.',groups:()=>{
   const x=read(),here=stored().filter(r=>r.host===x.host&&r.method===x.method&&r.path===x.path),onHost=stored().filter(r=>r.host===x.host),rows=here.length?here:onHost.length?onHost:x.host?[]:stored();
   const recent=collect(rows,'',r=>r.checks.map(c=>[c.rule_id,c.count,c.last])).slice(0,8);
   return [{title:flagged(rows)+(here.length?' at this address':x.host?` on ${x.host}`:''),options:recent.map(o=>ruleOption(o.key,lastSeen(o)))},{title:'All rules',options:Object.values(facts()).filter(f=>f.msg&&!isScoring(f.id)).sort((a,b)=>a.id-b.id).map(f=>ruleOption(f.id,f.paranoia>1?`strictness ${f.paranoia}`:''))}];}}),
  suggest($('exception-argument'),{label:'Field suggestions',empty:'No recorded field matches. The name can still be entered.',note:missing,groups:()=>{
   const x=read(),id=Number(val('exception-rule')),rows=stored().filter(r=>r.host===x.host&&(!x.path||r.path===x.path)),option=o=>({value:o.key,detail:`${upper(fieldWords(o.key))} · ${lastSeen(o)}`,mono:true}),of=test=>collect(rows,'',r=>r.checks.filter(c=>c.argument&&test(c)).map(c=>[c.argument,c.count,c.last])).map(option);
   return [{title:'Recorded for this rule',options:id?of(c=>c.rule_id===id):[]},{title:'Other recorded fields',options:of(()=>true)},{title:'Broader',options:[{value:'',title:'Whole request (no field)',detail:'The rule stops checking everything at this address'}]}];}})
 ];
 $('exception-host').addEventListener('change',()=>{$('exception-host').value=val('exception-host').toLowerCase();});$('exception-method').addEventListener('change',()=>{$('exception-method').value=val('exception-method').toUpperCase();});

 // ---- saving ----
 const fail=(text,id)=>{throw Object.assign(new Error(text),{at:$(id)});};
 function until(){
  if($('exception-never').checked)return {no_expiry:true};const exp=new Date($('exception-expiry').value);
  if(isNaN(exp))fail('Choose a review date, or tick “No review date”.','exception-expiry');if(exp<=new Date())fail('The review date must be in the future. Choose a later date, or tick “No review date”.','exception-expiry');
  return {expires_at:exp.toISOString()};
 }
 function collectList(){
  const x=read(),c=getConfig(),now=new Date(),reason=val('exception-reason'),p=d.previous;
  if(!x.host)fail('Enter the host.','exception-host');if(!validPath(x.path))fail(pathProblem(x.path),'exception-path');
  if(!x.items.length)fail(d.checks.length?'Tick at least one check.':'Enter a rule number.',d.checks.length?'exception-rule-list':'exception-rule');
  const end=until();
  if(reason.length<3)fail('Enter a reason (at least 3 characters).','exception-reason');
  if(p&&!c.exceptions.some(e=>e.id===p.id))throw new Error('This exception was removed meanwhile. Go back and add it again if you still need it.');
  return x.parts.filter(part=>!duplicates([{...part,id:p?.id}],c.exceptions)).map(part=>({...(p?.source?{source:p.source}:{}),...(p?.media_type?{media_type:p.media_type}:{}),...part,id:p?.id||newID(),reason,created_at:p?.created_at||now.toISOString(),...end}));
 }
 save.addEventListener('click',async e=>{
  e.preventDefault();if(writing||!d)return;
  try{const {dates:line,finding}=d,data=line?until():collectList();writing=true;save.disabled=$('exception-cancel').disabled=true;save.textContent='Saving';await (line?commitDates(line,data,close):commit(data,finding,close));}
  catch(x){const text=plain(x.message);notice(text,true,null,(x.at||(text!==x.message?$('exception-argument'):null))?.closest('.field'));}finally{writing=false;save.disabled=$('exception-cancel').disabled=false;if(d)update();}
 });
 $('exception-cancel').addEventListener('click',()=>{if(writing)return;close();home.go();});

 function edit(ex,from){home=from;fill({previous:ex},ex);}
 // The exceptions for a decision: every rule with its own field, those with a field ticked.
 function forDecision(ex,rules,evidence,finding,from){
  home=from;const many=rules.length>1,checks=many?rules.map(r=>({rule_id:Number(r.id),argument:r.argument||''})):[],whole=checks.every(c=>!c.argument),on=new Set(checks.flatMap((c,i)=>c.argument||whole?[i]:[]));
  fill({finding,evidence,checks,picked:on,origin:{host:ex.host,method:ex.method,path:finding.example||ex.path,checks:many?checks:[{rule_id:ex.rule_id,argument:ex.argument}]}},{...ex,exact_host:true});d.shared=many?oneField():undefined;if(many){$('exception-argument').value=d.shared||'';update();baseline=values();}
 }
 return {start,edit,dates,forDecision,leave};
}
