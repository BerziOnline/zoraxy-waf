'use strict';
const assert=require('node:assert/strict');
// Overview = one To do box first (coloured by whether the admin has to act), then Information.
// Actions and plain information must be told apart at a glance.
module.exports=async({page,p,active,out})=>{
 const panel=p.locator('#protection-card'), todo=p.locator('#todo'), shot=require('./whole_section_screenshot.cjs');
 const {card,go,read}=require('./todo_tasks.cjs');
 const layout=(decisions=active,fault=false)=>p.evaluate(([active,decisions,fault])=>{
  const q=s=>document.querySelector(s),bad=[],shown=n=>!!n&&n.getClientRects().length>0;
  const box=q('#todo'),blocks=[...q('#dashboard').children].filter(shown);
  if(blocks[0]!==box)bad.push('To do box first');
  if(q('#todo h2')?.textContent!=='To do')bad.push('To do heading');
  const info=q('#info-heading'),follows=(a,b)=>!!(a.compareDocumentPosition(b)&Node.DOCUMENT_POSITION_FOLLOWING);
  if(!info||info.textContent!=='Information'||!follows(box,info))bad.push('Information heading after the To do box');
  else if(!['#hero','#protection-card','#community-overview-tile','#activity'].every(s=>follows(info,q(s))))bad.push('protection status, system status, community and activity under Information');
  // The protection status is always plain information: quiet, outside the box, without buttons.
  const hero=q('#hero');if(box.contains(hero)||!hero.classList.contains('hero-quiet')||hero.querySelector('button,a[href]'))bad.push('protection status is quiet information without buttons');
  if((!fault&&q('#protection-card').open)||/decisions? open|open decisions?|waiting for decisions/i.test(q('#protection-list').textContent))bad.push('System status: folded (open only for a fault) and no duplicate decisions');
  for(const id of ['system-task','hold-tasks','gap-task','review-tasks','profile-task','limit-overview-warning'])if(!box.contains(q('#'+id)))bad.push(id+' belongs to the To do box');
  // Every task is one card of the same make: number, title, detail, exactly one button.
  const cards=[...box.querySelectorAll('#todo-list .task')].filter(shown),tasks=cards.length;
  if([...box.querySelectorAll('button,a[href]')].filter(shown).some(n=>!cards.some(c=>c.contains(n))))bad.push('no action outside a task card');
  cards.forEach((c,i)=>{const title=c.querySelector('.task-title'),acts=[...c.querySelectorAll('button,a[href]')].filter(shown);
   if(c.querySelector('.task-no')?.textContent!==String(i+1))bad.push(`task ${i+1} carries its number`);
   if(!title?.textContent.trim()||!c.querySelector('.task-detail')?.textContent.trim())bad.push(`task ${i+1} has a title and a detail line`);
   if(acts.length!==1||!acts[0].classList.contains('task-go')||!/ ›$/.test(acts[0].textContent))bad.push(`task ${i+1} has exactly one button: ${acts.map(n=>n.textContent).join(' | ')}`);});
  // Same relations: same width, same title and detail size, same button height and right edge.
  const one=(f,label)=>{if(new Set(cards.map(f)).size>1)bad.push('all tasks share '+label+': '+cards.map(f).join(' | '));};
  const box_=n=>n.getBoundingClientRect(),fs=n=>getComputedStyle(n).fontSize;
  one(c=>Math.round(box_(c).left)+'/'+Math.round(box_(c).width),'position and width');one(c=>fs(c.querySelector('.task-title')),'title size');one(c=>fs(c.querySelector('.task-detail')),'detail size');
  one(c=>Math.round(box_(c.querySelector('.task-go')).height),'button height');one(c=>Math.round(box_(c.querySelector('.task-go')).right),'button edge');
  for(let i=1;i<cards.length;i++)if(box_(cards[i]).top-box_(cards[i-1]).bottom<6)bad.push(`task ${i+1} is set apart from task ${i}`);
  // System faults first, then the coloured tasks that hold protection back, then the rest.
  const rank=c=>c.classList.contains('task-fault')?0:c.classList.contains('task-hold')?1:2,ranks=cards.map(rank);
  if(ranks.some((x,i)=>i&&x<ranks[i-1]))bad.push('faults, then tasks that hold protection, then the rest: '+ranks.join(','));
  if(decisions&&!cards.some(c=>c.classList.contains('task-hold')&&/^\d+ decisions? open$/.test(c.querySelector('.task-title').textContent)))bad.push('open decisions are a coloured task');
  if(box.dataset.state!==(fault?'fault':tasks?'todo':'clear'))bad.push(`To do colour follows its tasks: ${box.dataset.state} with ${tasks}`);
  if(shown(q('#todo-empty'))!==(tasks===0))bad.push('“Nothing to do” exactly when there is no task');
  if(tasks?q('#todo-count').textContent!==`${tasks} task${tasks===1?'':'s'}`||!shown(q('#todo-count')):shown(q('#todo-count')))bad.push(`count of open tasks: shows "${q('#todo-count').textContent}", ${tasks} cards`);
  if(active&&!cards.some(c=>/^\d+ flagged requests?$/.test(c.querySelector('.task-title').textContent)&&c.querySelector('.task-detail').textContent==='From your network'))bad.push('truthful request label');
  const title=q('#hero-headline'),count=q('#protection-count');if(Math.abs(title.getBoundingClientRect().x-count.getBoundingClientRect().x)>1||parseFloat(getComputedStyle(count).fontSize)<parseFloat(getComputedStyle(document.body).fontSize))bad.push('Status count: alignment and body size');
  return bad;
 },[active,decisions,fault]);
 assert.deepEqual(await layout(),[]);
 if(active){
  // The live refresh re-reads hosts every few seconds; unchanged tasks keep their elements and the keyboard focus.
  const decide=go(p,/^\d+ decisions? open/);await decide.focus();
  for(let i=0;i<2;i++)await page.waitForResponse(r=>r.url().includes('/api/hosts'),{timeout:30000});await p.waitForTimeout(300);
  assert.ok(await decide.evaluate(n=>n===document.activeElement&&n.isConnected),'focus stays on the decision button across live refreshes');
  // Another task changes (more flagged requests): the decision task is not rebuilt and keeps the focus.
  const more=async route=>{const response=await route.fetch(),data=await response.json();data.possible=(data.possible||0)+5;data.local=data.possible;await route.fulfill({response,json:data});};
  await page.route('**/api/decision-activity*',more);
  try{await decide.focus();await card(p,/^7 flagged requests/).waitFor({timeout:30000});
   assert.ok(await decide.evaluate(n=>n===document.activeElement&&n.isConnected),'focus stays on the decision button when another task changes');}
  finally{await page.unroute('**/api/decision-activity*',more);}
  // Decisions made elsewhere while a restart still holds protection: tasks and status words follow at once.
  const resolved=async route=>{const response=await route.fetch(),data=await response.json();data.hosts=data.hosts.map(h=>({...h,findings:(h.findings||[]).map(f=>f.status==='open'?{...f,status:'dismissed'}:f)}));await route.fulfill({response,json:data});};
  await page.route('**/api/hosts',resolved);
  try{
   await p.waitForFunction(()=>[...document.querySelectorAll('#hold-tasks .task .task-title')].map(n=>n.textContent).join('|').match(/^Learning must restart on \d+ hosts?$/),null,{timeout:30000});
   const held=await p.evaluate(()=>({headline:document.querySelector('#hero-headline').textContent,sub:document.querySelector('#hero-sub').textContent}));
   assert.ok(!/decisions open|once its open decisions/.test(held.headline+' '+held.sub),JSON.stringify(held));
  }finally{await page.unroute('**/api/hosts',resolved);}
  const decided=async route=>{const response=await route.fetch(),data=await response.json();data.hosts=data.hosts.map(h=>({...h,mode:h.mode==='learn'?'block':h.mode,findings:(h.findings||[]).map(f=>f.status==='open'?{...f,status:'dismissed'}:f)}));await route.fulfill({response,json:data});};
  await page.route('**/api/hosts',decided);
  try{
   await p.locator('#hold-tasks .task').first().waitFor({state:'detached',timeout:30000});
   const after=await p.evaluate(()=>{const q=s=>document.querySelector(s),shown=n=>n.getClientRects().length>0,tasks=[...q('#todo').querySelectorAll('#todo-list .task')].filter(shown).length;return {headline:q('#hero-headline').textContent,state:q('#todo').dataset.state,count:q('#todo-count').textContent,tasks,empty:shown(q('#todo-empty'))};});
   // The summary itself is unchanged (only hosts are replaced): the new words come from the fresh host counts.
   assert.ok(/^Blocking attacks on /.test(after.headline)&&after.state==='todo'&&after.count===`${after.tasks} task${after.tasks===1?'':'s'}`&&!after.empty,JSON.stringify(after));
   assert.deepEqual(await layout(false),[]);
  }finally{await page.unroute('**/api/hosts',decided);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});await p.locator('#hold-tasks .task').first().waitFor();}
  return;
 }
 // Task rows stay readable in dark mode (WCAG 4.5:1 against the card).
 // Transitions are switched off for the measurement (inline, the page's CSP drops added <style>): a button
 // fading to its dark colour is not its final colour.
 const ratio=await p.evaluate(()=>{const root=document.documentElement,had=root.classList.contains('dark'),still=[...document.querySelectorAll('#limit-overview-warning, #limit-overview-warning *')];for(const n of still)n.style.setProperty('transition','none','important');root.classList.add('dark');
  const rgb=v=>{const c=document.createElement('canvas').getContext('2d');c.fillStyle=v;c.fillRect(0,0,1,1);return [...c.getImageData(0,0,1,1).data].slice(0,3);};
  const lum=v=>rgb(v).map(n=>n/255).map(n=>n<=.04045?n/12.92:((n+.055)/1.055)**2.4).reduce((a,n,i)=>a+n*[.2126,.7152,.0722][i],0);
  const row=document.querySelector('#limit-overview-warning'),bg=lum(getComputedStyle(row).backgroundColor),r=n=>{const a=lum(getComputedStyle(n).color);return (Math.max(a,bg)+.05)/(Math.min(a,bg)+.05);};
  const out=Object.fromEntries(['.task-title','.task-detail','.task-go'].map(k=>[k,+r(row.querySelector(k)).toFixed(2)]));out.colors=[getComputedStyle(row).backgroundColor,...['.task-title','.task-detail','.task-go'].map(k=>getComputedStyle(row.querySelector(k)).color)].join(' ');if(!had)root.classList.remove('dark');for(const n of still)n.style.removeProperty('transition');return out;});
 assert.ok(Math.min(ratio['.task-title'],ratio['.task-detail'],ratio['.task-go'])>=4.5,'dark-mode task card contrast '+JSON.stringify(ratio));
 // While hosts load nothing is known: neither green with a tick nor “Nothing to do”.
 let release;const gate=new Promise(r=>release=r),slow=async route=>{await gate;await route.continue().catch(()=>{});};
 await page.route('**/api/hosts',slow);
 try{await p.goto(p.url());await todo.waitFor();assert.equal(await todo.getAttribute('data-state'),'loading');assert.ok(await p.locator('#todo-empty').isHidden());}
 finally{release();await p.waitForTimeout(200);await page.unroute('**/api/hosts',slow);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});await card(p,'Blocks by size limits are not reported').waitFor();}
 // A missing alert receiver needs the admin: it is a task, not a system-status note.
 const alertRow=go(p,'Blocks by size limits are not reported');
 assert.deepEqual(await read(p,'Blocks by size limits are not reported'),{title:'Blocks by size limits are not reported',detail:'No e-mail or webhook set.',go:'Set up alerts ›',hold:false,fault:false});assert.equal(await todo.getAttribute('data-state'),'todo');
 assert.equal(await panel.locator(':scope > summary').innerText(),'System status: all OK ›');
 await shot({page,section:todo,out,name:'todo-set-up-alerts'});await alertRow.click();assert.ok(await p.locator('#alerts').isVisible());
 const withSink=async route=>{const response=await route.fetch(),data=await response.json();data.config.alerts={...(data.config.alerts||{}),enabled:true,sinks:[{id:'a',name:'chat',url:'https://hooks.example/1'}]};await route.fulfill({response,json:data});};
 await page.route('**/api/state',withSink);
 try{
  await p.goto(p.url());await p.getByText('Nothing to do. All protected hosts are running normally.',{exact:true}).waitFor();
  assert.deepEqual(await layout(),[]);assert.equal(await todo.getAttribute('data-state'),'clear');
  assert.ok(await p.locator('#hero').evaluate(n=>n.classList.contains('state-ok')&&n.classList.contains('hero-quiet')),'quiet green status when nothing is to do');
  await shot({page,section:todo,out,name:'todo-clear'});
 }finally{await page.unroute('**/api/state',withSink);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
 // No route sends requests to the WAF yet: protection waits for the admin, so it is a coloured task.
 const noHosts=async route=>{const response=await route.fetch(),data=await response.json();data.hosts=[];await route.fulfill({response,json:data});};
 await page.route('**/api/hosts',noHosts);
 try{
  await p.goto(p.url());await p.locator('#hero-headline').filter({hasText:'No host is inspected yet'}).waitFor();
  const t=await read(p,'No host is inspected yet');assert.ok(t.hold&&t.go==='Open HTTP Proxy in Zoraxy ›'&&/WAF tag/.test(t.detail),JSON.stringify(t));
  assert.ok(!/WAF tag/.test(await p.locator('#hero-sub').innerText()),'the how-to stands once, in the task');
  assert.deepEqual(await layout(),[]);
  await shot({page,section:todo,out,name:'todo-no-host'});
 }finally{await page.unroute('**/api/hosts',noHosts);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
 const fault=async route=>{const response=await route.fetch(),data=await response.json();data.health.Engine={ok:false,detail:'Engine unavailable'};data.protection.items=data.protection.items.map(it=>it.id==='engine'?{...it,ok:false,label:'Engine problem',hint:'Engine unavailable'}:it);await route.fulfill({response,json:data});};
 await page.route('**/api/summary?*',fault);
 try{
  await p.goto(p.url());await panel.getByText('Engine problem',{exact:false}).first().waitFor();assert.ok(await panel.evaluate(n=>n.open));
  // The engine fault is one red task that names it and opens System status; the status itself stays information.
  assert.equal(await todo.getAttribute('data-state'),'fault');assert.deepEqual(await read(p,'Engine problem'),{title:'Engine problem',detail:'Engine unavailable',go:'Open System status ›',hold:false,fault:true});
  assert.equal(await todo.locator('.task-fault:visible').count(),1,'one fault task');assert.ok(!(await p.locator('#hero-sub').innerText()).includes('Engine unavailable'),'the fault detail stands in the task, not again in the status');assert.ok(await p.locator('#todo-empty').isHidden());assert.deepEqual(await layout(false,true),[]);
  await shot({page,section:todo,out,name:'todo-system-fault'});await shot({page,section:panel,out,name:'system-status-fault'});
  await panel.evaluate(n=>{n.open=false;scrollTo(0,0);});await go(p,'Engine problem').click();assert.ok(await panel.evaluate(n=>n.open),'the button opens System status');
 }finally{await page.unroute('**/api/summary?*',fault);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
 // Any other fault (here the event log) is the same red task; protection itself stays information.
 const feedFault=async route=>{const response=await route.fetch(),data=await response.json();data.protection.items=data.protection.items.map(it=>it.id==='feed'?{...it,ok:false,label:'Event log: 3 dropped, 0 write errors',hint:'Check the disk space of the Zoraxy host.'}:it);await route.fulfill({response,json:data});};
 await page.route('**/api/summary?*',feedFault);
 try{
  await p.goto(p.url());await card(p,'Event log: 3 dropped').waitFor();
  assert.deepEqual(await read(p,'Event log: 3 dropped'),{title:'Event log: 3 dropped, 0 write errors',detail:'Check the disk space of the Zoraxy host.',go:'Open System status ›',hold:false,fault:true});
  assert.equal(await todo.getAttribute('data-state'),'fault');assert.deepEqual(await layout(false,true),[]);
  await shot({page,section:todo,out,name:'todo-log-fault'});
 }finally{await page.unroute('**/api/summary?*',feedFault);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
 // Engine fault plus a second fault: one red task counts both and names them.
 const both=async route=>{const response=await route.fetch(),data=await response.json();data.health.Engine={ok:false,detail:'Engine unavailable'};data.protection.items=data.protection.items.map(it=>it.id==='engine'?{...it,ok:false,label:'Engine problem',hint:'Engine unavailable'}:it.id==='feed'?{...it,ok:false,label:'Event log: 3 dropped, 0 write errors'}:it);await route.fulfill({response,json:data});};
 await page.route('**/api/summary?*',both);
 try{
  await p.goto(p.url());await card(p,'2 system problems').waitFor();
  assert.deepEqual(await read(p,'2 system problems'),{title:'2 system problems',detail:'Engine problem · Event log: 3 dropped, 0 write errors',go:'Open System status ›',hold:false,fault:true});
  assert.equal(await todo.locator('.task-fault:visible').count(),1);assert.equal(await todo.getAttribute('data-state'),'fault');
 }finally{await page.unroute('**/api/summary?*',both);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
 // The learning hint names a host from the summary; once that host blocks (fresher host data), the hint is gone.
 const blockHost=await p.evaluate(async()=>{const {hostState}=await import(new URL('host-states.js',location.href));const d=await(await fetch('api/hosts')).json();return d.hosts.find(r=>hostState(r)==='block')?.host;});
 assert.ok(blockHost,'the fixture has a blocking host');
 const staleHint=async route=>{const response=await route.fetch(),data=await response.json();data.learning={...data.learning,next_host:blockHost,next_at:'2000-01-01T00:00:00Z',next_open:2};await route.fulfill({response,json:data});};
 await page.route('**/api/summary?*',staleHint);
 try{await p.goto(p.url());await p.locator('#hero-headline').filter({hasText:/\S/}).waitFor();await p.waitForTimeout(500);
  assert.ok(!(await p.locator('#hero-sub').innerText()).includes(blockHost),'no learning hint for a host that already blocks');}
 finally{await page.unroute('**/api/summary?*',staleHint);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
 // The first host request fails: the live refresh retries it and the box leaves the loading state.
 let failed=0;const failOnce=async route=>{if(!failed++){await route.fulfill({status:503,body:'Unavailable during start.'});return;}await route.continue().catch(()=>{});};
 await page.route('**/api/hosts',failOnce);
 try{await p.goto(p.url());await p.waitForFunction(()=>document.querySelector('#todo').dataset.state!=='loading',null,{timeout:40000});assert.ok(failed>=2,'hosts were requested again');}
 finally{await page.unroute('**/api/hosts',failOnce);await p.goto(p.url());await p.locator('#notice').waitFor({state:'hidden'});}
};
