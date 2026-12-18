// Community Shield presentation check. Real embedded assets and Zoraxy sandbox/CSP;
// explicitly synthetic Community API responses for reproducible visual states.
// All fixture/browser children belong to this foreground process and are joined.
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const {spawn}=require('node:child_process');
const fs=require('node:fs'),assert=require('node:assert/strict');
const out=process.argv[2]||'build-dev/community-ui';fs.mkdirSync(out,{recursive:true});
const fixture=spawn('python3',['tests/ui_fixture.py'],{env:{...process.env,WAF_OPS_FIXTURE:'1'},stdio:['ignore','pipe','inherit']});
const example={schema:'waf-profile-proposal/v2',kind:'exception',service:'immich',profile_version:2,method:'POST',path:'/api/auth/validateToken',rules:[920180],target_class:'protocol',protocol:'empty-body'};
const entry=(id,extra={})=>{const proposal={schema:'waf-profile-proposal/v2',kind:'exception',service:'mattermost',profile_version:3,method:'POST',path:'/api/*/posts',argument:'json.message',rules:[942151],target_class:'sqli'};return {exception_id:id,state:'pending',display_state:'Shared tonight',schedule:'tonight (02:00–04:00)',next:1795482000,proposal,body:JSON.stringify(proposal),choice:{},...extra};};
const mixed=[entry('shared',{state:'sent',display_state:'Sent'}),entry('tonight'),entry('local',{state:'local',display_state:'Stays local',reason:'App not recognised',proposal:null,body:'',services:['immich','mattermost']}),entry('excluded',{state:'local',display_state:'Stays local',excluded:true,choice:{excluded:true}}),entry('refused',{state:'failed',display_state:'Not sent',failure:'Refused by the receiving service: HTTP 400'}),entry('error',{state:'failed',display_state:'Not sent',failure:'Not sent after 8 tries'})];
const initial={configured:true,enabled:true,broker_url:'https://broker.invalid/v1/proposals',catalogue_url:'https://broker.invalid/catalogue',catalogue_ready:false,entries:[],profiles:[],offers:[],services:['immich','mattermost'],shield_notice:true,example:JSON.stringify(example)};
let state=structuredClone(initial),missing=false,browser,frame,page,overflow=0;
const errors=[],csp=[],shots=[],checks=[],geometry=[];
(async()=>{try{
 await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('fixture startup timeout')),15000);fixture.stdout.on('data',d=>{if(String(d).includes('UI fixture ready')){clearTimeout(timer);resolve();}});fixture.once('exit',code=>{clearTimeout(timer);reject(Error('fixture exited '+code));});});
 browser=await chromium.launch({headless:true,chromiumSandbox:false});page=await browser.newPage({viewport:{width:1280,height:900}});page.setDefaultTimeout(15000);
 page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error'&&/Content Security Policy|Refused to/.test(m.text()))csp.push(m.text());});
 await page.route('**/api/community',r=>missing?r.fulfill({status:404,contentType:'text/plain',body:'Not available in this build'}):r.fulfill({json:state}));
 await page.route('**/api/community/consent',async r=>{state.enabled=r.request().postDataJSON().enabled;state.entries=state.entries.map(e=>e.state==='pending'?{...e,display_state:state.enabled?'Shared tonight':'Paused'}:e);await r.fulfill({json:state});});
 await page.route('**/api/community/preview?*',r=>r.fulfill({json:{body:JSON.stringify(mixed[1].proposal)}}));
 await page.route('**/api/state',async r=>{const response=await r.fetch(),data=await response.json();data.config.exceptions.push({id:'local',host:'app.example',method:'POST',path:'/api/local',argument:'json.title',rule_id:942151,reason:'Synthetic local pattern'});await r.fulfill({response,json:data});});
 await page.goto('http://127.0.0.1:18483/zoraxy.html');frame=await(await page.waitForSelector('#pluginContextLoader')).contentFrame();await frame.locator('#notice').waitFor({state:'hidden'});
 const tab=async id=>{if(id==='learning')await frame.locator('[data-tab=hosts]').click();if(id==='community'||id==='alerts')await frame.locator('[data-tab=settings]').click();await frame.locator(`[data-tab="${id}"]`).click();await frame.locator('#'+id).waitFor();if(id==='community')await frame.locator('#community-refresh:enabled').waitFor();};
 const refresh=async()=>{await frame.locator('#community-refresh').click();await frame.locator('#community-refresh:enabled').waitFor();};
 const check=async(name,fn)=>{await fn();checks.push(name);};
 const shot=async(name,description,selector,element=false)=>{
  // Expand the sandbox viewport to the complete target before cropping. A tall
  // element screenshot alone can otherwise be clipped by its iframe viewport.
  for(const width of [1280,390]){
   await page.setViewportSize({width,height:900});await frame.evaluate(()=>scrollTo(0,0));
   const tabTop=name.startsWith('tab-'),target=selector||(name==='overview-tile'?'#community-overview-tile':tabTop?'#'+name.slice(4):'#community');
   let box=await frame.locator(target).boundingBox();assert.ok(box);
   let bottom=box.y+box.height;
   if(tabTop)bottom=await frame.locator(target).evaluate(el=>{const visible=e=>e&&e.getClientRects().length;const end=el.id==='overview'?el.querySelector('#hero'):el.querySelector('.table-wrap tbody tr');return visible(end)?end.getBoundingClientRect().bottom:el.getBoundingClientRect().bottom;});
   assert.ok(bottom<7800,name+' capture too tall '+bottom);
   await page.setViewportSize({width,height:Math.max(900,Math.ceil(bottom+40))});await frame.evaluate(()=>scrollTo(0,0));
   const excess=await frame.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth));overflow=Math.max(overflow,excess);assert.equal(excess,0,name+' overflow at '+width);
   const cards=await frame.locator('.card').evaluateAll(nodes=>nodes.filter(n=>n.getClientRects().length).map(n=>{const s=getComputedStyle(n);return {id:n.id,padding:parseFloat(s.paddingLeft),top:parseFloat(s.paddingTop),radius:parseFloat(s.borderTopLeftRadius)};}));
   for(const c of cards){assert.ok(c.padding>=16&&c.top>=16,JSON.stringify(c));assert.equal(c.radius,12,JSON.stringify(c));}
   geometry.push({name,width,overflow:excess,cards});
   const file=`${name}-${width}.png`;
   const withHeader=tabTop||(!selector&&name!=='overview-tile');
   if(withHeader){const header=await frame.locator('header.brand').boundingBox();await page.screenshot({path:`${out}/${file}`,caret:'initial',clip:{x:Math.floor(header.x),y:Math.floor(header.y),width:Math.ceil(header.x+header.width)-Math.floor(header.x),height:Math.ceil(bottom)-Math.floor(header.y)}});}
   else {box=await frame.locator(target).boundingBox();assert.ok(box.y>=0&&box.y+box.height<=page.viewportSize().height,target+' must fit wholly in iframe');await frame.locator(target).screenshot({path:`${out}/${file}`,caret:'initial'});}
   shots.push({file,width,description,capture:tabTop?'Header, tabs and complete top content through first whole table row (or whole section)':withHeader?'Header, tabs and whole Community section':'Whole element: '+target,fixture:'synthetic Community API; real embedded assets in sandbox'});
  }
  await page.setViewportSize({width:1280,height:900});
 };
 const viewportShot=async(name,description)=>{
  for(const width of [1280,390]){const height=width===390?844:900;await page.setViewportSize({width,height});await frame.evaluate(()=>scrollTo(0,0));const file=`viewport-${name}-${width}.png`;assert.equal(await frame.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth)),0);await page.screenshot({path:`${out}/${file}`,fullPage:false,caret:'initial'});shots.push({file,width,height,description,capture:'Exact viewport, natural fold; no crop or iframe expansion',fixture:'synthetic Community API; real embedded assets in sandbox'});}
 };
 await check('keyboard header navigation and active dot',async()=>{await frame.locator('#community-header-pill').waitFor();assert.equal(await frame.locator('#community-header-label').innerText(),'Community Shield · Active');await frame.locator('#community-header-pill').focus();await page.keyboard.press('Enter');await frame.locator('#community').waitFor();await frame.locator('#community-refresh:enabled').waitFor();assert.equal(await frame.getByRole('switch',{name:'Share patterns',exact:true}).count(),1);assert.ok(await frame.locator('#community-header-pill .shield-live-dot').isVisible());});
 await viewportShot('on-empty','Community Shield top, active with empty list; true page gutters and natural fold');
 await shot('hero-on-empty','Active gradient hero, default-on switch, zero counts and empty pattern list');
 await shot('header-on','WAF+ title and Community Shield · Active status chip','header.brand',true);
 await shot('updates-none','No verified updates; primary check button',' #community-updates-card'.trim(),true);
 await check('zero counts and responsive tiles/button',async()=>{
  assert.deepEqual(await frame.locator('#community-stats strong').allTextContents(),['0','0','0','0']);
  for(const width of [1280,390]){await page.setViewportSize({width,height:900});const m=await frame.evaluate(()=>{const b=document.querySelector('#community-check').getBoundingClientRect(),p=document.querySelector('#community-updates-card').getBoundingClientRect(),tiles=[...document.querySelectorAll('#community-stats .card')].map(e=>e.getBoundingClientRect().y);return {button:b.width,card:p.width,rows:new Set(tiles).size,indicator:parseFloat(getComputedStyle(document.querySelector('nav .active')).borderBottomWidth)};});assert.equal(m.rows,width===390?2:1);assert.ok(m.indicator>=3);if(width===1280)assert.ok(m.button<m.card/2);else assert.ok(m.button>m.card*.8);}
 });
 state={...state,entries:structuredClone(mixed)};await refresh();
 await check('painted logo, common insets and chip-centred actions',()=>require('./community_alignment_ui.cjs')({frame,page,geometry}));
 await check('red-green hero/chip/action geometry',()=>require('./community_geometry_ui.cjs')({page,frame,geometry}));
 await check('mixed states show exact counts, icons, actions and field/rule names',async()=>{
  assert.deepEqual(await frame.locator('#community-stats strong').allTextContents(),['1','1','4','0']);assert.equal(await frame.locator('#community-queue > li').count(),6);
  for(const [id,tone] of [['shared','shared'],['tonight','tonight'],['local','local'],['excluded','local'],['refused','attention'],['error','attention']]){assert.equal(await frame.locator(`[data-exception="${id}"] .community-badge.${tone} svg`).count(),1);}
  for(const [cls,text] of [['shield-app-chip','mattermost'],['shield-method','POST'],['shield-path','/api/*/posts'],['shield-field','json.message'],['shield-rule-chip','942151 · SQL injection']])assert.equal(await frame.locator('[data-exception="tonight"] .'+cls).innerText(),text);
  assert.equal(await frame.locator('[data-exception="excluded"]').getByRole('button',{name:'Share',exact:true}).count(),1);
 });
 await viewportShot('on-mixed','Community Shield top, active with mixed states');
 await shot('hero-on-mixed','Active hero and mixed shared, tonight, local, excluded, refused and error states');
 await shot('patterns-mixed','All six state chips, pattern summaries and actions','#community-shared-card',true);
 await frame.locator('[data-exception="tonight"] > details > summary').click();
 await frame.locator('[data-exception="tonight"] .community-part').first().waitFor();
 await frame.locator('[data-exception="tonight"]').getByText('Show exact text',{exact:true}).click();
 await check('details grid and exact canonical content',async()=>{assert.equal(await frame.locator('[data-exception="tonight"] .community-summary').evaluate(e=>getComputedStyle(e).display),'grid');assert.equal(await frame.locator('[data-exception="tonight"] .community-exact').innerText(),JSON.stringify(mixed[1].proposal,null,2));});
 await shot('pattern-details','Two-column details, path-part controls and exact text','[data-exception="tonight"]',true);
 await frame.locator('[data-exception="tonight"] > details > summary').click();
 await tab('overview');await shot('overview-tile','Community Shield tile with matching counts and the one existing nightly notice');
 await check('overview reuses notice and shares counts; tile keyboard navigation',async()=>{assert.deepEqual(await frame.locator('#community-overview-counts b').allTextContents(),['1','1','4','0']);assert.equal(await frame.locator('#community-overview-notice').count(),1);await frame.locator('#community-overview-open').focus();await page.keyboard.press('Enter');await frame.locator('#community').waitFor();await frame.locator('#community-refresh:enabled').waitFor();});
 await frame.locator('#community-info').focus();await page.keyboard.press('Enter');
 await check('info button accessible disclosure and exact example',async()=>{assert.equal(await frame.locator('#community-info').getAttribute('aria-expanded'),'true');assert.ok(await frame.locator('#community-privacy').isVisible());await frame.locator('#community-privacy details summary').click();assert.equal(await frame.locator('#community-example').textContent(),JSON.stringify(example,null,2));});
 await shot('what-is-shared','Open disclosure: Shared / Never shared, all facts, Immich exact example and provider','#community-share-card',true);
 await frame.locator('#community-info').click();
 const offer={id:'mattermost',name:'Mattermost',version:require('../profiles/mattermost.json').version+1};
 state={...state,catalogue_ready:true,catalogue_version:7,verified_at:1795482000,catalogue_token:'synthetic-token',profiles:[offer],offers:[offer]};await refresh();
 await shot('updates-available','Verified catalogue and per-host update picker; no automatic Apply','#community-updates-card',true);
 await check('verified update count',async()=>{assert.equal(await frame.locator('[data-count="updates"] strong').innerText(),'1');assert.equal(await frame.locator('[data-count="updates"] small').innerText(),'Ready to apply');});
 // The review of a catalogue offer names the whole community share on top of the
 // shipped version (here two lines, one new), not only what is new on the host.
 await check('offer review shows all community lines on top of the shipped version',async()=>{
  const offer=frame.locator('#community-updates [data-offer="mattermost"]');
  const host=await offer.locator('select option').nth(1).getAttribute('value');assert.ok(host,'a host to preview');
  const line=(method,path,argument,rules)=>({method,path,argument,rules,target_class:'sqli',reason:'Synthetic community line.'});
  const fresh={host,method:'POST',path:'/api/v4/files/*/search',argument:'json.query',rule_id:932380,source:'profile:mattermost@6',reason:'Mattermost v6: Synthetic community line.'};
  const preview={source:'community',catalogue_token:'synthetic-token',revision:1,host,profile:{schema_version:1,id:'mattermost',name:'Mattermost',version:6,exceptions:[]},methods_before:['GET','POST'],methods_after:['GET','POST'],added:[fresh],removed:[],new:[fresh],kept:[],dropped:[],unchanged:false,open:0,covers:0,community:[line('POST','/api/v4/posts','json.message',[942151]),line('POST','/api/v4/files/*/search','json.query',[932380])],shipped_version:5};
  const route=r=>r.fulfill({json:preview});await page.route('**/api/profiles/preview?*',route);
  await offer.locator('select').selectOption(host);await offer.getByRole('button',{name:'Preview for this host',exact:true}).click();
  const share=frame.locator('#community-profile-review .profile-community');await share.waitFor();
  assert.equal(await share.locator('summary').innerText(),'From the community: 2 lines on top of the version shipped with the plugin (v5) · 1 new in this update');
  await share.locator('summary').click();
  assert.equal(await share.locator('li').count(),2);assert.equal(await share.locator('.profile-community-new').count(),1);
  assert.match(await share.locator('li').nth(1).innerText(),/Field json\.query · Rule 932380[\s\S]*POST \/api\/v4\/files\/\*\/search[\s\S]*New in this update/);
  await page.unroute('**/api/profiles/preview?*',route);
 });
 await shot('offer-community-share','Offer review: all community lines on top of the shipped version','#community-profile-review',true);
 // A signed entry the plugin's attack test refused, and a withdrawn line a host still has.
 const withdrawnLine={service:'mattermost',method:'POST',path:'/api/v4/posts',argument:'json.message',rules:[942100],reason:'The app evaluates this field since version 9.'};
 state={...state,refused:[{id:'notes',name:'Notes',version:3,reason:'Not offered: this plugin\'s attack test refused the update. POST /api/notes json.text: no SQL injection attack of the test set is blocked any more.'}],withdrawn:[withdrawnLine],withdrawn_hits:[{host:'app.example',exception_ids:['withdrawn-1'],line:withdrawnLine}]};await refresh();
 await check('refused update shown with its reason, never offered',async()=>{assert.equal(await frame.locator('#community-updates .shield-refused').count(),1);assert.match(await frame.locator('#community-updates .shield-refused').innerText(),/Notes v3: Not offered: this plugin's attack test refused the update/);assert.equal(await frame.locator('[data-count="updates"] strong').innerText(),'1');assert.equal(await frame.locator('#community-updates [data-offer="notes"]').count(),0);});
 await shot('withdrawn','Withdrawn profile line with its reason and one-click removal','#community-withdrawn',true);
 await check('withdrawn line: removal is one click and saves without the exception',async()=>{
  assert.ok(await frame.locator('#community-withdrawn').isVisible());assert.match(await frame.locator('#community-withdrawn').innerText(),/app\.example · Mattermost[\s\S]*POST \/api\/v4\/posts json\.message\s· rule\s942100[\s\S]*The app evaluates this field since version 9\./);
  // The host list after the save names the line too: it becomes a task (next check).
  await page.route('**/api/hosts',async r=>{const response=await r.fetch(),data=await response.json();if(data.hosts?.[0])data.hosts[0].withdrawn=[{host:data.hosts[0].host,exception_ids:['withdrawn-1'],line:withdrawnLine}];await r.fulfill({response,json:data});});
  // The save stays in the browser: the fixture keeps its configuration for the checks that follow.
  let put=null;const saveRoute=async r=>{if(r.request().method()!=='PUT')return r.fallback();put=r.request().postDataJSON();await r.fulfill({json:{...put,revision:put.revision+1}});};await page.route('**/api/config',saveRoute);
  const cleared=()=>{state={...state,withdrawn_hits:[]};};page.once('request',r=>{if(r.method()==='PUT')cleared();});
  await frame.getByRole('button',{name:'Remove from app.example',exact:true}).click();
  for(let i=0;i<100&&!put;i++)await new Promise(r=>setTimeout(r,50));
  assert.ok(put,'no save');assert.equal(put.exceptions.some(e=>e.id==='withdrawn-1'),false);assert.equal(put.exceptions.some(e=>e.id==='local'),true);
  await frame.locator('#community-withdrawn').waitFor({state:'hidden'});await page.unroute('**/api/config',saveRoute);
 });
 await check('withdrawn line is a task in To do',async()=>{
  state={...state,withdrawn_hits:[{host:'app.example',exception_ids:['withdrawn-1'],line:withdrawnLine}]};
  await tab('overview');await frame.locator('.task-title',{hasText:'Withdrawn profile line on'}).waitFor();
  assert.match(await frame.locator('.task',{hasText:'Withdrawn profile line on'}).innerText(),/The app evaluates this field since version 9\./);
  await frame.locator('.task',{hasText:'Withdrawn profile line on'}).getByRole('button').click();await frame.locator('#community-withdrawn').waitFor();
  await page.unroute('**/api/hosts');state={...state,refused:[],withdrawn:[],withdrawn_hits:[]};await refresh();
 });
 await check('questions and answers: grouped, closed, readable at both widths',async()=>{
  const faq=frame.locator('#community-faq');assert.deepEqual(await faq.locator('h4').allTextContents(),['What it does','How it works','Privacy','Security']);
  assert.equal(await faq.locator('details').count(),12);assert.equal(await faq.locator('details[open]').count(),0);
  const q=faq.locator('details',{hasText:"Couldn't someone sneak in a harmful one?"});await q.locator('summary').click();
  assert.match(await q.innerText(),/sends attacks through every field the update touches/);
  for(const width of [1280,390]){await page.setViewportSize({width,height:900});assert.equal(await frame.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth)),0);const tap=await faq.locator('summary').evaluateAll(es=>Math.min(...es.map(e=>e.getBoundingClientRect().height)));assert.ok(tap>=44,'summary tap height '+tap);}
  await page.setViewportSize({width:1280,height:900});
 });
 await shot('faq','Questions and answers with the security answer open','#community-faq',true);
 await frame.locator('#community-faq details[open] summary').click();
 await frame.locator('#community-switch').focus();await page.keyboard.press('Space');await frame.locator('#community-refresh:enabled').waitFor();
 await check('off preserves list and updates; pill and dot follow switch',async()=>{assert.equal(state.enabled,false);assert.equal(await frame.locator('#community-active-state').innerText(),'Off');assert.equal(await frame.locator('#community-header-label').innerText(),'Community Shield · Off');assert.equal(await frame.locator('#community-queue > li').count(),6);assert.equal(await frame.locator('[data-count="updates"] strong').innerText(),'1');assert.ok(await frame.locator('#community-check').isEnabled());assert.equal(await frame.locator('[data-tab="community"] .shield-dot').isVisible(),false);});
 await viewportShot('off','Community Shield top while off; same list retained');
 await shot('hero-off','Muted off hero; same local list and verified updates remain');await shot('header-off','Outlined Community Shield off header pill','header.brand',true);
 state={...state,configured:false,enabled:false,broker_url:'',catalogue_url:'',catalogue_ready:false,profiles:[],offers:[],entries:[],error:'Community is not configured by the operator.'};await refresh();
 await check('unconfigured hides pill and switch',async()=>{assert.equal(await frame.locator('#community-header-pill').isVisible(),false);assert.equal(await frame.locator('#community-switch').isVisible(),false);assert.ok(await frame.locator('#community-check').isDisabled());});
 await shot('not-configured','Operator-unconfigured state, no header pill or sharing switch');
 missing=true;await refresh();await shot('without-community','Simulated build without Community endpoint (HTTP 404), no pill');
 await check('missing endpoint keeps disclosure accessible',async()=>{assert.equal(await frame.locator('#community-unavailable').innerText(),'Not available in this build');assert.ok(await frame.locator('#community-info').isEnabled());assert.equal(await frame.locator('#community-header-pill').isVisible(),false);for(const id of ['community-active-state','community-overview-state'])assert.equal(await frame.locator('#'+id).getAttribute('hidden'),'');});
 missing=false;state={...structuredClone(initial),entries:structuredClone(mixed)};await refresh();
 for(const id of ['overview','learning','hosts','events','exceptions','alerts','settings']){await tab(id);await shot('tab-'+id,'Top of '+id+' at both widths: card padding, heading rhythm and active tab');checks.push('padding/overflow '+id);}
 await tab('community');await frame.evaluate(()=>document.documentElement.classList.add('dark'));await viewportShot('dark','Community Shield top in dark theme');await shot('hero-dark','Dark theme: active hero and counts');await frame.locator('#community-info').click();await shot('disclosure-dark','Dark theme: disclosure card and exact example','#community-share-card',true);
 await check('WAF+ brand, shared icon and switch geometry',async()=>{
  assert.equal(await frame.locator('#brand-title').getAttribute('aria-label'),'Zoraxy WAF plus Community Shield');assert.ok(await frame.locator('#community-brand-plus').isVisible());
  for(const width of [1280,390]){await page.setViewportSize({width,height:900});const m=await frame.evaluate(()=>{const rect=e=>e.getBoundingClientRect(),band=document.querySelector('.shield-band'),sw=document.querySelector('#community-switch-field'),caption=document.querySelector('#community-default');return {padding:['paddingTop','paddingRight','paddingBottom','paddingLeft'].map(k=>parseFloat(getComputedStyle(band)[k])),tap:rect(sw).height,caption:parseFloat(getComputedStyle(caption).fontSize),state:document.querySelector('#community-switch-state').textContent,weights:[...document.querySelectorAll('#community-header-pill svg, nav [data-tab="community"] svg, .shield-emblem, .shield-overview-title svg')].map(e=>getComputedStyle(e).strokeWidth),margin:rect(document.querySelector('header.brand')).x};});assert.ok(m.padding[0]>=24&&m.padding[2]>=24);assert.equal(m.padding[1],width===390?16:24);assert.equal(m.padding[3],width===390?16:24);assert.ok(m.tap>=44&&m.caption>=12);assert.equal(m.state,'On');assert.equal(new Set(m.weights).size,1);if(width===390)assert.ok(m.margin>=14&&m.margin<=16);geometry.push({fix:'brand-switch',width,...m});}
 });
 await check('disclosure icons, compact facts and benefit wording',async()=>{
  assert.match(await frame.locator('.shield-benefits').innerText(),/No request data, no client IPs/);assert.equal(await frame.locator('.shield-benefits use[href$="#shield"]').count(),0);
  assert.deepEqual(await frame.locator('.shield-path-example code').allTextContents(),['/api/items/<id>/notes','/api/items/*/notes']);
  for(const width of [1280,390]){await page.setViewportSize({width,height:900});const m=await frame.locator('.shield-facts li > span').evaluateAll(es=>es.map(e=>({text:e.textContent,lines:e.getBoundingClientRect().height/parseFloat(getComputedStyle(e).lineHeight)})));for(const r of m)assert.ok(r.lines<=2.01,JSON.stringify(r));geometry.push({fix:'fact-lines',width,rows:m});}
  assert.equal(await frame.locator('.shield-facts li').count(),await frame.locator('.shield-facts li > svg').count());
 });
 await check('equal statistics and short captions',async()=>{
  assert.deepEqual(await frame.locator('#community-stats small').allTextContents(),['Sent to the community','Shared at night','Not shared','None right now']);
  for(const width of [1280,390]){await page.setViewportSize({width,height:900});const m=await frame.locator('#community-stats .card').evaluateAll(es=>es.map(e=>{const c=e.querySelector('small'),l=e.querySelector('.shield-stat-label');return {height:e.getBoundingClientRect().height,baseline:l.getBoundingClientRect().bottom-e.getBoundingClientRect().top,font:parseFloat(getComputedStyle(c).fontSize),lines:c.getBoundingClientRect().height/parseFloat(getComputedStyle(c).lineHeight),color:getComputedStyle(e.querySelector('.shield-stat-icon')).color};}));assert.equal(new Set(m.map(x=>x.height)).size,1);assert.equal(new Set(m.map(x=>x.baseline)).size,1);assert.equal(new Set(m.map(x=>x.color)).size,4);assert.ok(m.every(x=>x.font>=12&&x.lines===1));geometry.push({fix:'stat-geometry',width,tiles:m});}
 });
 await check('fixed right action columns and ghost danger',async()=>{
  for(const width of [1280,390]){await page.setViewportSize({width,height:900});const xs=await frame.locator('.shield-pattern-actions').evaluateAll(es=>es.map(e=>e.getBoundingClientRect().x));assert.equal(new Set(xs).size,1);assert.equal(await frame.locator('[data-exception="shared"] .shield-pattern-actions').innerText(),'');assert.equal(await frame.locator('[data-exception="tonight"] .shield-ghost-danger').innerText(),"Don't share");}
 });
 await check('ARIA tabs and keyboard navigation without scrolling',async()=>{
  await page.setViewportSize({width:390,height:900});await tab('overview');assert.equal(await frame.locator('.tab-strip').evaluate(e=>getComputedStyle(e,'::after').opacity),'0');
  for(const id of ['overview','hosts','events','exceptions','settings']){await tab(id);const m=await frame.evaluate(id=>{const t=document.querySelector('[data-tab="'+id+'"]'),p=document.getElementById(id),r=t.getBoundingClientRect(),n=t.parentElement.getBoundingClientRect();return {role:t.getAttribute('role'),selected:t.getAttribute('aria-selected'),controls:t.getAttribute('aria-controls'),panel:p.getAttribute('role'),label:p.getAttribute('aria-labelledby'),id:t.id,left:r.left,right:r.right,nleft:n.left,nright:n.right,selectedCount:document.querySelectorAll('[role="tab"][aria-selected="true"]').length};},id);assert.equal(m.role,'tab');assert.equal(m.selected,'true');assert.equal(m.controls,id);assert.equal(m.panel,'tabpanel');assert.equal(m.label,m.id);assert.equal(m.selectedCount,1);assert.ok(m.left>=m.nleft-1&&m.right<=m.nright+1);}
  await frame.locator('[data-tab="settings"]').focus();await page.keyboard.press('Home');assert.equal(await frame.locator('[data-tab="overview"]').getAttribute('aria-selected'),'true');await page.keyboard.press('End');assert.equal(await frame.locator('[data-tab="settings"]').getAttribute('aria-selected'),'true');await tab('community');
 });
 await check('merged overview and action spacing',async()=>{await tab('overview');assert.equal(await frame.locator('#community-overview-tile #community-overview-notice').count(),1);assert.equal(await frame.locator('#overview > #community-overview-notice').count(),0);assert.equal(await frame.locator('#community-overview-tile button').count(),3);const gap=await frame.locator('.shield-overview-actions').evaluate(e=>parseFloat(getComputedStyle(e).gap));assert.ok(gap>=8);await shot('overview-dark','One Shield card in dark theme: title, counts, nightly line, Open/View/Turn sharing off','#community-overview-tile',true);});
 await check('Settings action gap and equal controls',async()=>{await tab('settings');await frame.locator('#settings-menu [data-settings="protection"]').click();for(const width of [1280,390]){await page.setViewportSize({width,height:900});const m=await frame.evaluate(()=>{const a=document.querySelector('#settings-form > button[type="submit"]').getBoundingClientRect(),b=document.querySelector('#reload').getBoundingClientRect();return {gap:b.top>=a.bottom?b.top-a.bottom:b.left-a.right,controls:['mode','learn-days'].map(id=>{const e=document.getElementById(id),s=getComputedStyle(e);return {h:e.getBoundingClientRect().height,p:s.paddingLeft};})};});assert.ok(m.gap>=8);assert.equal(m.controls[0].h,m.controls[1].h);assert.equal(m.controls[0].p,m.controls[1].p);geometry.push({fix:'settings-controls',width,...m});}await shot('settings-controls','Whole Settings form, including equal-height controls and separated Save/Discard actions','#settings-form',true);await tab('events');assert.ok(await frame.locator('#chips button').evaluateAll(bs=>bs.length===4&&bs.every((b,i)=>{const r=b.getBoundingClientRect();return r.height>=44&&(!i||Math.abs(r.left-bs[i-1].getBoundingClientRect().right)<1);})));});
 await check('primary/hero/status/legend contrast in both themes',async()=>{
  const rows=await frame.evaluate(()=>{const rgb=s=>(s.match(/[\d.]+/g)||[]).slice(0,3).map(Number),lum=c=>c.map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4).reduce((n,v,i)=>n+v*[.2126,.7152,.0722][i],0),ratio=(a,b)=>(Math.max(lum(a),lum(b))+.05)/(Math.min(lum(a),lum(b))+.05),out=[];
   for(const dark of [false,true]){document.documentElement.classList.toggle('dark',dark);const card=rgb(getComputedStyle(document.querySelector('#community-share-card')).backgroundColor);out.push({name:'primary',dark,ratio:ratio([255,255,255],rgb(getComputedStyle(document.querySelector('#community-check')).backgroundColor))});
    for(const cls of ['state-ok','state-bad','state-learn','state-warn']){const e=document.createElement('div');e.className='hero '+cls;document.body.append(e);for(const color of getComputedStyle(e).backgroundImage.match(/rgb\([^)]+\)/g)||[])out.push({name:cls,dark,ratio:ratio([255,255,255],rgb(color))});e.remove();}
    const band=document.querySelector('.shield-band');for(const color of getComputedStyle(band).backgroundImage.match(/rgb\([^)]+\)/g)||[])out.push({name:'shield-band',dark,ratio:ratio([255,255,255],rgb(color))});
    for(const cls of ['ok-text','bad-text']){const e=document.createElement('span');e.className=cls;document.body.append(e);out.push({name:cls,dark,ratio:ratio(rgb(getComputedStyle(e).color),card)});e.remove();}
    const ul=document.createElement('ul');ul.className='legend-list';const li=document.createElement('li');li.className='zero';ul.append(li);document.body.append(ul);out.push({name:'zero-legend',dark,ratio:ratio(rgb(getComputedStyle(li).color),card),opacity:getComputedStyle(li).opacity});ul.remove();
   }return out;});assert.ok(rows.length>=26);for(const r of rows){assert.ok(r.ratio>=4.5,JSON.stringify(r));if(r.name==='zero-legend')assert.equal(r.opacity,'1');}geometry.push({fix:'contrast',rows});
 });
 await tab('community');
 await check('stacked hero, gutters and both tab fades',async()=>{
  for(const width of [1280,720,640,390]){await page.setViewportSize({width,height:width===390?844:900});await frame.evaluate(()=>scrollTo(0,0));const m=await frame.evaluate(()=>{const r=e=>{const b=e.getBoundingClientRect();return {x:b.x,y:b.y,w:b.width,h:b.height,right:b.right,bottom:b.bottom};},q=s=>document.querySelector(s),title=q('.shield-title-row h2');return {title:r(title),line:parseFloat(getComputedStyle(title).lineHeight),heading:r(q('.shield-heading')),tagline:r(q('.shield-tagline')),pill:r(q('.shield-switch-wrap')),band:r(q('.shield-band')),gutters:['header.brand','.tab-strip','#community-share-card','#community-shared-card','#community-updates-card'].map(s=>({selector:s,...r(q(s))})),leftFade:getComputedStyle(q('.tab-strip'),'::before').opacity,tail:parseFloat(getComputedStyle(q('nav')).paddingRight)};});assert.ok(m.title.h<=2.6*m.line);if(width<=720){assert.ok(m.tagline.y>=m.heading.bottom);assert.ok(m.pill.y>=m.tagline.bottom);assert.ok(Math.abs(m.tagline.x-m.pill.x)<1);assert.ok(Math.abs(m.tagline.w-m.pill.w)<1);}if(width===390){for(const g of m.gutters)assert.ok(g.x>=12&&g.x<=16&&width-g.right>=12&&width-g.right<=16,JSON.stringify(g));assert.equal(m.leftFade,'0');assert.equal(m.tail,0);}else assert.ok(m.tail>=20);geometry.push({check:'layout',width,...m});}
 });
 await check('row actions and honest queued/update wording',async()=>{
  assert.equal(await frame.locator('[data-exception="local"]').getByRole('button',{name:'Never share',exact:true}).count(),1);assert.equal(await frame.locator('[data-exception="excluded"] .shield-primary-ghost').innerText(),'Share');assert.equal(await frame.locator('[data-exception="tonight"] .community-badge').innerText(),'Queued for tonight');assert.doesNotMatch(await frame.locator('#community').innerText(),/Shared tonight/);assert.equal(await frame.locator('[data-count="updates"] small').innerText(),'None right now');
  for(const width of [1280,600,390]){await page.setViewportSize({width,height:900});const rows=await frame.locator('#community-queue > li').evaluateAll(es=>es.map(e=>{const head=e.querySelector('.community-badge').getBoundingClientRect(),actions=e.querySelector('.shield-pattern-actions').getBoundingClientRect();return {id:e.dataset.exception,headCenter:head.y+head.height/2,actionCenter:actions.y+actions.height/2,actionWidth:actions.width,buttons:[...e.querySelectorAll('.shield-pattern-actions button')].map(b=>{const r=b.getBoundingClientRect(),s=getComputedStyle(b);return {text:b.textContent,x:r.x,y:r.y,w:r.width,h:r.height,font:s.fontFamily,radius:s.borderRadius};})};}));for(const r of rows){assert.ok(Math.abs(r.headCenter-r.actionCenter)<1);for(const b of r.buttons){assert.ok(b.h>=(width<480?44:36));assert.ok(b.w>=44&&b.w<=r.actionWidth);assert.ok(Math.abs(b.y+b.h/2-r.headCenter)<1);}if(r.buttons.length===2){assert.equal(r.buttons[0].h,r.buttons[1].h);assert.equal(r.buttons[0].font,r.buttons[1].font);assert.equal(r.buttons[0].radius,r.buttons[1].radius);assert.equal(r.buttons[0].y,r.buttons[1].y);assert.ok(r.buttons[1].x>=r.buttons[0].x+r.buttons[0].w+8);}}geometry.push({check:'actions',width,rows});}
 });
 await check('brand centring, glow, caption contrast and compact padding',async()=>{
  for(const dark of [false,true]){await frame.evaluate(d=>document.documentElement.classList.toggle('dark',d),dark);for(const width of [1280,390]){await page.setViewportSize({width,height:900});const m=await frame.evaluate(()=>{const q=s=>document.querySelector(s),rect=e=>e.getBoundingClientRect(),center=e=>{const r=rect(e);return r.y+r.height/2;},rgb=s=>(s.match(/[\d.]+/g)||[]).map(Number),lum=c=>c.slice(0,3).map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4).reduce((n,v,i)=>n+v*[.2126,.7152,.0722][i],0),ratio=(a,b)=>(Math.max(lum(a),lum(b))+.05)/(Math.min(lum(a),lum(b))+.05),pill=rgb(getComputedStyle(q('.shield-switch-wrap')).backgroundColor),fg=rgb(getComputedStyle(q('#community-default')).color),stops=getComputedStyle(q('.shield-band')).backgroundImage.match(/rgb\([^)]+\)/g),a=pill[3]??1;return {brandBlockCenter:(rect(q('#brand-title')).top+rect(q('#community-header-pill')).bottom)/2,centers:['.brand-logo','#brand-title','#community-brand-plus','#community-header-pill'].map(s=>center(q(s))),plus:rect(q('#community-brand-plus')).width,gradient:getComputedStyle(q('#community-brand-plus')).backgroundImage,glow:getComputedStyle(q('.shield-emblem-tile')).boxShadow,caption:parseFloat(getComputedStyle(q('#community-default')).fontSize),labelX:rect(q('.shield-switch-copy > span')).x,captionX:rect(q('#community-default')).x,actionColors:['[data-exception="excluded"] button','[data-exception="local"] button','[data-exception="refused"] .shield-pattern-actions button:last-child'].map(s=>getComputedStyle(q(s)).color),contrast:stops.map(c=>ratio(fg,rgb(c).map((v,i)=>pill[i]*a+v*(1-a)))),padding:['#community-share-card','#community-shared-card','#community-updates-card'].map(s=>parseFloat(getComputedStyle(q(s)).paddingBottom)),emptyPadding:parseFloat(getComputedStyle(q('#community-updates > .shield-empty')).paddingBottom)};});assert.ok(Math.abs(m.centers[1]-m.centers[2])<1);if(width===1280){assert.ok(Math.abs(m.centers[0]-m.centers[1])<1);assert.ok(Math.abs(m.centers[0]-m.centers[3])<1);}else assert.ok(Math.abs(m.centers[0]-m.brandBlockCenter)<1);assert.ok(m.plus>=20&&m.plus<=22);assert.match(m.gradient,/linear-gradient/);assert.match(m.glow,/inset/);assert.ok(m.caption>=12);assert.ok(Math.abs(m.labelX-m.captionX)<1);assert.ok(m.contrast.every(c=>c>=4.5));assert.deepEqual(m.padding,width===390?[16,16,16]:[16,20,20]);assert.equal(new Set(m.actionColors).size,3);assert.equal(m.emptyPadding,0);geometry.push({check:'premium',width,dark,...m});}}
 });
 await check('exact spacing, compact tiles, whole-row actions and native details',()=>require('./community_layout_ui.cjs')(frame,page,geometry));
 await require('./community_logic_ui.cjs')({frame,page,check,entry,initial,getState:()=>state,setState:s=>{state=s;},refresh,tab,shot,geometry});
 await check('no inline styles in new surfaces',async()=>{const inline=await frame.locator('#community [style], #community-header-pill[style], #community-overview-tile[style]').evaluateAll(es=>es.map(e=>e.outerHTML));assert.deepEqual(inline,[]);});
 assert.equal(errors.length,0,JSON.stringify(errors));assert.equal(csp.length,0,JSON.stringify(csp));
 console.log(JSON.stringify({result:'PASS',checks:checks.length,screenshots:shots.length,page_errors:errors.length,csp_errors:csp.length,mobile_overflow_px:overflow}));
 }catch(e){console.error(e);process.exitCode=1;errors.push(e.stack);}
 finally{if(browser)await browser.close();fixture.kill('SIGTERM');await new Promise(r=>fixture.exitCode!==null?r():fixture.once('exit',r));fs.writeFileSync(`${out}/manifest.json`,JSON.stringify({checks,shots,geometry,page_errors:errors,csp_errors:csp,mobile_overflow_px:overflow},null,2));}
})();
