// Synthetic end-to-end journey. Real admin handlers, saved
// exceptions, nightly sender, workerd contract and signed catalogue; no account.
import assert from 'node:assert/strict';
import {Miniflare} from '../community-broker/node_modules/miniflare/dist/src/index.js';
import {createServer} from 'node:http';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {readFile,writeFile,mkdir,mkdtemp,rm} from 'node:fs/promises';
import {spawn,spawnSync} from 'node:child_process';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import {canonical,fingerprint} from '../community-broker/src/contract.mjs';
import {signViaDialog} from './dialog-sign.mjs';
// The catalogue must move past the bundled profile; a hard-coded base version turns every profile bump into a rollback.
const bundledMM=JSON.parse(await readFile(resolve('profiles/mattermost.json'),'utf8')).version;
const require=createRequire(import.meta.url),{chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright'),{showRow}=require('../tests/exception_nav.cjs');
const [fixtureBin,catalogueBin,output]=process.argv.slice(2).map(resolvePath=>resolve(resolvePath));
await mkdir(output,{recursive:true});const temp=await mkdtemp(join(tmpdir(),'shield-journey-'));
const approval=generateKeyPairSync('ed25519'),catalogue=generateKeyPairSync('ed25519');
const rawKey=k=>k.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
// The catalogue key is the root key the fixture pins (id fixture-key); it signs
// the publisher list, which names the approval key and itself.
const publisherList={list:{publishers:{approver:rawKey(approval.publicKey),'fixture-key':rawKey(catalogue.publicKey)},schema:'waf-profile-publishers/v1',version:1},root_key:'fixture-key'};
publisherList.signature=sign(null,Buffer.from('waf-profile-publishers/v1\n'+canonical(publisherList.list)),catalogue.privateKey).toString('base64');
const hash=b=>createHash('sha256').update(b).digest('hex');
const run=(cmd,args)=>{const r=spawnSync(cmd,args,{encoding:'utf8'});assert.equal(r.status,0,r.stderr+r.stdout);return r.stdout;};
const issues=new Map(),errors=[],steps=[],fixtureLog=[];let githubWrites=0,mode='ok',submitted='',servedPayload=null,servedHeaders=null,browser,fixture,overflow=0;
const instance=new Miniflare({modules:true,modulesRules:[{type:'ESModule',include:['**/*.js'],fallthrough:true}],scriptPath:resolve('community-broker/.dry-run/worker.js'),compatibilityDate:'2026-07-30',bindings:{ENABLED:'true',GITHUB_REPO:'example/private-intake',GITHUB_TOKEN:'synthetic-test-token',RATE_KEY:'synthetic-rate-key-of-at-least-32-characters',AUDIENCE:'test-broker-instance',PUBLISHER_LIST:JSON.stringify(publisherList)},durableObjects:{INTAKE:{className:'Intake',useSQLite:true}},durableObjectsPersist:join(temp,'do'),outboundService:async req=>{
 const u=new URL(req.url);assert.equal(u.origin,'https://api.github.com');
 if(u.pathname==='/repos/example/private-intake')return Response.json({private:true,full_name:'example/private-intake'});
 if(req.method==='POST'){githubWrites++;const v={number:githubWrites,...await req.json()};issues.set(v.number,v);return Response.json(v,{status:201});}
 const issue=issues.get(Number(u.pathname.split('/').pop()));return issue?Response.json(issue):new Response(null,{status:404});
}});
const bridge=createServer(async(req,res)=>{try{
 if(req.url==='/catalogue'){if(!servedPayload){res.writeHead(503);res.end();return;}res.writeHead(200,{'Content-Type':'application/json',...servedHeaders});res.end(servedPayload);return;}
 assert.equal(req.url,'/v1/proposals');const chunks=[];for await(const c of req)chunks.push(c);const body=Buffer.concat(chunks).toString();
 if(mode==='reject'){res.writeHead(400);res.end();return;}if(mode==='temporary'){res.writeHead(503,{'Retry-After':'120'});res.end();return;}
 submitted=body;const r=await instance.dispatchFetch('https://broker.invalid/v1/proposals',{method:'POST',headers:{'Content-Type':'application/json','CF-Connecting-IP':'192.0.2.10'},body});res.writeHead(r.status,Object.fromEntries(r.headers));res.end(await r.text());
}catch(e){errors.push(e.stack);res.writeHead(500);res.end();}});
await new Promise(r=>bridge.listen(0,'127.0.0.1',r));
try{
 const address=join(temp,'address.json');
 fixture=spawn(fixtureBin,['-test.run=^TestCommunityBrowserFixture$','-test.v'],{env:{...process.env,WAF_COMMUNITY_FIXTURE_ADDRESS:address,WAF_COMMUNITY_FIXTURE_BROKER:`http://127.0.0.1:${bridge.address().port}`,WAF_COMMUNITY_FIXTURE_PUBLIC_KEY:rawKey(catalogue.publicKey)},stdio:['ignore','pipe','pipe']});
 fixture.stdout.on('data',b=>fixtureLog.push(String(b)));fixture.stderr.on('data',b=>fixtureLog.push(String(b)));
 let url;for(let i=0;i<600;i++){try{url=JSON.parse(await readFile(address,'utf8')).url;break;}catch{}if(fixture.exitCode!==null)throw Error(fixtureLog.join(''));await new Promise(r=>setTimeout(r,100));}assert.ok(url);
 browser=await chromium.launch({headless:true,chromiumSandbox:false});const page=await browser.newPage({viewport:{width:1280,height:1000}});page.on('pageerror',e=>errors.push(e.message));
 await page.goto(url+'/wrapper');let frame=await (await page.waitForSelector('#plugin')).contentFrame();
 const get=async path=>{const r=await page.request.get(url+path);assert.equal(r.status(),200);return r.json();};
 const state=async()=>(await get('/ui/api/state')).config,community=()=>get('/ui/api/community');
 const tick=async at=>{const r=await get('/fixture/clock?at='+at);assert.equal(r.at,at);};
 const waitItem=async(id,predicate)=>{for(let i=0;i<100;i++){const e=(await community()).entries.find(e=>e.exception_id===id);if(e&&predicate(e))return e;await new Promise(r=>setTimeout(r,100));}throw Error('state timeout '+id+': '+JSON.stringify(await community()));};
 const item=id=>frame.locator('#community-queue > li').filter({has:frame.locator(`details`)}).locator('xpath=.') .filter({has:frame.locator('summary')});
 const row=id=>frame.locator('#community-queue > li').filter({hasText:''}).locator(`xpath=self::*[@data-exception='${id}']`);
 const refresh=async()=>{await frame.locator('#community-refresh').click();await frame.locator('#community-refresh:enabled').waitFor();};
 const openShield=async()=>{await frame.locator('[data-tab="settings"]').click();await frame.locator('#settings [data-tab="community"]').click();await frame.locator('#community-switch:enabled').waitFor();};
 const pair=async(name,anchor)=>{for(const width of [1280,390]){await page.setViewportSize({width,height:1000});await frame.locator(anchor).evaluate(el=>el.scrollIntoView({block:'start'}));const heights=await frame.locator('#community summary, #community-switch-field, .community-status-pill').evaluateAll(nodes=>nodes.filter(n=>n.getBoundingClientRect().height>0).map(n=>n.getBoundingClientRect().height));assert.ok(heights.every(h=>h>=44),'small tap target '+JSON.stringify(heights));const pills=await frame.locator('.community-status-pill').evaluateAll(nodes=>nodes.filter(n=>n.getBoundingClientRect().height>0).map(n=>{const s=getComputedStyle(n),mark=getComputedStyle(n,'::before');return {fill:s.backgroundColor,border:s.borderTopWidth,mark:mark.clipPath};}));for(const pill of pills){assert.equal(pill.fill,'rgba(0, 0, 0, 0)');assert.equal(pill.border,'1px');assert.match(pill.mark,/^polygon\(/);}await page.screenshot({path:join(output,`${name}-${width}.png`),fullPage:true});overflow=Math.max(overflow,await frame.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth)));steps.push(`${name}-${width}`);}await page.setViewportSize({width:1280,height:1000});};
 await frame.locator('#notice').waitFor({state:'hidden'});
 await openShield();assert.equal(await frame.locator('#community-switch').isChecked(),true);assert.equal((await community()).enabled,true);assert.equal(githubWrites,0);
 assert.equal(await frame.locator('#community-privacy').isVisible(),false);await pair('00-community-collapsed','#community-share-card');
 await frame.locator('#community-info').click();assert.match(await frame.locator('#community-privacy').innerText(),/Rejected: removed from intake; issue closed and emptied/);assert.match(await frame.locator('#community-privacy').innerText(),/Before tonight: check the list, hide path parts or choose Don't share/);assert.match(await frame.locator('#community-privacy').innerText(),/Request bodies, field values/);assert.doesNotMatch(await frame.locator('#community-privacy').innerText(),/request contents/);await frame.locator('#community-privacy details > summary').click();
 const example=(await community()).example;assert.equal(await frame.locator('#community-example').textContent(),JSON.stringify(JSON.parse(example),null,2));assert.equal(JSON.parse(example).protocol,'empty-body');assert.equal(JSON.parse(example).service,'immich');await pair('01-disclosure','#community-share-card');
 // Finding draft stays local until Save, then queues without a consent action.
 await frame.locator('[data-tab="hosts"]').click();await frame.locator('[data-host="chat.example"] .host-link').click();await frame.locator('#host-decisions').click();
 const finding=frame.locator('#review-findings article').filter({hasText:'POST /api/v4/posts'});await finding.waitFor();
 if(!await finding.locator('.row-actions').count())await finding.getByRole('link').first().click();
 await finding.getByText('Technical details',{exact:true}).click();const scope=JSON.parse(await finding.locator('.scope-preview').innerText());
 assert.deepEqual(scope.map(({rule_id,host,method,path,argument})=>({rule_id,host,method,path,argument})),[{rule_id:942151,host:'chat.example',method:'POST',path:'/api/v4/posts',argument:'json.message'}]);assert.equal((await community()).entries.length,0);
 // Viewing the card has not saved an exception. Use the manual editor for the private reason and no-expiry checks.
 await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-add').click();await frame.locator('#exception-manual').click();
 for(const [id,value] of Object.entries({rule:scope[0].rule_id,host:scope[0].host,method:scope[0].method,path:scope[0].path,argument:scope[0].argument}))await frame.locator('#exception-'+id).fill(String(value));
 assert.equal((await community()).entries.length,0);
 await frame.locator('#exception-reason').fill('Local private reason not for publication');await frame.locator('#exception-never').check();await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});
 const saved=(await state()).exceptions.find(e=>e.reason==='Local private reason not for publication');assert.ok(saved);
 for(const key of ['rule_id','host','method','path','argument'])assert.equal(saved[key],scope[0][key],key);
 assert.equal(saved.no_expiry,true);
 let queued=await waitItem(saved.id,e=>!!e.body);const preview=queued.body;assert.equal(preview.includes('chat.example'),false);assert.equal(preview.includes('private'),false);assert.equal(githubWrites,0);
 assert.ok(['Shared tonight','Later night'].includes(queued.display_state));
 await frame.locator('#exceptions .inline-notice').filter({hasText:/Queued for/}).waitFor();await pair('01b-finding-save-message','#exceptions');
 await frame.locator('[data-tab="overview"]').click();await frame.locator('#community-overview-notice').waitFor();assert.equal(await frame.locator('#community-overview-notice').getByRole('button',{name:'Turn sharing off',exact:true}).count(),1);assert.match(await frame.locator('#community-overview-notice').innerText(),/1 pattern queued for (tonight|.*night)/);await pair('02-overview','#community-overview-notice');
 await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-filter').selectOption('');await showRow(frame,saved.reason);const savedRow=frame.locator('#exception-list tr').filter({hasText:saved.reason});assert.equal(await savedRow.locator('[data-shield-exception]').count(),0);await savedRow.getByRole('link',{name:'Edit exception ›',exact:true}).click();await frame.locator(`#exception-editor [data-shield-exception="${saved.id}"]`).waitFor();await pair('03-exception-badges','#exception-editor');
 await frame.locator(`[data-shield-exception="${saved.id}"]`).click();await row(saved.id).locator('details[open]').waitFor();
 await row(saved.id).getByRole('button',{name:"Don't share",exact:true}).click();await row(saved.id).getByText('Local — you chose not to share',{exact:true}).waitFor();
 await page.reload();frame=await (await page.waitForSelector('#plugin')).contentFrame();await frame.locator('#notice').waitFor({state:'hidden'});await openShield();await row(saved.id).getByRole('button',{name:'Share',exact:true}).waitFor();assert.equal((await community()).entries.find(e=>e.exception_id===saved.id).excluded,true);
 assert.equal(await row(saved.id).locator('> details').getAttribute('open'),null);await pair('03b-local-share-closed','#community-shared-card');
 await row(saved.id).getByRole('button',{name:'Share',exact:true}).click();await row(saved.id).getByRole('button',{name:"Don't share",exact:true}).waitFor();
 await row(saved.id).locator('> details').evaluate(e=>{e.open=true;});await row(saved.id).getByText('Show exact text',{exact:true}).click();assert.equal(await row(saved.id).locator('.community-exact').textContent(),JSON.stringify(JSON.parse(preview),null,2));assert.deepEqual(await row(saved.id).locator('.community-exact').evaluate(e=>({whiteSpace:getComputedStyle(e).whiteSpace,overflowWrap:getComputedStyle(e).overflowWrap})),{whiteSpace:'pre',overflowWrap:'normal'});await pair('03c-exact-item','#community-shared-card');
 await row(saved.id).getByLabel('Hide part 2 of the path',{exact:true}).click();await row(saved.id).getByLabel('Hide part 2 of the path',{exact:true}).filter({hasText:'* hidden'}).waitFor();assert.equal(JSON.parse((await community()).entries[0].body).path,'/api/*/posts');
 await row(saved.id).getByLabel('Hide part 2 of the path',{exact:true}).click();await row(saved.id).getByLabel('Hide part 2 of the path',{exact:true}).filter({hasText:'v4'}).waitFor();assert.equal((await community()).entries[0].body,preview);
 await frame.locator('#community-switch').uncheck();await row(saved.id).getByText('Paused',{exact:true}).waitFor();await pair('04-paused','#community-shared-card');assert.equal((await community()).entries.length,1);
 await frame.locator('#community-switch').check();await frame.locator('#community-switch:enabled').waitFor();
 queued=(await community()).entries[0];await tick(queued.next);await waitItem(saved.id,e=>e.state==='sent');await refresh();assert.equal(submitted,preview);assert.equal(githubWrites,1);await row(saved.id).locator('> details').evaluate(e=>{e.open=true;});await row(saved.id).getByText('Sent patterns cannot be retracted here. Before approval, the maintainer can reject a pattern and close and empty its issue.',{exact:true}).waitFor();await pair('05-sent','#community-shared-card');
 // A real sent receipt plus a newly saved unknown app exercises mixed counts.
 await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-add').click();await frame.locator('#exception-manual').click();
 for(const [id,value] of Object.entries({'exception-rule':'942151','exception-host':'mixed-local.example','exception-path':'/api/local','exception-method':'POST','exception-argument':'json.message','exception-reason':'Mixed overview local example'}))await frame.locator('#'+id).fill(value);
 await frame.locator('#exception-never').check();await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});
 await frame.locator('[data-tab="overview"]').click();assert.equal(await frame.locator('#community-overview-notice').isVisible(),false);await pair('05b-overview-nothing-waiting','#overview');
 await openShield();
 const proposal=JSON.parse(submitted),fp=await fingerprint(proposal);assert.equal((await community()).entries.find(e=>e.exception_id===saved.id).fingerprint,fp);
 // Unchanged Worker approval, real offline prepare/sign, verified host Apply.
 const parts=issues.get(1).body.split('```json\n'),artifact=JSON.parse(parts[1].split('\n```')[0]),challenge=JSON.parse(parts[2].split('\n```')[0]);
 await writeFile(join(temp,'artifact.json'),canonical(artifact));await writeFile(join(temp,'challenge.json'),canonical(challenge));await writeFile(join(temp,'approval.pem'),approval.privateKey.export({type:'pkcs8',format:'pem'}));
 const envelope=run(process.execPath,['community-broker/tools/sign-approval.mjs',join(temp,'artifact.json'),join(temp,'challenge.json'),'1',join(temp,'approval.pem'),'--approve-diff',challenge.diff_hash]);
 const accepted=await instance.dispatchFetch('https://broker.invalid/v1/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:envelope});assert.equal(accepted.status,200,await accepted.text());
 // The maintainer's dialog builds the catalogue on top of nothing published and signs it.
 ({payload:servedPayload,headers:servedHeaders}=await signViaDialog({bin:catalogueBin,temp,publishers:publisherList,rootId:'fixture-key',key:catalogue,items:[{issue:1,artifact,challenge,recommend:'approve'}]}));
 const before=await state();await frame.locator('#community-check').click();await frame.locator('#community-catalogue-status').filter({hasText:'Verified catalogue v1'}).waitFor();assert.deepEqual(await state(),before);await row(saved.id).getByText('In catalogue',{exact:true}).waitFor();await pair('06-in-catalogue','#community-shared-card');
 // The community update is a host update like a plugin one: a row here and a task in To do
 // too; it adds the reviewed line to the bundled profile instead of replacing it.
 await frame.locator('#community-updates [data-offer="mattermost"] .shield-offer').filter({hasText:'Mattermost update for chat.example'}).waitFor();
 await frame.locator('nav [data-tab="overview"]').click();
 const task=frame.locator('#todo-list .task:visible').filter({has:frame.locator('.task-title',{hasText:'Profile update for chat.example'})});await task.waitFor();
 assert.match(await task.locator('.task-detail').innerText(),/Mattermost · community update/);await task.locator('.task-go').click();
 const review=frame.locator('#profile-page .profile-review[data-profile="mattermost"][data-host="chat.example"]');await review.filter({hasText:'942151'}).waitFor();assert.deepEqual(await state(),before);
 assert.equal(await review.locator('h3').innerText(),'Mattermost profile update · chat.example');assert.match(await review.locator('.profile-summary').innerText(),/^\d+ new exceptions · 1 unchanged$/,'the old line has the scope of a bundled line');
 await pair('07-community-update-review','#profile-page');
 const updateCount=frame.locator('[data-count="updates"] strong'),menuStatus=frame.locator('#settings-menu [data-status="community"]');
 const reviewUpdates=frame.locator('#community-updates .shield-offer button');
 assert.equal(await updateCount.textContent(),'1');assert.equal(await menuStatus.textContent(),'Active · 1 update');assert.deepEqual(await reviewUpdates.allTextContents(),['Review update']);
 const communityUnavailable=r=>r.fulfill({status:503,body:'Fixture: Community refresh unavailable'});
 await page.route('**/api/community',communityUnavailable);
 await review.getByRole('checkbox').check();await review.getByRole('button',{name:'Apply update',exact:true}).click();await review.locator('.inline-notice[role]').waitFor();const after=await state();assert.equal(after.hosts['chat.example'].profiles[0].version,bundledMM+1);assert.deepEqual(after.hosts['other.example'],before.hosts['other.example']);assert.equal(after.exceptions.some(e=>e.id==='old-profile'),false);
 assert.equal(await updateCount.textContent(),'0','a saved update clears the Community count even if Community refresh is unavailable');assert.equal(await menuStatus.textContent(),'Active');assert.equal(await reviewUpdates.count(),0);
 assert.match(await review.locator('.inline-notice[role="status"]').textContent(),/profile applied/);
 await page.unroute('**/api/community',communityUnavailable);
 const lines=after.exceptions.filter(e=>e.host==='chat.example'&&e.source===`profile:mattermost@${bundledMM+1}`);assert.ok(lines.some(e=>e.rule_id===942151&&e.argument==='json.message'),'the reviewed line');
 assert.ok(lines.length>40,`the bundled Mattermost lines stay (${lines.length})`);for(const m of ['PUT','PATCH','DELETE'])assert.ok(after.hosts['chat.example'].methods.includes(m),m);
 await frame.locator('#profile-back').click();
 // The reviewed line is now applied. Shield must keep the original exception
 // without queuing a new proposal or requiring the admin to opt it out.
 await openShield();await refresh();
 const covered=await waitItem(saved.id,e=>e.state==='local'&&e.reason==='Already in the app profile');
 assert.ok(!covered.body&&!covered.fingerprint&&!covered.excluded);
 assert.deepEqual(after.exceptions.find(e=>e.id===saved.id),saved);
 await row(saved.id).getByText('Local — Already in the app profile',{exact:true}).waitFor();
 // Add manual unknown / refused / waiting / future examples through the real UI.
 const add=async(name,path,host='chat.example',field='json.message')=>{await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-add').click();await frame.locator('#exception-manual').click();for(const [id,value] of Object.entries({'exception-rule':'942151','exception-host':host,'exception-path':path,'exception-method':'POST','exception-argument':field,'exception-reason':name}))await frame.locator('#'+id).fill(value);await frame.locator('#exception-never').check();await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});const ex=(await state()).exceptions.find(e=>e.reason===name);assert.ok(ex);return ex;};
 const future=await add('Never share before app recognition','/api/future','future.example');await openShield();await row(future.id).getByRole('button',{name:'Never share',exact:true}).click();await waitItem(future.id,e=>e.excluded);await refresh();assert.equal(await row(future.id).getByRole('button',{name:'Share',exact:true}).count(),0);await row(future.id).locator('> details > summary').click();
 // Exclusion masks the original reason, but the missing body and lack of an
 // applied/selected app now retain the picker. Choosing an app must not consent.
 await row(future.id).getByLabel('App (optional — without it this pattern stays local)').selectOption('immich');
 const futureEntry=await waitItem(future.id,e=>e.excluded&&!!e.body);assert.ok(futureEntry.excluded&&futureEntry.body);assert.equal(futureEntry.proposal.service,'immich');await refresh();await row(future.id).getByText('Local — you chose not to share',{exact:true}).waitFor();
 const unknown=await add('Unknown app example','/api/unknown','unknown.example');await openShield();await row(unknown.id).getByText('Local — App not recognised',{exact:true}).waitFor();await row(unknown.id).locator('> details > summary').click();await row(unknown.id).getByLabel('App (optional — without it this pattern stays local)').selectOption('immich');await waitItem(unknown.id,e=>!!e.body);await refresh();
 await row(unknown.id).getByRole('button',{name:"Don't share",exact:true}).click();await row(unknown.id).getByText('Local — you chose not to share',{exact:true}).waitFor();
 const refused=await add('Refused example','/api/refused');mode='reject';await openShield();let next=await waitItem(refused.id,e=>!!e.body);await tick(Math.max(next.next,queued.next+20));await waitItem(refused.id,e=>e.state==='failed');await refresh();await row(refused.id).getByText('Refused by the receiving service: HTTP 400',{exact:true}).waitFor();await pair('07-refused','#community-shared-card');
 mode='temporary';await row(refused.id).getByRole('button',{name:'Try again',exact:true}).click();next=await waitItem(refused.id,e=>e.state==='pending'&&e.attempts===0);await tick(next.next);// The queue reserves the try first (next = now + 30 s) and writes the server's Retry-After only after the answer;
// wait for that answer instead of reading the reservation. An ignored Retry-After leaves +30 s and times out here.
const waiting=await waitItem(refused.id,e=>e.state==='pending'&&e.attempts>0&&e.next>=next.next+120);const retryTiming={assertion:'waiting.next >= next.next + 120',next:next.next,waiting:waiting.next,delta_seconds:waiting.next-next.next,attempts:waiting.attempts};console.log(JSON.stringify({retry_timing:retryTiming}));assert.ok(waiting.next>=next.next+120,JSON.stringify(retryTiming));await refresh();await pair('08-waiting','#community-shared-card');
 await add('Tonight example','/api/tonight');await add('Privacy refusal','/api/private','chat.example','json.123');await openShield();await refresh();await pair('09-mixed-states','#community-shared-card');
 await frame.locator('#community-switch').uncheck();await frame.locator('#community-switch:enabled').waitFor();await pair('10-paused-mixed','#community-shared-card');
 const laterDate=new Date((waiting.next+86400)*1000);laterDate.setHours(0,0,0,0);await tick(Math.floor(laterDate.getTime()/1000));assert.equal((await get('/fixture/backlog')).added,35);
 await frame.locator('#community-switch').check();await frame.locator('#community-switch:enabled').waitFor();await refresh();
 assert.equal((await community()).entries.find(e=>e.exception_id==='backlog-34').display_state,'Later night');
 await pair('11-tonight','#community-queue > li[data-exception="backlog-0"]');await pair('12-later-night','#community-queue > li[data-exception="backlog-34"]');
 await frame.locator('[data-tab="overview"]').click();await frame.locator('#community-overview-notice').waitFor();assert.match(await frame.locator('#community-overview-notice').innerText(),/patterns? queued for (tonight|.*night)/);await pair('13-overview-plural','#community-overview-notice');await openShield();
 await frame.locator('#community-switch').uncheck();await frame.locator('#community-switch:enabled').waitFor();
 await add('Off save example','/api/off-save','off-save.example');
 await frame.locator('#exceptions').getByText(/Sharing is off; nothing is sent while it stays off\./).waitFor();
 await pair('14-save-message-off','#exceptions');
 assert.equal(githubWrites,1);assert.equal(errors.length,0,errors.join('\n'));assert.equal(overflow,0);
 console.log(JSON.stringify({steps:steps.length,page_errors:errors.length,mobile_overflow_px:overflow,github_mock_writes:githubWrites,result:'PASS'}));
}catch(e){errors.push(e.stack);console.error(e);process.exitCode=1;}finally{
 if(browser)await browser.close();if(fixture){fixture.kill('SIGTERM');await new Promise(r=>fixture.exitCode!==null?r():fixture.once('exit',r));}
 await writeFile(join(output,'fixture.log'),fixtureLog.join(''));await writeFile(join(output,'journey.json'),JSON.stringify({steps,page_errors:errors,mobile_overflow_px:overflow,github_mock_writes:githubWrites},null,2));await new Promise(r=>bridge.close(r));await instance.dispose();await rm(temp,{recursive:true,force:true});
}
