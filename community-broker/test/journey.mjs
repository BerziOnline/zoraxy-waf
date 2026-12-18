// Local end-to-end acceptance: real plugin handlers/UI + workerd + mock GitHub.
// All keys are generated for this run. No account API is contacted.
import assert from 'node:assert/strict';
import { Miniflare } from 'miniflare';
import { createServer } from 'node:http';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { readFile, writeFile, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { spawn, spawnSync } from 'node:child_process';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { canonical, fingerprint } from '../src/contract.mjs';
const require = createRequire(import.meta.url);
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const [fixtureBin, catalogueBin, output] = process.argv.slice(2).map(x => resolve(x));
await mkdir(output,{recursive:true});
const temp=await mkdtemp(join(tmpdir(),'community-journey-'));
const approval=generateKeyPairSync('ed25519'), catalogue=generateKeyPairSync('ed25519');
const rawKey=k=>k.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
// The catalogue key is the root key the fixture pins (id fixture-key); it signs
// the publisher list, which names the approval key and itself.
const publisherList={list:{publishers:{approver:rawKey(approval.publicKey),'fixture-key':rawKey(catalogue.publicKey)},schema:'waf-profile-publishers/v1',version:1},root_key:'fixture-key'};
publisherList.signature=sign(null,Buffer.from('waf-profile-publishers/v1\n'+canonical(publisherList.list)),catalogue.privateKey).toString('base64');
const issues=new Map();let githubWrites=0, mode='reject', servedPayload=null, servedHeaders=null, instance,fixture,browser;
const errors=[],steps=[];let overflow=0,submitted='';
const hash=b=>createHash('sha256').update(b).digest('hex');
const run=(cmd,args)=>{const r=spawnSync(cmd,args,{encoding:'utf8',env:{...process.env,WRANGLER_SEND_METRICS:'false'}});assert.equal(r.status,0,`${cmd}: ${r.stderr} ${r.stdout}`);return r.stdout;};
instance=new Miniflare({modules:true,modulesRules:[{type:'ESModule',include:['**/*.js'],fallthrough:true}],scriptPath:resolve('.dry-run/worker.js'),compatibilityDate:'2026-07-30',bindings:{ENABLED:'true',GITHUB_REPO:'example/private-intake',GITHUB_TOKEN:'synthetic-test-token',RATE_KEY:'synthetic-rate-key-of-at-least-32-characters',AUDIENCE:'test-broker-instance',PUBLISHER_LIST:JSON.stringify(publisherList)},durableObjects:{INTAKE:{className:'Intake',useSQLite:true}},durableObjectsPersist:join(temp,'do'),outboundService:async req=>{
 const u=new URL(req.url);assert.equal(u.origin,'https://api.github.com');
 if(u.pathname==='/repos/example/private-intake')return Response.json({private:true,full_name:'example/private-intake'});
 if(req.method==='POST'){githubWrites++;const v={number:githubWrites,...await req.json()};issues.set(v.number,v);return Response.json(v,{status:201});}
 const issue=issues.get(Number(u.pathname.split('/').pop()));return issue?Response.json(issue):new Response(null,{status:404});
}});
const bridge=createServer(async(req,res)=>{try{
 if(req.url==='/catalogue'){if(!servedPayload){res.writeHead(503);res.end();return;}res.writeHead(200,{'Content-Type':'application/json',...servedHeaders});res.end(servedPayload);return;}
 if(req.url!=='/v1/proposals'){res.writeHead(404);res.end();return;}
 const chunks=[];for await(const c of req)chunks.push(c);const body=Buffer.concat(chunks).toString();
 if(mode==='reject'){res.writeHead(400);res.end();return;}
 if(mode==='temporary'){res.writeHead(503);res.end();return;}
 submitted=body;
 const r=await instance.dispatchFetch('https://broker.invalid/v1/proposals',{method:'POST',headers:{'Content-Type':'application/json','CF-Connecting-IP':'192.0.2.10'},body});
 res.writeHead(r.status,Object.fromEntries(r.headers));res.end(await r.text());
}catch(e){errors.push('bridge: '+e.message);res.writeHead(500);res.end();}});
await new Promise(r=>bridge.listen(0,'127.0.0.1',r));
const address=join(temp,'address.json'), fixtureLog=[];
try {
 fixture=spawn(fixtureBin,['-test.run=^TestCommunityBrowserFixture$','-test.v'],{env:{...process.env,WAF_COMMUNITY_FIXTURE_ADDRESS:address,WAF_COMMUNITY_FIXTURE_BROKER:`http://127.0.0.1:${bridge.address().port}`,WAF_COMMUNITY_FIXTURE_PUBLIC_KEY:rawKey(catalogue.publicKey)},stdio:['ignore','pipe','pipe']});
 fixture.stdout.on('data',b=>fixtureLog.push(String(b)));fixture.stderr.on('data',b=>fixtureLog.push(String(b)));
 let url;for(let i=0;i<600;i++){try{url=JSON.parse(await readFile(address,'utf8')).url;break;}catch{}if(fixture.exitCode!==null)throw Error(fixtureLog.join(''));await new Promise(r=>setTimeout(r,100));}assert.ok(url,'fixture ready');
 browser=await chromium.launch({headless:true,chromiumSandbox:false});
 const page=await browser.newPage({viewport:{width:1280,height:1000}});page.on('pageerror',e=>errors.push(e.message));
 await page.goto(url+'/wrapper');let frame=await (await page.waitForSelector('#plugin')).contentFrame();
 assert.equal(await page.locator('#plugin').getAttribute('sandbox'),'allow-scripts allow-same-origin');
 const shot=async name=>{await page.screenshot({path:join(output,name+'.png'),fullPage:true});overflow=Math.max(overflow,await frame.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth)));steps.push(name);};
 const state=async()=>{const r=await page.request.get(url+'/ui/api/state');assert.equal(r.status(),200);return (await r.json()).config;};
 const community=async()=>{const r=await page.request.get(url+'/ui/api/community');assert.equal(r.status(),200);return r.json();};
 await frame.locator('#notice').waitFor({state:'hidden'});
 await frame.locator('[data-tab="community"]').click();await frame.locator('#community-consent-field').waitFor();assert.equal(await frame.locator('#community-consent').isChecked(),false);assert.equal((await community()).enabled,false);assert.equal(githubWrites,0);await shot('01-default-off');
 const measurements=[];
 const pair=async(name,anchor)=>{for(const width of [1280,390]){
  await page.setViewportSize({width,height:1000});await frame.locator(anchor).evaluate(el=>el.scrollIntoView({block:'start'}));await shot(`${name}-${width}`);
  const cards=await frame.locator('#community > .card').evaluateAll(nodes=>nodes.map(n=>({id:n.id,width:n.getBoundingClientRect().width,left:n.getBoundingClientRect().left})));
  assert.equal(cards.length,3);assert.ok(cards.every(n=>Math.abs(n.width-cards[0].width)<1 && Math.abs(n.left-cards[0].left)<1),JSON.stringify(cards));
  const targets=await frame.locator('#community button:visible, #community summary:visible, #community select:visible, #community input:not([type="checkbox"]):visible, #community-consent-field:visible').evaluateAll(nodes=>nodes.map(n=>({text:n.textContent,height:n.getBoundingClientRect().height,width:n.getBoundingClientRect().width})));
  assert.ok(targets.every(n=>n.height>=44&&n.width>=44),JSON.stringify(targets));
  const checkbox=await frame.locator('#community-consent').evaluate(n=>({width:n.getBoundingClientRect().width,height:n.getBoundingClientRect().height}));
  if(await frame.locator('#community-consent-field').isVisible())assert.ok(checkbox.width>=24&&checkbox.height>=24);
  const disabledStyle=await frame.locator('#community-submit').evaluate(n=>{const s=getComputedStyle(n);return {color:s.color,background:s.backgroundColor,opacity:s.opacity};});
  if(await frame.locator('#community-submit').isDisabled()){
   const luminance=rgb=>rgb.match(/\d+/g).slice(0,3).map(Number).map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;}).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);
   const a=luminance(disabledStyle.color),b=luminance(disabledStyle.background);disabledStyle.contrast=(Math.max(a,b)+.05)/(Math.min(a,b)+.05);
   assert.ok(disabledStyle.contrast>=4.5,JSON.stringify(disabledStyle));assert.equal(disabledStyle.opacity,'1');
  }
  measurements.push({name,width,cards,targets,checkbox,disabledStyle});
 }await page.setViewportSize({width:1280,height:1000});};
 // Start from a real Learning finding, then explicitly save its exception.
 await frame.locator('[data-tab="learning"]').click();await frame.getByRole('button',{name:'Exception for 942151…',exact:true}).click();
 assert.equal(await frame.locator('#exception-rule').inputValue(),'942151');assert.equal(await frame.locator('#exception-host').inputValue(),'chat.example');assert.equal(await frame.locator('#exception-path').inputValue(),'/api/v4/posts');assert.equal(await frame.locator('#exception-method').inputValue(),'POST');assert.equal(await frame.locator('#exception-argument').inputValue(),'json.message');assert.equal((await community()).entries.length,0);assert.equal(githubWrites,0);await shot('01b-finding-draft-no-submission');
 await frame.locator('#exception-reason').fill('Local private reason not for publication');await frame.locator('#exception-never').check();
 await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});
 const saved=(await state()).exceptions.find(x=>x.host==='chat.example' && x.id!=='old-profile');assert.ok(saved);assert.equal(githubWrites,0);
 await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-list tbody tr').filter({hasText:'Local private reason not for publication'}).getByRole('button',{name:'Prepare community rule',exact:true}).click();await frame.locator('#community-summary-rules').filter({hasText:'942151'}).waitFor();assert.equal(await frame.locator('#community-exception').inputValue(),saved.id);
 const pretty=await frame.locator('#community-preview-body').textContent(), preview=canonical(JSON.parse(pretty));
 assert.equal(pretty,JSON.stringify(JSON.parse(preview),null,2));assert.notEqual(pretty,preview);assert.equal(preview.includes('chat.example'),false);assert.equal(preview.includes('private'),false);assert.equal(await frame.locator('#community-submit').isDisabled(),true);
 assert.match(await frame.locator('#community-chosen').innerText(),/chat.example.*942151.*POST \/api\/v4\/posts.*json.message/);
 assert.match(await frame.locator('#community-send-reason').innerText(),/Tick/);
 assert.equal(await frame.locator('#community-provider').isVisible(),false);
 assert.equal(await frame.locator('#community-retry-hint').isVisible(),false);
 assert.equal(await frame.locator('#community-queue > li').innerText(),'No shared rules yet.');
 assert.match(await frame.locator('#community-consent-name').innerText(),/^Share with the community \(via 127\.0\.0\.1:\d+\)$/);
 await frame.locator('#community-consent-name').click();assert.equal(await frame.locator('#community-consent').isChecked(),true);
 await frame.locator('#community-consent-name').click();assert.equal(await frame.locator('#community-consent').isChecked(),false);
 await pair('02-disabled-send','#community-consent-field');
 const hide=frame.locator('[data-part="2"]');
 await hide.click();await frame.locator('#community-segments [data-part="2"][aria-pressed="true"]').waitFor();
 assert.equal(await hide.textContent(),'* hidden');assert.equal(await hide.getAttribute('aria-label'),'Hide part 2 of the path');assert.equal(await frame.locator('#community-segments').textContent(),'/api/* hidden/posts');
 assert.equal(JSON.parse(await frame.locator('#community-preview-body').textContent()).path,'/api/*/posts');
 await pair('02b-hidden-summary','#community-summary');
 await frame.locator('#community-exact summary').click();await pair('02c-exact-text','#community-exact');
 await hide.click();await frame.locator('#community-segments [data-part="2"][aria-pressed="false"]').waitFor();assert.equal(await frame.locator('#community-segments').textContent(),'/api/v4/posts');assert.equal(canonical(JSON.parse(await frame.locator('#community-preview-body').textContent())),preview);
 await frame.locator('#community-consent').check();
 // Failed consent must not submit or claim success. Then the same single action succeeds.
 let submitCalls=0;page.on('request',r=>{if(r.url().endsWith('/api/community/submit'))submitCalls++;});
 await page.route('**/api/community/consent',r=>r.fulfill({status:503,body:'Consent could not be saved.'}));
 await frame.locator('#community-submit').click();await frame.locator('#community-message').filter({hasText:'Consent could not be saved'}).waitFor();assert.equal(submitCalls,0);assert.equal((await community()).enabled,false);assert.equal((await community()).entries.length,0);
 await page.unroute('**/api/community/consent');
 // If enqueue fails after consent, consent remains saved but success is not claimed.
 await page.route('**/api/community/submit',r=>r.fulfill({status:503,body:'Rule could not be queued.'}));
 await frame.locator('#community-submit').click();await frame.locator('#community-message').filter({hasText:'Rule could not be queued'}).waitFor();assert.equal((await community()).enabled,true);assert.equal((await community()).entries.length,0);
 await page.unroute('**/api/community/submit');
 await frame.locator('#community-submit').click();await frame.locator('.community-badge').filter({hasText:'Waiting to send'}).waitFor();await shot('03-queued');
 await page.reload();frame=await (await page.waitForSelector('#plugin')).contentFrame();await frame.locator('#notice').waitFor({state:'hidden'});await frame.locator('[data-tab="community"]').click();await frame.locator('#community-stop').waitFor();assert.equal((await community()).enabled,true);assert.equal(await frame.locator('#community-consent-field').isVisible(),false);
 for(let i=0;i<100;i++){if((await community()).entries[0]?.state==='failed')break;await new Promise(r=>setTimeout(r,100));}
 await frame.locator('#community-refresh').click();await frame.locator('.community-badge').filter({hasText:/^Failed$/}).waitFor();await shot('04-visible-failure');assert.equal(await frame.locator('#community-retry-hint').isVisible(),true);
 await frame.locator('#community-stop').click();await frame.locator('#community-queue').filter({hasText:'No shared rules'}).waitFor();assert.equal((await community()).entries.length,0);assert.equal((await community()).enabled,false);await shot('05-opt-out-cancelled');
 mode='temporary';await frame.locator('#community-exception').selectOption(saved.id);await frame.locator('#community-summary').waitFor();await frame.locator('#community-consent').check();await frame.locator('#community-submit').click();
 for(let i=0;i<150;i++){if((await community()).entries[0]?.attempts>0)break;await new Promise(r=>setTimeout(r,100));}
 await frame.locator('#community-refresh').click();await frame.locator('.community-badge').filter({hasText:'Failed, retrying'}).waitFor();assert.equal((await community()).entries[0].state,'pending');
 await frame.locator('#community-stop').click();await frame.locator('#community-queue').filter({hasText:'No shared rules'}).waitFor();assert.equal((await community()).entries.length,0);
 // Hold the real submit response until delivery completes to cover immediate success too.
 mode='ok';await page.route('**/api/community/submit',async route=>{
  const response=await route.fetch();
  for(let i=0;i<150;i++){if((await community()).entries[0]?.state==='sent')break;await new Promise(r=>setTimeout(r,100));}
  await route.fulfill({response});
 });
 await frame.locator('#community-consent').check();await frame.locator('#community-submit').click();
 await frame.locator('#community-message').filter({hasText:'Sent. A maintainer reviews it before anything is published.'}).waitFor();
 assert.equal(await frame.locator('#community-send-reason').textContent(),'');
 await page.unroute('**/api/community/submit');
 for(let i=0;i<150;i++){if((await community()).entries[0]?.state==='sent')break;await new Promise(r=>setTimeout(r,100));}
 await frame.locator('#community-refresh').click();await frame.locator('.community-badge').filter({hasText:/^Sent$/}).waitFor();assert.equal(submitted,preview);assert.equal(githubWrites,1);
 // Display formatting never changes canonical outgoing bytes or fingerprint.
 assert.equal((await community()).entries[0].fingerprint,await fingerprint(JSON.parse(preview)));
 assert.equal(await frame.locator('#community-submit').isDisabled(),true);assert.equal(await frame.locator('#community-submit').innerText(),'Sent');
 assert.equal(await frame.locator('#community-retry-hint').isVisible(),false);
 await frame.locator('#community-message').filter({hasText:'Sent. A maintainer reviews it before anything is published.'}).waitFor();
 assert.equal(await frame.locator('#community-send-reason').textContent(),'');
 await pair('06-sent-button','#community-submit');
 await pair('06-sent-status','#community-shared-card');
 await frame.locator('#community-exception').selectOption('');
 await frame.locator('#community-summary').waitFor({state:'hidden'});
 await frame.locator('#community-exception').selectOption(saved.id);
 await frame.locator('#community-send-reason').filter({hasText:'This rule was already sent. Choose another rule or change the preview.'}).waitFor();
 assert.equal(await frame.locator('#community-message').textContent(),'');
 assert.equal(await frame.locator('#community-submit').isDisabled(),true);
 steps.push('06b-single-success-and-later-already-sent');
 const proposal=JSON.parse(submitted), fp=await fingerprint(proposal);
 assert.equal((await instance.dispatchFetch('https://broker.invalid/v1/approved/'+fp)).status,404);
 const parts=issues.get(1).body.split('```json\n');const artifact=JSON.parse(parts[1].split('\n```')[0]);const challenge=JSON.parse(parts[2].split('\n```')[0]);
 await writeFile(join(temp,'artifact.json'),canonical(artifact));await writeFile(join(temp,'challenge.json'),canonical(challenge));await writeFile(join(temp,'approval.pem'),approval.privateKey.export({type:'pkcs8',format:'pem'}));
 const envelope=run(process.execPath,['tools/sign-approval.mjs',join(temp,'artifact.json'),join(temp,'challenge.json'),'1',join(temp,'approval.pem'),'--approve-diff',challenge.diff_hash]);
 const accepted=await instance.dispatchFetch('https://broker.invalid/v1/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:envelope});assert.equal(accepted.status,200,await accepted.text());
 const approved=await instance.dispatchFetch('https://broker.invalid/v1/approved/'+fp);assert.equal(approved.status,200);assert.equal(await approved.text(),canonical(artifact));steps.push('07-exact-diff-signed-human-approval');
 // First catalogue uses a separately reviewed restricted baseline, not a silent
 // conversion of the broader bundled profile. The final replacement is reviewed again.
 const base={schema:'waf-profile-catalogue/v2',version:0,issued_at:0,profiles:[{schema_version:1,id:'mattermost',name:'Mattermost',version:3,homepage:'https://mattermost.com',detect:{paths:[]},methods:'website',exceptions:[]}]};
 const baseBytes=canonical(base);await writeFile(join(temp,'baseline.json'),baseBytes);await writeFile(join(temp,'envelope.json'),envelope);await writeFile(join(temp,'publishers.json'),canonical(publisherList));
 const prepare=run(catalogueBin,['prepare','-input',join(temp,'baseline.json'),'-approve-sha256',hash(baseBytes),'-artifact',join(temp,'artifact.json'),'-approval',join(temp,'envelope.json'),'-audience','test-broker-instance','-publishers',join(temp,'publishers.json'),'-version','1','-out',join(temp,'catalogue.json')]);
 servedPayload=await readFile(join(temp,'catalogue.json'));await writeFile(join(temp,'catalogue.pem'),catalogue.privateKey.export({type:'pkcs8',format:'pem'}));
 const signing=run(catalogueBin,['sign','-input',join(temp,'catalogue.json'),'-approve-sha256',hash(servedPayload),'-key',join(temp,'catalogue.pem'),'-key-id','fixture-key','-out',join(temp,'headers.json')]);servedHeaders=JSON.parse(await readFile(join(temp,'headers.json'),'utf8'));
 await writeFile(join(output,'operator-tool.log'),prepare+signing);steps.push('08-catalogue-prepared-and-signed-offline');
 const before=await state();await frame.locator('#community-check').click();await frame.locator('#community-catalogue-status').filter({hasText:'Verified catalogue v1'}).waitFor();assert.deepEqual(await state(),before);await shot('09-verified-update-no-policy-change');
 await frame.getByLabel('Mattermost update host').selectOption('chat.example');await frame.getByRole('button',{name:'Preview update for this host'}).click();await frame.locator('#community-profile-review').filter({hasText:'942151'}).waitFor();assert.match(await frame.locator('#community-profile-review').innerText(), /Remove these exceptions[\s\S]*resume checking[\s\S]*933210/);assert.deepEqual(await state(),before);
 await frame.getByRole('button',{name:'Keep current policy',exact:true}).click();assert.deepEqual(await state(),before);
 await frame.getByRole('button',{name:'Preview update for this host'}).click();await frame.locator('#community-profile-review .profile-review').waitFor();
 const review=frame.locator('#community-profile-review');await review.evaluate(el=>el.scrollIntoView({block:'start'}));await shot('10-host-preview');
 await page.setViewportSize({width:390,height:1000});await review.evaluate(el=>el.scrollIntoView({block:'start'}));await shot('11-mobile-preview');
 const apply=review.getByRole('button',{name:'Apply profile',exact:true});await apply.scrollIntoViewIfNeeded();await shot('11b-mobile-apply-keep');
 assert.match(await review.innerText(), /Exceptions after Apply/);
 const targets=await review.locator('button').evaluateAll(buttons=>buttons.map(b=>({height:b.getBoundingClientRect().height,text:b.textContent})));
 assert.ok(targets.every(b=>b.height>=44),JSON.stringify(targets));
 assert.equal(await review.getByRole('button',{name:'Keep current policy',exact:true}).isVisible(),true);
 await page.setViewportSize({width:1280,height:1000});
 await frame.locator('#community-profile-review').getByRole('button',{name:'Apply profile',exact:true}).click();await frame.locator('#community-profile-review').filter({hasText:'profile applied'}).waitFor();
 const after=await state();assert.equal(after.hosts['chat.example'].profiles[0].version,4);assert.deepEqual(after.exceptions.find(e=>e.id==='other'),before.exceptions.find(e=>e.id==='other'));assert.deepEqual(after.hosts['other.example'],before.hosts['other.example']);assert.ok(after.exceptions.find(e=>e.id===saved.id));assert.equal(after.exceptions.some(e=>e.id==='old-profile'),false);await shot('12-explicit-host-apply');
 // A signed removal is a notice only, never an exception deletion.
 const removedCatalogue={schema:'waf-profile-catalogue/v2',version:2,issued_at:Math.floor(Date.now()/1000),profiles:[],publishers:publisherList};
 servedPayload=Buffer.from(canonical(removedCatalogue));await writeFile(join(temp,'removed.json'),servedPayload);
 run(catalogueBin,['sign','-input',join(temp,'removed.json'),'-approve-sha256',hash(servedPayload),'-key',join(temp,'catalogue.pem'),'-key-id','fixture-key','-out',join(temp,'removed-headers.json')]);servedHeaders=JSON.parse(await readFile(join(temp,'removed-headers.json'),'utf8'));
 await frame.locator('#community-check').click();await frame.locator('#community-catalogue-status').filter({hasText:'Verified catalogue v2'}).waitFor();await frame.locator('#community-updates').filter({hasText:'is not offered in this catalogue'}).waitFor();await frame.locator('#community-updates').filter({hasText:'the new-service profile is not offered'}).waitFor();assert.deepEqual(await state(),after);assert.equal(await frame.locator('#community-profile-review .profile-review').count(),0);await shot('13-removal-notice-keeps-policy');
 servedPayload=Buffer.from('{}');await frame.locator('#community-check').click();await frame.locator('#community-catalogue-status').filter({hasText:'No currently verified'}).waitFor();assert.deepEqual(await state(),after);assert.equal(await frame.locator('#community-updates').innerText(),'');await shot('14-corrupt-download-unavailable');
 assert.equal(await frame.locator('#community-shared-card').innerText().then(t=>/Catalogue (?:verification|check) failed/i.test(t)),false);
 assert.equal(await frame.locator('#community-share-card').innerText().then(t=>/Catalogue (?:verification|check) failed/i.test(t)),false);
 assert.match(await frame.locator('#community-status').innerText(),/(?:verification|check) failed/i);
 await pair('14b-updates','#community-updates-card');
 // An exact future Immich example may be saved locally but is not silently
 // promoted into the finite sharing policy. Exercise the visible rejection.
 await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-add').click();
 await frame.locator('#exception-rule').fill('942220');await frame.locator('#exception-host').fill('other.example');await frame.locator('#exception-path').fill('/api/download/info');await frame.locator('#exception-method').fill('POST');await frame.locator('#exception-argument').fill('json.123');await frame.locator('#exception-reason').fill('Synthetic local-only scope');await frame.locator('#exception-never').check();await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});
 const localOnly=(await state()).exceptions.find(x=>x.rule_id===942220);assert.ok(localOnly);
 await frame.locator('[data-tab="community"]').click();await frame.locator('#community-exception').selectOption(localOnly.id);await frame.locator('#community-service').selectOption('immich');await frame.locator('#community-refusal-cause').filter({hasText:'The field name contains private data.'}).waitFor();assert.equal(await frame.locator('#community-submit').isDisabled(),true);assert.equal(await frame.locator('#community-preview-body').textContent(),'');assert.equal(await frame.locator('#community-summary').isVisible(),false);assert.equal(githubWrites,1);assert.equal((await community()).entries.length,1);await pair('15-refusal','#community-refusal');
 assert.equal(await frame.locator('#community-send-reason').innerText(),'Choose another rule to share.');
 assert.equal((await frame.locator('#community-share-card').innerText()).includes('Choose a rule and check its preview first.'),false);
 // Body form is automatic: no content-type input or label-specific refusal.
 await frame.locator('[data-tab="exceptions"]').click();await frame.locator('#exception-add').click();
 await frame.locator('#exception-rule').fill('920420');await frame.locator('#exception-host').fill('other.example');await frame.locator('#exception-path').fill('/api/auth/validateToken');await frame.locator('#exception-method').fill('POST');await frame.locator('#exception-argument').fill('');await frame.locator('#exception-reason').fill('Synthetic body form scope');await frame.locator('#exception-never').check();await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});
 const mediaRule=(await state()).exceptions.find(e=>e.reason==='Synthetic body form scope');assert.ok(mediaRule);
 await frame.locator('[data-tab="community"]').click();await frame.locator('#community-exception').selectOption(mediaRule.id);await frame.locator('#community-service').selectOption('immich');
 await frame.locator('#community-summary-scope').filter({hasText:'Any content-type label is accepted. The content itself is still checked as JSON or form data; anything else stays blocked.'}).waitFor();assert.equal(await frame.locator('#community-field-hint').isHidden(),true);assert.equal(await frame.locator('#community-summary-rules-label').textContent(),'Rule');
 assert.equal(await frame.locator('#community-media').count(),0);
 const bodyForm=JSON.parse(await frame.locator('#community-preview-body').textContent());assert.equal(bodyForm.protocol,'body-form');assert.equal(bodyForm.media_type,undefined);
 await pair('16-body-form-share','#community-summary');
 // A real-shaped focalboard finding creates one reusable field scope locally.
 await frame.locator('[data-tab="learning"]').click();await frame.getByRole('button',{name:'Exception for 932370…',exact:true}).click();
 assert.equal(await frame.locator('#exception-argument').inputValue(),'json.*.title');
 await frame.locator('#exception-reason').fill('Focalboard title scope');await frame.locator('#exception-never').check();await frame.getByRole('button',{name:'Save exception',exact:true}).click();await frame.locator('#exception-editor').waitFor({state:'hidden'});
 const focal=(await state()).exceptions.find(e=>e.reason==='Focalboard title scope');assert.equal(focal.argument,'json.*.title');
 await frame.locator('[data-tab="community"]').click();await frame.locator('#community-exception').selectOption(focal.id);await frame.locator('#community-service').selectOption('mattermost');await frame.locator('#community-summary-field').filter({hasText:'json.*.title'}).waitFor();await frame.locator('#community-field-hint').filter({hasText:'* stands for any number or ID at that place.'}).waitFor({state:'visible'});
 await pair('17-focalboard-share','#community-summary');
 await frame.locator('#community-exception').selectOption(saved.id);await frame.locator('#community-summary').waitFor();
 assert.equal(JSON.parse(await frame.locator('#community-preview-body').textContent()).media_type,undefined);
 // Toggle, then inspect the actual submission payload: new fingerprint and no hidden stale media type.
 await frame.locator('[data-part="2"]').click();await frame.locator('[data-part="2"][aria-pressed="true"]').waitFor();
 const toggled=canonical(JSON.parse(await frame.locator('#community-preview-body').textContent()));
 let outgoing;
 await page.route('**/api/community/submit',async r=>{outgoing=r.request().postDataJSON();await r.fulfill({status:503,body:'Synthetic capture only'});});
 await frame.locator('#community-submit').click();await frame.locator('#community-message').filter({hasText:'Synthetic capture only'}).waitFor();
 assert.equal(outgoing.fingerprint,await fingerprint(JSON.parse(toggled)));assert.notEqual(outgoing.fingerprint,fp);assert.deepEqual(outgoing.hide,[2]);assert.equal(outgoing.media_type,undefined);
 await page.unroute('**/api/community/submit');
 await writeFile(join(output,'measurements.json'),JSON.stringify(measurements,null,2));
 await frame.locator('#community-stop').click();await frame.locator('#community-consent-field').waitFor();assert.equal((await community()).enabled,false);assert.equal((await community()).entries[0].state,'sent');assert.equal(githubWrites,1);
 assert.equal(errors.length,0);assert.equal(overflow,0);
 console.log(JSON.stringify({steps:steps.length,page_errors:errors.length,mobile_overflow_px:overflow,github_mock_writes:githubWrites,result:'PASS'}));
} catch(e){errors.push(e.stack);console.error(e);process.exitCode=1;} finally {
 if(browser)await browser.close();
 if(fixture){fixture.kill('SIGTERM');await new Promise(r=>fixture.exitCode!==null?r():fixture.once('exit',r));}
 await writeFile(join(output,'fixture.log'),fixtureLog.join(''));await writeFile(join(output,'journey.json'),JSON.stringify({steps,page_errors:errors,mobile_overflow_px:overflow,github_mock_writes:githubWrites},null,2));
 await new Promise(r=>bridge.close(r));await instance.dispose();await rm(temp,{recursive:true,force:true});
}
