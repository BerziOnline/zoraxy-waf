'use strict';
// Adding an exception: a page of its own, from the blocked request to the saved scope.
const assert=require('node:assert/strict'),fs=require('node:fs'),{spawn}=require('node:child_process');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const out=process.argv[2]||'build-dev/exception-wizard';fs.mkdirSync(out,{recursive:true});
const ago=m=>new Date(Date.now()-m*60000).toISOString(),host='site-000.example';
const request=(path,checks,more={})=>({host,method:'POST',path,action:'blocked',mode:'block',count:1,blocked:1,open:1,local:0,last:ago(5),last_id:'0'.repeat(16),checks:checks.map(([rule_id,argument])=>({rule_id,argument,count:1,last:ago(5)})),...more});
const field='json.form.pages.first.answers.*.text';
const seen={since:ago(60*24*30),built:ago(0),revision:1,total:5,truncated:false,hosts:[{host,requests:4},{host:'site-002.example',requests:1}],requests:[
 request('/feedback/northwind/submit',[[941160,field]]),
 request('/wiki/pages/save',[[941100,'json.body'],[933160,'json.body'],[942100,'json.title']],{last:ago(20),local:1}),
 request('/safe/entry',[[942151,'title']],{last:ago(25),local:1,host:'site-002.example'}),
 request('/probe',[[930120,'q']],{last:ago(30),tests:1}),request('/done',[[942100,'q']],{last:ago(40),open:0})]};
(async()=>{
 const fx=spawn('python3',['tests/ui_fixture.py'],{env:{...process.env,WAF_STORED_SETTINGS:'review'},stdio:['ignore','pipe','inherit']});
 await new Promise((ok,no)=>{fx.stdout.on('data',c=>String(c).includes('UI fixture ready')&&ok());fx.once('exit',no);});
 const b=await chromium.launch({chromiumSandbox:false}),errors=[];let failed=null,p;
 try{
  p=await b.newPage({viewport:{width:1280,height:900}});p.on('pageerror',e=>errors.push(e.message));
  const base='http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/',$=s=>p.locator(s),text=s=>$(s).innerText(),tab=id=>$(`nav [data-tab=${id}]`).click();
  const cfg=()=>p.evaluate(async()=>(await(await fetch('api/state')).json()).config),shot=n=>p.screenshot({path:`${out}/${n}.png`,fullPage:true});
  await p.goto(base);await $('#notice').waitFor({state:'hidden'});
  // The real answer first: no client, no value, and it renders.
  const real=await p.evaluate(async()=>(await fetch('api/exceptions/seen')).text());assert.ok(JSON.parse(real).requests.length>0,'the fixture has blocked requests');assert.doesNotMatch(real,/client_ip|user_agent|"query"/);
  await tab('exceptions');const add=$('#exception-add');assert.equal(await add.evaluate(n=>n.tagName+' '+n.className),'BUTTON ui button');assert.ok((await add.boundingBox()).height>=44);await shot('desktop-1-exceptions');
  await add.click();await $('#wizard-requests .wizard-request').first().waitFor();await $('#wizard-back').click();
  assert.ok(await $('#exceptions').isVisible());

  await p.route('**/api/exceptions/seen*',r=>r.fulfill({json:seen}));await p.reload();await $('#notice').waitFor({state:'hidden'});await tab('exceptions');await add.click();
  // Step 1 alone on the page.
  for(const id of ['#exception-search','#exception-filter','#exception-hosts','#exception-list','#exception-editor'])assert.ok(await $(id).isHidden(),id);
  assert.equal(await $('nav [data-tab=exceptions]').getAttribute('aria-selected'),'true');assert.equal(await text('#wizard-step'),'Step 1 of 2 · Choose the request');
  const rows=$('#wizard-requests .wizard-request');await rows.first().waitFor();assert.equal(await rows.count(),3,'tests and allowed requests are hidden');assert.match(await text('#wizard-all-row'),/\(2\)$/);
  assert.match(await rows.first().innerText(),/POST \/feedback\/northwind\/submit[\s\S]*941160 · .+[\s\S]*json\.form\.pages\.first\.answers\.\*\.text[\s\S]*Blocked · 1 request/);await shot('desktop-2-step1');
  await $('#wizard-all').check();assert.equal(await rows.count(),5);await $('#wizard-all').uncheck();
  await $('#wizard-search').fill('html northwind');assert.equal(await rows.count(),1);await $('#wizard-search').fill('nothing like this');assert.match(await text('#wizard-state'),/No request matches/);await $('#wizard-search').fill('');
  await $('#wizard-host').selectOption('site-002.example');assert.equal(await rows.count(),1);await $('#wizard-host').selectOption('');

  // Step 2, filled in from the request.
  await rows.first().click();await $('#exception-editor').waitFor();assert.equal(await text('#wizard-step'),'Step 2 of 2 · Set what is allowed');
  for(const [id,v] of Object.entries({host,method:'POST',path:'/feedback/northwind/submit',rule:'941160',argument:field}))assert.equal(await $('#exception-'+id).inputValue(),v);
  assert.match(await text('#exception-rule-state'),/HTML Injection/);assert.match(await text('#exception-path-words'),/^Matches exactly/);await shot('desktop-3-step2');
  // Two taps widen it, and the page says so.
  await $('#exception-path-pieces button',{}).filter({hasText:/^northwind$/}).click();await $('#exception-field-pieces button').filter({hasText:/^text$/}).click();
  assert.equal(await $('#exception-path').inputValue(),'/feedback/*/submit');assert.equal(await $('#exception-argument').inputValue(),'json.form.pages.first.answers.*.*');
  const scope=await text('#exception-scope');for(const part of ['POST site-000.example/feedback/*/submit','json.form.pages.first.answers.*.*','Wider than the recorded request: any name in place of “northwind”; every field there instead of “text”.','Applies only to the host name site-000.example.'])assert.ok(scope.includes(part),part+' missing in: '+scope);
  const save=$('#exception-form button[type=submit]');assert.ok(!/primary/.test(await save.getAttribute('class')));assert.match(await text('#exception-advice'),/Check this first/);
  await p.waitForFunction(()=>!/Checking/.test(document.querySelector('#exception-stored').textContent));assert.doesNotMatch(await text('#exception-stored'),/Not checked/);await shot('desktop-4-widened');
  assert.match(await text('#exception-path-words'),/Wider than recorded: tap \* again for only “northwind”\.$/);
  // A second tap brings the name back.
  const star=$('#exception-path-pieces button[aria-pressed=true]');await star.click();assert.equal(await $('#exception-path').inputValue(),'/feedback/northwind/submit');await $('#exception-path-pieces button').filter({hasText:/^northwind$/}).click();

  // Entries survive the way back to the list; leaving the page asks.
  await $('#exception-reason').fill('Survey answers contain HTML');await $('#wizard-back').click();await rows.first().click();assert.equal(await $('#exception-reason').inputValue(),'Survey answers contain HTML');assert.equal(await $('#exception-path').inputValue(),'/feedback/*/submit');
  await tab('events');await $('#ask[open]').waitFor();await $('#ask-cancel').click();assert.ok(await $('#exception-editor').isVisible());assert.equal(await $('#exception-reason').inputValue(),'Survey answers contain HTML');
  // Enter never saves.
  const before=(await cfg()).revision;await $('#exception-reason').press('Enter');await p.waitForTimeout(300);assert.equal((await cfg()).revision,before);
  await save.click();await $('#exception-editor').waitFor({state:'hidden'});await $('#exceptions .inline-notice').filter({hasText:'Exception for rule 941160 on site-000.example saved.'}).waitFor();
  const saved=(await cfg()).exceptions.find(e=>e.reason==='Survey answers contain HTML');assert.deepEqual({rule_id:saved.rule_id,host:saved.host,method:saved.method,path:saved.path,path_syntax:saved.path_syntax,exact_host:saved.exact_host,argument:saved.argument},{rule_id:941160,host,method:'POST',path:'/feedback/*/submit',path_syntax:2,exact_host:true,argument:'json.form.pages.first.answers.*.*'});
  const days=(Date.parse(saved.expires_at)-Date.now())/864e5;assert.ok(days>364&&days<366);

  // By hand: live search with names, recent ones first, and free text still counts.
  await add.click();await $('#exception-manual').click();const rule=$('#exception-rule'),list=$('#exception-rule + .suggest-list');
  await rule.click();await p.waitForTimeout(400);{const box=await list.boundingBox();assert.ok(box.y+box.height<=900,'the whole list is in view');}assert.match(await list.locator('.suggest-group').first().innerText(),/^Blocked recently/);assert.match(await list.locator('[role=option]').first().innerText(),/941160 · /);await p.screenshot({path:`${out}/desktop-5-rule-list.png`});
  await rule.pressSequentially('html inj');assert.match(await list.locator('[role=option]').first().innerText(),/^941160 · /);await rule.press('ArrowDown');await rule.press('Enter');assert.equal(await rule.inputValue(),'941160');assert.ok(await list.isHidden());
  await $('#exception-host').fill(host);await $('#exception-path').click();assert.ok((await $('#exception-path + .suggest-list').innerText()).includes('/wiki/pages/save'));await p.screenshot({path:`${out}/desktop-6-path-list.png`});await $('#exception-path').press('Escape');
  await $('#exception-argument').click();assert.ok((await $('#exception-argument + .suggest-list').innerText()).includes(field));await $('#exception-argument').press('Escape');
  // The same exception again: no second one, the way to the saved one instead.
  await $('#exception-method').fill('POST');await $('#exception-path').fill('/feedback/*/submit');await $('#exception-argument').fill('json.form.pages.first.answers.*.*');await $('#exception-twin').filter({hasText:'This exception already exists'}).waitFor();assert.ok(await save.isHidden());
  await $('#exception-reason').fill('typed');await $('#exception-twin a, #exception-twin button').click();await $('#ask[open]').waitFor();await $('#ask-cancel').click();
  // Nothing recorded stands behind it: a tapped part is not "wider than recorded". The first tap right after typing counts.
  await $('#exception-path').fill('/shop/import/x');await $('#exception-path-pieces button').filter({hasText:/^import$/}).click();assert.match(await text('#exception-path-words'),/\. Tap \* again for only “import”\.$/);
  // A field the plugin does not accept with "*" is explained in words, before and at saving.
  await $('#exception-path').fill('/shop/import/x');await $('#exception-argument').fill('json.a1b2c3d4.*');await $('#exception-stored').filter({hasText:'Not checked: This field cannot be widened like that.'}).waitFor();
  await $('#exception-reason').fill('Typed by hand');await save.click();await $('#exception-argument-field + .inline-notice').filter({hasText:'This field cannot be widened like that.'}).waitFor();
  await $('#exception-argument').fill('2024');assert.doesNotMatch(await text('#exception-field-words'),/entry of a list/);await $('#exception-argument').fill('json.rows.7.note');assert.match(await text('#exception-field-words'),/7 is one entry of a list/);
  // Unknown values can be saved; no comparison without a method.
  let previews=0;p.on('request',r=>{if(r.url().includes('/exceptions/preview'))previews++;});
  await rule.fill('123456');assert.match(await text('#exception-rule-state'),/No rule 123456/);await $('#exception-host').fill('new.example');await $('#exception-method').fill('');await $('#exception-path').fill('/never/seen');await $('#exception-argument').fill('foo');await $('#exception-reason').fill('Typed by hand');await p.waitForTimeout(700);
  previews=0;await $('#exception-path').fill('/never/seen/x');await p.waitForTimeout(700);assert.equal(previews,0);assert.match(await text('#exception-stored'),/^Not compared with stored requests/);
  await save.click();await $('#exception-editor').waitFor({state:'hidden'});assert.ok((await cfg()).exceptions.some(e=>e.rule_id===123456&&e.host==='new.example'&&e.path==='/never/seen/x'&&e.argument==='foo'&&!e.method));

  // Several checks: nothing ticked at first, one field at a time can be widened.
  await tab('exceptions');await add.click();await rows.filter({hasText:'/wiki/pages/save'}).click();const groups=$('#exception-rule-list .rule-group');assert.equal(await groups.count(),2);assert.equal(await $('#exception-rule-list input:checked').count(),0);assert.equal(await text('#exception-scope'),'Tick at least one check.');
  await groups.first().locator('input').first().check();assert.equal(await save.innerText(),'Save 2 exceptions');assert.ok(await $('#exception-argument-field').isVisible());assert.doesNotMatch(await text('#exception-argument-help'),/Tap a part/);await shot('desktop-7-several');
  await groups.nth(1).locator('input').first().check();assert.ok(await $('#exception-argument-field').isHidden());assert.match(await text('#exception-field-note'),/one field only/);await $('#exception-cancel').click();assert.ok(await $('#exceptions').isVisible());
  // Own network and exactly as recorded: only then Save is the suggested button.
  await add.click();await rows.filter({hasText:'/safe/entry'}).click();assert.match(await save.getAttribute('class'),/primary/);assert.match(await text('#exception-advice'),/Suggested: Save/);
  // Anything beyond the recorded request takes the suggestion back, and says why.
  const plain=async why=>assert.doesNotMatch(await save.getAttribute('class'),/primary/,why);
  await $('#exception-method').fill('');await plain('any method');assert.match(await text('#exception-scope'),/any method instead of POST/);await $('#exception-method').fill('POST');assert.match(await save.getAttribute('class'),/primary/);
  await $('#exception-path').fill('');await plain('no path');await $('#exception-path').fill('/safe/entry');assert.match(await save.getAttribute('class'),/primary/);
  await $('#exception-rule').fill('949110');await plain('a rule that only evaluates others');assert.match(await text('#exception-scope'),/cannot be checked here/);await $('#exception-rule').fill('942100');await plain('another rule');await $('#exception-rule').fill('942151');
  await $('#exception-host').fill('site-000.example');await plain('another host');assert.match(await text('#exception-advice'),/no longer matches the request/);await $('#exception-host').fill('site-002.example');
  // Enter saves nothing, on the check box either; an error stands at its field.
  const rev=(await cfg()).revision;await $('#exception-never').press('Enter');await p.waitForTimeout(300);assert.equal((await cfg()).revision,rev);await save.click();await $('#exception-reason').locator('xpath=ancestor::div[contains(@class,"field")][1]/following-sibling::*[1]').filter({hasText:'Enter a reason'}).waitFor();await $('#exception-reason').fill('Own job, checked');await save.click();await $('#exception-editor').waitFor({state:'hidden'});await tab('exceptions');
  // Editing: everything is kept, and Save is never the suggestion.
  await $('#exception-search').fill('Survey answers contain HTML');await p.getByRole('link',{name:'Edit exception ›'}).first().click();assert.equal(await text('#exception-title'),'Edit exception for rule 941160');assert.ok(await $('#wizard-step').isHidden());await plain('editing');
  await $('#exception-reason').fill('Survey, checked');await save.click();await $('#exception-editor').waitFor({state:'hidden'});{const e=(await cfg()).exceptions.find(e=>e.id===saved.id);assert.deepEqual({...e,reason:''},{...saved,reason:''});assert.equal(e.reason,'Survey, checked');}
  // From a decision: one page, filled in, and back to the decision.
  await tab('hosts');await $('[data-tab=learning]').click();const decision=p.getByRole('link',{name:/^Exceptions? for/}).first();await decision.waitFor();await decision.click();await $('#exception-editor').waitFor();assert.ok(await $('#wizard-step').isHidden());assert.match(await text('#exception-evidence'),/^Lifetime totals/);
  await shot('desktop-9-decision');await $('#exception-cancel').click();assert.ok(await $('#learning').isVisible());
  // A decision the page calls app behaviour suggests Save, until its scope grows.
  await p.route('**/api/hosts',async r=>{const res=await r.fetch(),a=await res.json();for(const h of a.hosts)for(const f of h.findings||[])if(f.exception_path){f.rules=[{id:931120,argument:'json.message.link'}];f.rule_resolved=[false];f.exception_arguments=['json.message.link'];f.evidence={...f.evidence,samples:1,rfi_value_spaces:true,multi_family:false,unknown_multi_family:false};}await r.fulfill({response:res,json:a});});
  await p.reload();await $('#notice').waitFor({state:'hidden'});await tab('hosts');await $('[data-tab=learning]').click();await p.getByRole('link',{name:'Allow this field ›'}).first().click();await $('#exception-editor').waitFor();
  const suggested=async why=>assert.match(await save.getAttribute('class'),/primary/,why);await suggested('app behaviour, as recorded');
  await $('#exception-method').fill('');await plain('a decision for any method');assert.match(await text('#exception-scope'),/Wider than the recorded request: any method instead of POST/);await $('#exception-method').fill('POST');await suggested('POST again');
  for(const [box,part] of [['path',1],['field',1]]){const one=()=>$(`#exception-${box}-pieces .piece`).nth(part);await one().click();await plain(`${box} part ${part}`);assert.match(await text('#exception-scope'),/Wider than the recorded request: any name in place of/);await one().click();await suggested(`${box} as recorded again`);}
  await $('#exception-cancel').click();await p.unroute('**/api/hosts');

  // From a host page: that host only, and back to it.
  await tab('hosts');await $(`#host-list tr[data-host="${host}"] .host-link`).click();const own=$('#host-add-exception');assert.equal(await own.evaluate(n=>n.tagName),'BUTTON');assert.ok((await own.boundingBox()).width<260,'a button, not a bar');await shot('desktop-8-host');await own.click();
  assert.equal(await $('#wizard-host').inputValue(),host);assert.match(await $('#wizard-back').textContent(),/site-000\.example/);await $('#wizard-back').click();await $('#host-page').waitFor();assert.equal(await text('#host-form-title'),host);

  // The stored list is capped: a host page asks for its own requests at once.
  await p.unroute('**/api/exceptions/seen*');await p.route('**/api/exceptions/seen*',r=>{const own=new URL(r.request().url()).searchParams.get('host');return r.fulfill({json:{...seen,truncated:!own,total:900,hosts:[{host,requests:4},{host:'site-002.example',requests:1}],requests:own?seen.requests.filter(x=>x.host===own):seen.requests.filter(x=>x.host!==host)}});});
  await p.reload();await $('#notice').waitFor({state:'hidden'});await tab('exceptions');await add.click();await rows.first().waitFor();assert.equal(await rows.count(),1);await $('#wizard-back').click();
  await tab('hosts');await $(`#host-list tr[data-host="${host}"] .host-link`).click();await own.click();await rows.filter({hasText:'northwind'}).waitFor();await $('#wizard-back').click();
  await p.unroute('**/api/exceptions/seen*');await p.route('**/api/exceptions/seen*',r=>r.fulfill({json:seen}));

  // The review date: a page of its own, highlighted only where the list suggests extending.
  const line=await p.evaluate(async()=>{const c=(await(await fetch('api/state')).json()).config,e=c.exceptions.find(e=>e.reason==='Own job, checked');return e.id;});
  await p.route('**/api/decision-activity',async r=>{const res=await r.fetch(),a=await res.json();a.exceptions={...a.exceptions,[line]:new Date().toISOString()};await r.fulfill({response:res,json:a});});
  await p.reload();await $('#notice').waitFor({state:'hidden'});await tab('exceptions');await $('#exception-search').fill('Survey, checked');const change=$('#exception-list').getByRole('link',{name:'Change review date ›'});await change.click();
  for(const id of ['#exceptions','#wizard-step','#exception-where','#exception-which','#exception-reason-field','#exception-stored','#exception-twin'])assert.ok(await $(id).isHidden(),id);
  assert.equal(await text('#exception-title'),'Review date of the exception for rule 941160 on site-000.example');assert.match(await text('#exception-evidence'),/Review on /);assert.match(await text('#exception-scope'),/^Saving sets the review date of the exception for rule 941160 on site-000\.example to /);await shot('desktop-10-review-date');
  await plain('the list does not suggest extending');await $('#exception-never').check();await plain('no review date');assert.match(await text('#exception-scope'),/^Saving removes the review date/);
  await tab('events');await $('#ask[open]').filter({hasText:'Discard the new review date?'}).waitFor();await $('#ask-cancel').click();await $('#exception-cancel').click();assert.equal(await $('#exception-search').inputValue(),'Survey, checked','the list is as it was');assert.ok(await change.evaluate(n=>n===document.activeElement));

  // Two months left and still in use: extending is the suggestion, so is Save.
  const soon=new Date(Date.now()+60*864e5),stamp=new Date(soon-soon.getTimezoneOffset()*6e4).toISOString().slice(0,16);await $('#exception-search').fill('Own job, checked');await change.click();await $('#exception-expiry').fill(stamp);await save.click();await $('#exceptions .inline-notice').filter({hasText:'Saved: review date of the exception for rule 942151 on site-002.example is '}).waitFor();
  {const e=(await cfg()).exceptions.find(e=>e.id===line);assert.ok(Math.abs(Date.parse(e.expires_at)-soon)<12e4&&!e.no_expiry);}
  assert.ok(await $('#exceptions .inline-notice').getByRole('button',{name:'Undo'}).isVisible(),'a new date can be undone');
  await change.click();await suggested('still in use');await $('#exception-expiry').fill(stamp.replace(/^(\d{4}-\d\d-\d\d)T.*/,'$1T00:00'));await plain('earlier than now set');await $('#exception-expiry').fill(new Date(Date.now()+365*864e5).toISOString().slice(0,16));await suggested('later again');assert.match(await text('#exception-advice'),/Suggested: Save\s+It is still in use\./);await $('#exception-never').check();await plain('no review date');await $('#exception-never').uncheck();await $('#exception-cancel').click();

  // Phone and dark: nothing overflows, every target is large enough, contrast holds.
  const {measure}=require('./mobile_control_audit.cjs');
  for(const dark of [false,true]){
   await p.evaluate(d=>localStorage.setItem('theme',d?'dark':'light'),dark);
   for(const [name,width,height] of [['phone',390,844],['desktop',1280,900]]){
    await p.setViewportSize({width,height});await p.reload();await $('#notice').waitFor({state:'hidden'});await tab('exceptions');const mode=`${name}${dark?'-dark':''}`;
    if(width<700){const box=await add.boundingBox();assert.ok(box.width>300,'full-width button on a phone');}
    const audit=async step=>{const m=await measure(p);assert.ok(m.overflow<=0,`${mode} ${step} overflow ${m.overflow}`);if(width<700)assert.deepEqual(m.errors,[],`${mode} ${step}`);await shot(`${mode}-${step}`);};
    await add.click();await rows.first().waitFor();await audit('a-step1');await rows.first().click();await p.waitForFunction(()=>!/Checking/.test(document.querySelector('#exception-stored').textContent));await audit('b-step2');if(width<700){const [s,c]=await Promise.all([save.boundingBox(),$('#exception-cancel').boundingBox()]);assert.ok(Math.abs(s.x-c.x)<1&&Math.abs(s.width-c.width)<1,'Save and Cancel share both edges');}await $('#exception-path-pieces button').filter({hasText:/^northwind$/}).click();await $('#exception-argument').fill('json.form.'+'averylongname'.repeat(8)+'.note');await audit('c-long');
    await $('#exception-rule').fill('sql');await p.screenshot({path:`${out}/${mode}-d-list.png`});assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await $('#exception-rule').press('Escape');
    await $('#exception-cancel').click();await add.click();await rows.filter({hasText:'/wiki/pages/save'}).click();await $('#exception-rule-list summary').first().click();await audit('e-several');await $('#exception-cancel').click();
    await $('#exception-search').fill('Survey, checked');await change.click();await audit('f-review-date');await $('#exception-cancel').click();await $('#exception-search').fill('');
   }
  }
  // The list cannot be loaded: say so, by hand still works.
  await p.unroute('**/api/exceptions/seen*');await p.route('**/api/exceptions/seen*',r=>r.fulfill({status:503,body:'busy'}));await p.reload();await $('#notice').waitFor({state:'hidden'});await tab('exceptions');await add.click();await $('#wizard-state').filter({hasText:'could not be loaded'}).waitFor();await $('#exception-manual').click();assert.ok(await $('#exception-editor').isVisible());
  assert.deepEqual(errors,[]);console.log('EXCEPTION_WIZARD_OK');
 }catch(e){failed=e;await p?.screenshot({path:`${out}/failure.png`,fullPage:true}).catch(()=>{});}finally{await b.close();fx.kill('SIGTERM');}
 if(failed){console.error(failed);console.error('page errors:',errors);process.exit(1);}
})().catch(e=>{console.error(e);process.exit(1);});
