// Real binary + sandboxed Zoraxy iframe. No live services or real credentials.
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const {spawn}=require('node:child_process');const fs=require('node:fs');const {join}=require('node:path');const assert=require('node:assert/strict');
const out=process.argv[2]||'/tmp/ui-fields';fs.mkdirSync(out,{recursive:true});
// Execute the same assertions for a fresh install AND a persisted old config.
// The old prefix assertion remains; the fresh block assertion is additional.
if (!process.env.WAF_FIELDS_CASE) {
 const {spawnSync}=require('node:child_process');const cases=[];
 for(const scenario of ['fresh','legacy']){
  const run=spawnSync(process.execPath,[__filename,join(out,scenario)],{env:{...process.env,WAF_FIELDS_CASE:scenario,WAF_LIMIT_LEGACY_FIXTURE:scenario==='legacy'?'1':''},stdio:'inherit',timeout:180000});
  cases.push({scenario,exit:run.status,error:run.error?.message||null});
 }
 fs.writeFileSync(join(out,'result.json'),JSON.stringify({passed:cases.every(c=>c.exit===0),cases},null,2));
 process.exit(cases.every(c=>c.exit===0)?0:1);
}
const legacy=process.env.WAF_FIELDS_CASE==='legacy';
const fixture=spawn('python3',[join(__dirname,'ui_fixture.py')],{env:{...process.env,WAF_LIMIT_LEGACY_FIXTURE:legacy?'1':'',WAF_PROFILE_FIXTURE:''},stdio:['ignore','pipe','inherit']});
(async()=>{let browser;const errors=[];try{
 await new Promise((res,rej)=>{const t=setTimeout(()=>rej(Error('fixture timeout')),20000);fixture.stdout.on('data',d=>{if(String(d).includes('UI fixture ready')){clearTimeout(t);res();}});fixture.once('exit',c=>rej(Error('fixture exit '+c)));});
 const channel=process.env.PLAYWRIGHT_CHANNEL||'chrome';browser=await chromium.launch({headless:true,chromiumSandbox:false,...(channel==='bundled'?{}:{channel})});
 const top=await browser.newPage({viewport:{width:1280,height:950}});top.on('pageerror',e=>errors.push(e.message));await top.goto('http://127.0.0.1:18483/zoraxy.html');
 const p=await(await top.waitForSelector('#pluginContextLoader')).contentFrame();await p.locator('#notice').waitFor({state:'hidden'});
 await p.locator('#setup-form button[type="submit"]').click();await p.locator('.inline-notice').filter({hasText:'Learning started'}).waitFor();
 const cfg=()=>p.evaluate(async()=> (await (await fetch('api/state')).json()).config);
 async function save(form){const response=top.waitForResponse(r=>r.url().includes('/api/config')&&r.request().method()==='PUT');await p.locator(form+' button[type="submit"]').click();const r=await response;assert.equal(r.status(),200,await r.text());await p.waitForFunction(sel=>!document.querySelector(sel+' button[type="submit"]').disabled,form);}
 await p.locator('[data-tab="settings"]').click();await p.locator('#settings-menu [data-settings="advanced"]').click();
 if(legacy){assert.equal((await cfg()).field_overflow,'prefix_notify');assert.equal((await cfg()).url_field_overflow,'prefix');}
 else {assert.equal((await cfg()).field_overflow,'block_notify');assert.equal((await cfg()).url_field_overflow,'block');}
 await p.locator('#max-fields').fill('2500');await p.locator('#field-overflow').selectOption('prefix_notify');
 assert.match(await p.locator('#fields-impact').textContent(),/notifications are off/);await save('#settings-form');assert.equal((await cfg()).max_fields,2500);
 await p.locator('#field-policy-settings').screenshot({path:join(out,'global-fields.png')});
 await p.locator('[data-tab="hosts"]').click();await p.locator('#host-list [data-host="api.example"]').locator('.host-link').click();await p.locator('#host-mode').selectOption('block');await p.locator('#host-advanced > summary').click();await p.locator('#host-max-fields').fill('4800');await p.locator('#host-field-overflow').selectOption('block_notify');
 assert.match(await p.locator('#host-fields-impact').textContent(),/4800.*400/);await save('#host-form');assert.equal((await cfg()).hosts['api.example'].max_fields,4800);assert.equal((await cfg()).hosts['api.example'].field_overflow,'block_notify');
 await p.locator('#host-field-policy').screenshot({path:join(out,'host-fields.png')});
 await p.locator('#host-max-fields').fill('');await p.locator('#host-field-overflow').selectOption('');await save('#host-form');assert.equal((await cfg()).hosts['api.example'].max_fields||0,0);assert.equal((await cfg()).hosts['api.example'].field_overflow||'','');
 assert.match(await p.locator('#host-fields-impact').textContent(),/2500/);
 await p.locator('[data-tab="exceptions"]').click();await p.locator('#exception-add').click();await p.locator('#exception-manual').click();await p.locator('#exception-rule').fill('200005');await p.locator('#exception-host').fill('api.example');await p.locator('#exception-path').fill('/bulk');
 assert.match(await p.locator('#exception-scope').textContent(),/2500 fields per source/);assert.match(await p.locator('#exception-scope').textContent(),/other rules and body limits still apply/);
 await p.locator('#exception-cancel').click();await p.locator('[data-tab="settings"]').click();await p.locator('#settings-menu [data-settings="advanced"]').click();
 await p.locator('#max-fields').fill('10001');assert.equal(await p.locator('#max-fields').evaluate(e=>e.checkValidity()),false);await p.locator('#max-fields').fill('2500');
 await top.setViewportSize({width:390,height:844});await p.locator('#field-policy-settings').scrollIntoViewIfNeeded();await p.locator('#field-policy-settings').screenshot({path:join(out,'global-fields-mobile.png')});
 const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-window.innerWidth);assert.ok(overflow<=0,'mobile horizontal overflow '+overflow);assert.deepEqual(errors,[]);
 const result={passed:true,page_errors:errors,mobile_overflow_px:overflow,settings_saved:true,host_saved:true,inheritance_restored:true};fs.writeFileSync(join(out,'result.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result));
 }catch(e){console.error(e);process.exitCode=1;}finally{if(browser)await browser.close();await new Promise(resolve=>{if(fixture.exitCode!==null)return resolve();const timer=setTimeout(()=>{fixture.kill('SIGKILL');resolve();},5000);fixture.once('exit',()=>{clearTimeout(timer);resolve();});fixture.kill('SIGTERM');});}})();
