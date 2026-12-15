'use strict';
// Foreground local fixture lifecycle; real sandboxed iframe, no external receivers.
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const {spawn}=require('node:child_process'),fs=require('node:fs'),{join}=require('node:path'),assert=require('node:assert/strict');
const out=process.argv[2]||'build-dev/limit-reports';fs.mkdirSync(out,{recursive:true});
const fixture=spawn('python3',[join(__dirname,'ui_fixture.py')],{stdio:['ignore','pipe','pipe']});let log='';fixture.stderr.on('data',d=>log+=d);
(async()=>{let browser,page;const errors=[],failed=[],checks=[],shots=[];try{
 await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('fixture timeout '+log)),30000);fixture.stdout.on('data',d=>{log+=d;if(String(d).includes('UI fixture ready')){clearTimeout(timer);resolve();}});fixture.once('exit',c=>reject(Error('fixture exit '+c)));});
 browser=await chromium.launch({headless:true,chromiumSandbox:false});
 for(const width of [1280,390]){
  page=await browser.newPage({viewport:{width,height:950},hasTouch:width===390});page.on('pageerror',e=>errors.push(e.message));page.on('requestfailed',r=>failed.push(r.url()));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
  await page.goto('http://127.0.0.1:18483/zoraxy.html');const p=await(await page.waitForSelector('#pluginContextLoader')).contentFrame();await p.locator('#notice').waitFor({state:'hidden'});
  if(await p.locator('#setup').isVisible()){await p.locator('#setup-form button[type="submit"]').click();await p.locator('.inline-notice').filter({hasText:'Learning started'}).waitFor();}
  async function shot(selector,name){const n=p.locator(selector);await n.evaluate(e=>e.scrollIntoView({block:'center'}));const overflow=await p.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth));assert.equal(overflow,0);assert.equal(await page.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth)),0);const f=await page.locator('#pluginContextLoader').boundingBox();const r=await n.evaluate(e=>{const r=e.getBoundingClientRect();return {x:r.x,y:Math.max(r.y,0),width:r.width,height:Math.min(r.bottom,innerHeight)-Math.max(r.y,0)}});assert.ok(r.height>0);const file=`${width}-${name}.png`;await page.screenshot({path:join(out,file),clip:{x:f.x+r.x,y:f.y+r.y,width:r.width,height:r.height}});shots.push(file);}
  async function info(id,name){const root=p.locator('#'+id).locator('..'),b=root.getByRole('button',{name:'What is a field?',exact:true}),tip=root.locator('.field-info-text');assert.equal(await b.count(),1);await b.scrollIntoViewIfNeeded();
   if(width===1280){await b.hover();await tip.waitFor({state:'visible'});await shot('#'+id+'-info-container',name+'-hover');}
   else{await b.tap();await tip.waitFor({state:'visible'});}
   await b.press('Escape');await tip.waitFor({state:'hidden'});await b.evaluate(e=>e.blur());await b.focus();await tip.waitFor({state:'visible'});assert.equal(await b.getAttribute('aria-expanded'),'true');
   const geometry=await b.evaluate(e=>{const b=e.getBoundingClientRect(),l=e.parentElement.querySelector('label').getBoundingClientRect();return {gap:b.left-l.right,width:b.width,height:b.height};});assert.ok(geometry.gap>=0&&geometry.gap<=16,JSON.stringify(geometry));assert.ok(Math.abs(geometry.width-geometry.height)<=1,JSON.stringify(geometry));
   await shot('#'+id+'-info-container',name+'-open');await b.press('Escape');await tip.waitFor({state:'hidden'});checks.push(`${width} ${id}: hover/tap + focus + Escape`);
  }
  // Mark existing control parents solely for screenshot selection; no layout mutation.
  await p.locator('[data-tab="settings"]').click();await p.locator('#settings-menu [data-settings="advanced"]').click();
  for(const id of ['max-fields','url-field-overflow','field-overflow']){await p.locator('#'+id).evaluate(e=>e.parentElement.id=e.id+'-info-container');await info(id,'global-'+id);}
  await p.locator('[data-tab="hosts"]').click();await p.locator('#host-list [data-host="api.example"]').locator('.host-link').click();await p.locator('#host-advanced > summary').click();for(const id of ['host-max-fields','host-url-field-overflow','host-field-overflow']){await p.locator('#'+id).evaluate(e=>e.parentElement.id=e.id+'-info-container');await info(id,id);}await p.locator('#host-cancel').click();
  // Address settings live under the host's collapsed "Advanced settings".
  await p.locator('#host-list [data-host="api.example"]').locator('.host-link').click();await p.locator('#host-advanced > summary').click();await p.locator('#address-add').click();for(const id of ['address-fields','budget-url-policy','budget-field-policy']){await p.locator('#'+id).evaluate(e=>e.parentElement.id=e.id+'-info-container');await info(id,id);}
  await p.locator('[data-tab="settings"]').click();await p.locator('#ask-ok').click();await p.locator('[data-tab="alerts"]').click();assert.match(await p.locator('#limit-delivery-warning').textContent(),/no e-mail/);
  for(const v of ['first_then_summary','every_block']){await p.locator('#limit-block-delivery').selectOption(v);assert.ok((await p.locator('#limit-delivery-hint').textContent()).length>60);}
  await p.locator('#limit-alert-window').selectOption('60');await p.locator('#limit-partial-alerts').uncheck();await p.locator('#learning-limit-alerts').uncheck();
  const response=page.waitForResponse(r=>r.url().includes('/api/config')&&r.request().method()==='PUT');await p.locator('#alerts-save').click();assert.equal((await response).status(),200);await p.waitForFunction(()=>!document.querySelector('#alerts-save').disabled);
  let c=await p.evaluate(async()=>(await(await fetch('api/state')).json()).config);assert.equal(c.alerts.limit_block_delivery,'every_block');assert.equal(c.alerts.limit_alert_window_minutes,60);assert.equal(c.alerts.limit_partial_alerts,false);assert.equal(c.alerts.learning_limit_alerts,false);checks.push(`${width}: four settings saved/readback`);
  await shot('#limit-report-settings','settings');await p.locator('[data-tab="overview"]').click();assert.match(await p.locator('#limit-overview-warning').textContent(),/no e-mail/i);await page.close();page=null;
 }
 assert.deepEqual(errors,[]);assert.deepEqual(failed,[]);fs.writeFileSync(join(out,'result.json'),JSON.stringify({checks,shots,page_errors:errors,failed_requests:failed,horizontal_overflow:0},null,2));console.log(JSON.stringify({checks:checks.length,screenshots:shots.length,page_errors:errors.length,horizontal_overflow:0}));
}catch(e){fs.writeFileSync(join(out,'failure.json'),JSON.stringify({error:e.stack,errors,failed,checks},null,2));console.error(e);process.exitCode=1;}finally{if(page)await page.close();if(browser)await browser.close();fixture.kill('SIGTERM');fs.writeFileSync(join(out,'fixture.log'),log);}})();
