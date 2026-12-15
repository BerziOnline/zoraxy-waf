// Real plugin UI fixture; isolate with unshare --net to avoid other sessions.
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const {spawn}=require('node:child_process');const fs=require('node:fs');const path=require('node:path');const assert=require('node:assert/strict');
const out=process.argv[2]||'build-dev/qos-ui';fs.mkdirSync(out,{recursive:true});
const fixture=spawn('python3',[path.join(__dirname,'ui_fixture.py')],{env:process.env,stdio:['ignore','pipe','inherit']});
(async()=>{let browser;const evidence=[];try{
 await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('fixture readiness timeout')),30000);fixture.stdout.on('data',d=>{if(String(d).includes('UI fixture ready')){clearTimeout(timer);resolve()}});fixture.on('exit',rc=>reject(Error('fixture exited '+rc)))});
 browser=await chromium.launch({headless:true,chromiumSandbox:false});const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 const base='http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';await page.goto(base);await page.locator('#notice').waitFor({state:'hidden'});
 await page.locator('#setup-form button[type=submit]').click();await page.locator('#dashboard').waitFor({state:'visible'});
 for(const width of [390,1280]){
  await page.setViewportSize({width,height:900});await page.getByRole('tab',{name:'Overview'}).click();const activity=page.locator('#activity');assert.equal(await activity.locator('#qos-capacity').count(),1,'capacity counters belong with Activity, not below the folded dashboard');if(!await activity.evaluate(n=>n.open))await activity.locator(':scope > summary').click();await page.locator('#qos-capacity button').focus();await page.locator('#qos-capacity .field-info-text').waitFor({state:'visible'});
  const visible=await page.locator('#qos-capacity').innerText();assert.match(visible,/Inspection capacity \(since start\): short requests 0 checked · large requests 0 checked/);assert.match(visible,/Not started in time/);assert.doesNotMatch(visible,/\b(p95|lane|slot|core)\b/i);assert.equal(await page.locator('#qos-table tbody tr').count(),7);assert.equal(await page.locator('#qos-table').isVisible(),true);
  for(const label of ['Checked','Wait (95 % shorter than)','Check time (95 % shorter than)','Not started in time','Finished too late','Passed on by Zoraxy before the check finished','Refused: one client sent too much'])assert(visible.includes(label));
  await page.locator('#qos-capacity').scrollIntoViewIfNeeded();await page.screenshot({path:path.join(out,`overview-${width}.png`),fullPage:true});
  await page.locator('#qos-capacity').screenshot({path:path.join(out,`capacity-${width}.png`)});
  const overview=await page.locator('#qos-capacity').innerText();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'overview horizontal overflow');
  await page.locator('#qos-capacity button').press('Escape');await page.getByRole('tab',{name:'Settings'}).click();await page.locator('#settings').waitFor({state:'visible'});await page.locator('#settings-menu [data-settings="advanced"]').click();
  for(const id of ['qos_light_slots','qos_heavy_slots','qos_light_fields','qos_light_text_kb','qos-settings'])assert.equal(await page.locator('#'+id).count(),0,'manual QoS setting remains');
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'settings horizontal overflow');evidence.push({width,overview,manualQoSControls:0});
 }
 // Capacity is automatic; save a real, unrelated change instead of clicking a hidden no-op Save.
 await page.locator('[data-tab="settings"]').click();await page.locator('#settings-menu [data-settings="protection"]').click();
 const period=page.locator('#learn-days');assert.ok(await period.isVisible(),await period.evaluate(n=>JSON.stringify({tab:document.querySelector('.tab:not([hidden])')?.id,hidden:n.closest('[hidden]')?.id,details:n.closest('details')?.querySelector('summary')?.textContent,path:location.hash})));
 const days=await period.inputValue()==='8'?'9':'8';await period.fill(days);
 await page.locator('#settings-form button[type=submit]').click();await page.locator('.inline-notice').first().waitFor();await page.reload();await page.locator('#notice').waitFor({state:'hidden'});assert.equal(await period.inputValue(),days);await page.locator('[data-tab=overview]').click();assert.equal(await page.locator('#qos-capacity').count(),1);assert.deepEqual(errors,[]);
 const defaults=await page.evaluate(async()=>{const m=await import('./qos.js');const view=m.initQoS();view.render({qos:{light:{wait_p95_ms:null},heavy:{}}});const box=document.querySelectorAll('#qos-capacity')[1];const values=Array.from(box.querySelectorAll('td')).map(x=>x.textContent);box.remove();return {line:m.capacitySummary({}),missed:m.capacitySummary({light:{never_started:2},heavy:{finished_late:3}}),values}});assert.equal(defaults.line,'Inspection capacity (since start): short requests 0 checked · large requests 0 checked');assert(defaults.missed.endsWith(' · 5 not checked in time'));assert(defaults.values.every(v=>v==='0'||v==='0.0 ms'));
 fs.writeFileSync(path.join(out,'result.json'),JSON.stringify({pass:true,evidence,errors,checks:['capacity line and counters with hover','automatic only, no settings','save and reload','390/1280 no horizontal overflow']},null,2));console.log('QOS_UI_PASS checks=4 widths=390,1280');
 }finally{if(browser)await browser.close();if(fixture.exitCode===null){const stopped=new Promise(r=>fixture.once('exit',r));fixture.kill('SIGTERM');await stopped;}}
})().catch(e=>{console.error(e);process.exitCode=1});
