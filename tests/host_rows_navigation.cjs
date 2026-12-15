'use strict';
// Exercise the real plugin inside its mobile Zoraxy frame.
const assert = require('node:assert/strict');
const {once} = require('node:events');
const {spawn} = require('node:child_process');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
(async () => {
 const fixture = spawn('python3',['tests/ui_fixture.py'],{env:{...process.env,WAF_STORED_SETTINGS:'keep-due'},stdio:['ignore','pipe','inherit']});
 let browser;
 try {
  await new Promise((ok,fail)=>{const t=setTimeout(()=>fail(Error('fixture timeout')),20000);fixture.stdout.on('data',d=>{if(String(d).includes('UI fixture ready')){clearTimeout(t);ok();}});fixture.once('exit',c=>{clearTimeout(t);fail(Error('fixture exit '+c));});});
  browser=await chromium.launch({chromiumSandbox:false});
  const page=await browser.newPage({viewport:{width:390,height:844}});
  await page.goto('http://127.0.0.1:18483/zoraxy.html');
  const p=await (await page.waitForSelector('#pluginContextLoader')).contentFrame();
  await p.locator('#notice').waitFor({state:'hidden'});
  assert.equal(await p.locator('#hero').evaluate(n=>n.classList.contains('state-ok')),false,'an open protection task is not green even if hosts block');
  await p.getByRole('tab',{name:'Exceptions'}).click();
  // Direct navigation shows one card per host like Settings: the host with due rows first, saying how many.
  {const first=p.locator('#exception-hosts .settings-item').first();assert.match(await first.innerText(),/\d+ needs? review/,'the host with due rows comes first');
   assert.equal(await p.locator('#exception-filter').inputValue(),'');await first.click();
   assert.match((await p.locator('#exception-list h3').allTextContents())[0],/^Needs review · \d+$/,'on the host page, what needs review comes first');}
  assert.match(await p.locator('#exception-list').innerText(),/Due since [^\n]* – still applied until you decide/);
  await p.getByRole('link',{name:'Change this behaviour in Settings ›'}).click();assert.ok(await p.locator('#settings #expired-exceptions').isVisible());
  await p.getByRole('tab',{name:'Overview'}).click();
  const tt=require('./todo_tasks.cjs'),row=tt.go(p,'3 exceptions past review date');await row.waitFor();assert.equal((await tt.read(p,'3 exceptions past review date')).detail,'Still applied until you decide');
  await row.click({timeout:2000});
  assert.equal(await p.locator('#exception-filter option:checked').innerText(),'Needs review (3)');
  assert.equal(await p.locator('#exception-list tbody tr:visible').count(),3);
  assert.match(await p.locator('#exception-list').innerText(),/\/entries/);
  assert.match(await p.locator('#exception-policy').innerText(),/^3 expired/);
  assert.doesNotMatch(await p.locator('body').innerText(),/expired_exceptions/);
  console.log('390 px: 1 tap opens 3 past-review rows, including the address setting');
  const list=p.locator('#exception-list');
  assert.equal(await list.getByRole('checkbox').count(),2,'broad exception has no bulk control');
  assert.equal(await list.locator('input:checked').count(),0,'bulk changes start empty');
  assert.ok(await p.locator('#extend-selection').isHidden());
  await list.getByRole('checkbox').first().check();
  assert.equal(await p.locator('#extend-selection').innerText(),'Extend 1 for 1 year');
  assert.equal(await p.locator('#remove-selection').innerText(),'Remove 1');
  await list.getByRole('checkbox').first().uncheck();
  assert.ok(await p.locator('#remove-selection').isHidden());
  await require('./exception_due_dates.cjs')({page,p});
  await require('./source_addresses_browser.cjs')({page,p});
 } finally {if(browser)await browser.close();if(fixture.exitCode===null){const done=once(fixture,'exit');fixture.kill();await done;}}
})().catch(e=>{console.error(e);process.exitCode=1;});
