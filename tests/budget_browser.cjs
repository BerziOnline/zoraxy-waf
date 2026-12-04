const assert=require('node:assert/strict');
module.exports=async({page,base,test,shot,texts})=>{
 const host='reports.example',path='/api/ingest/customer-a/datensatz',over='/api/ingest/customer-a/oversized';
 const label='Check all fields here (up to 2000)';
 const state=async()=>await(await page.request.get(base+'api/state')).json();
 const show=async p=>{await page.locator('[data-tab="events"]').click();await page.locator('#filter-clear').click();await page.fill('#filter-host',host);await page.fill('#filter-text',p);const response=page.waitForResponse(r=>r.url().includes('/api/events?')&&new URL(r.url()).searchParams.get('host')===host);await page.locator('#filter-form button[type="submit"]').click();await response;await page.locator('#event-list .field-budget-action').first().waitFor();};
 const checkResult=async(row,cut=false)=>{const result=await row.locator('td').nth(4).innerText();assert.match(result,/^(?:at least )?\d+ body fields,/);assert.ok(!/WAF →|To check|split them|Only the first|safe budget/.test(result),result);if(cut)assert.match(result,/at least 6395 body fields, first 1000 checked/);};
 const contrast=async(button,active)=>{const measurements=[];for(const width of [390,1280]){await page.setViewportSize({width,height:900});const m=await button.evaluate(b=>{const s=getComputedStyle(b),rgb=x=>x.match(/[\d.]+/g).slice(0,3).map(Number),lum=x=>rgb(x).map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4).reduce((n,v,i)=>n+v*[.2126,.7152,.0722][i],0);const fg=lum(s.color),bg=lum(s.backgroundColor);return {color:s.color,background:s.backgroundColor,contrast:(Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05),primary:b.classList.contains('primary'),cursor:s.cursor,disabled:b.getAttribute('aria-disabled'),height:b.getBoundingClientRect().height}});assert.equal(m.primary,active);assert.equal(m.disabled,String(!active));assert.equal(m.cursor,active?'pointer':'default');assert.ok(m.contrast>=4.5,JSON.stringify(m));assert.ok(m.height>=44);measurements.push({width,...m})}return measurements;};
 await test('measured occurrence, hover, confirm and one exact save',async()=>{
  assert.deepEqual((await state()).field_cost,{ms_per_field:0.34,samples:5,source:'measured'});
  await show(path);
  const row=page.locator('#event-list tbody tr').filter({has:page.getByRole('button',{name:label,exact:true})}).first();
  await row.waitFor();await checkResult(row);const action=row.getByRole('button',{name:label,exact:true});texts.budgetActiveContrast=await contrast(action,true);
  assert.match(await row.locator('.field-budget-cost').innerText(),/≈ 680 ms.*0.34 ms per field, measured from your traffic/);await shot('budget-event');
  await action.hover();await row.locator('[role="tooltip"]:visible').waitFor();await row.locator('.field-budget-cost').focus();assert.match(await row.locator('[role="tooltip"]:visible').innerText(),/headers, cookies and text length do not count/);await shot('budget-info-hover');
  await action.click();await page.locator('#ask[open]').waitFor();
  const dialog=await page.locator('#ask-text').innerText();texts.budgetConfirm=dialog;for(const value of [host,'POST '+path,'URL limit 1000 and body limit 1000 become 2000.','≈ 680 ms','Expiry: none'])assert.ok(dialog.includes(value),dialog);assert.ok(!dialog.includes('\n\n'));assert.equal(await page.locator('#ask-ok').innerText(),label);await shot('budget-confirm');
  await page.locator('#ask-cancel').click();assert.equal(((await state()).config.path_budgets||[]).length,0,'cancel saves nothing');
  await action.click();await page.locator('#ask-ok').click();
  const already=page.getByRole('button',{name:'All fields up to 2000 are already checked here',exact:true}).first();await already.waitFor();
  const saved=(await state()).config.path_budgets;assert.equal(saved.length,1);assert.equal(saved[0].host,host);assert.equal(saved[0].method,'POST');assert.equal(saved[0].path,path);assert.equal(saved[0].body_max_fields,2000);assert.equal(saved[0].url_max_fields,2000);assert.ok(!saved[0].expires_at);
  await already.dispatchEvent('click');assert.equal((await state()).config.path_budgets.length,1);texts.budgetInactiveContrast=await contrast(already,false);assert.notEqual(texts.budgetInactiveContrast[0].background,texts.budgetActiveContrast[0].background);await shot('budget-already-checked');
 });
 await test('split and byte cap beside occurrence without repeated remedy',async()=>{
  await show(over);const row=page.locator('#event-list tbody tr').filter({has:page.locator('.field-budget-action')}).first(),box=row.locator('.field-budget-action');
  await checkResult(row,true);assert.equal(await box.locator('button').innerText(),'Check up to 2500 fields here');assert.match(await box.innerText(),/at least 6395 fields, ≈ 2.2 s or more; safe budget 2500 fields/);assert.match(await box.innerText(),/parts of at most 2500 fields/);assert.match(await box.innerText(),/Only the first 64 KiB of a request reach the WAF; the rest stays unchecked whatever the field limit\./);assert.equal((await row.innerText()).split('Some deliveries here').length,2);assert.equal((await row.innerText()).split('Only the first 64 KiB').length,2);texts.budgetSplit=await box.innerText();await contrast(box.locator('button'),true);await shot('budget-split');
  await box.locator('button').click();await page.locator('#ask[open]').waitFor();assert.equal(await page.locator('#ask-ok').innerText(),'Check up to 2500 fields here');await page.locator('#ask-cancel').click();
 });
 await test('host partial notice has the same local action',async()=>{
  await page.locator('[data-tab="hosts"]').click();const row=page.locator('#host-list tbody tr').filter({hasText:host});await row.locator('.field-budget-action').first().waitFor();assert.match(await row.innerText(),/Passed partly inspected, 24 h/);assert.match(await row.innerText(),/All fields up to 2000 are already checked here/);await shot('budget-host-notice');
 });
 await test('learning finding without retained budget keeps fallback',async()=>{
  await page.route('**/api/hosts',async route=>{const response=await route.fetch(),data=await response.json(),h=data.hosts.find(h=>h.host===host);h.findings=[{key:'budget-fallback',method:'POST',path:'/missing',example:'/missing',limit_kind:'fields',content_class:'structured',status:'open',count:1,client_count:1,max_body_fields:1411,rules:[],rule_resolved:[]}];h.open=1;data.field_budgets=[];await route.fulfill({response,json:data})});
  await page.reload();await page.locator('#notice').waitFor({state:'hidden'});await page.locator('[data-tab="learning"]').click();const row=page.locator('#findings tbody tr').filter({hasText:'/missing'});await row.getByRole('button',{name:'Raise limit for this path…',exact:true}).click();await page.waitForFunction(()=>document.querySelector('#budget-path').value==='/missing');assert.equal(await page.locator('#budget-path').inputValue(),'/missing');await page.locator('#budget-editor').waitFor();await page.unroute('**/api/hosts');await page.reload();await page.locator('#notice').waitFor({state:'hidden'});
 });
};
if(require.main===module)require('./budget_browser_runner.cjs')(module.exports);
