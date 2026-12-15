'use strict';
const assert=require('node:assert/strict');
// A second finding arrives from the inventory poll while the administrator is
// narrowing the first one. No exceptions should be created by this read-only test.
module.exports=async({page,p})=>{
 const url='**/api/hosts';let changed=false;
 await page.route(url,async route=>{const response=await route.fetch(),data=await response.json(),r=data.hosts[0],base={method:'POST',path:'/forms',example:'/forms',status:'open',key:'test-form',first_seen:'2026-01-02T10:00:00Z',last_seen:'2026-01-02T10:00:00Z',count:3,local:3,verified_local:0,client_count:2,rules:[{id:932125,argument:'note'},{id:941100,argument:'title'}]};r.findings=[base];if(changed)r.findings.push({...base,key:'test-item',example:'/item/42',path:'/item/*',rules:[{id:911100}]});r.mode='learn';r.learning={state:'held'};r.open=r.findings.length;await route.fulfill({response,json:data});});
 try{
  await p.locator('nav [data-tab=hosts]').click();await p.locator('#host-list .review-host').first().click();const review=p.locator('#host-review'),card=review.locator('.open-decision'),advanced=card.locator('details').filter({hasText:'Change scope (advanced)'}),boxes=advanced.locator('input');await card.getByText('Source not confirmed',{exact:true}).waitFor();await card.getByText('Suggested: Keep blocking',{exact:true}).waitFor();await card.getByText('Not every request is confirmed to come from your network.',{exact:true}).waitFor();await advanced.locator('summary').click();await boxes.last().uncheck();
  const selected=async()=>JSON.parse(await card.locator('.scope-preview').textContent());await p.waitForFunction(()=>!document.querySelector('.open-decision .row-actions button:last-child').disabled);assert.equal(await card.locator('[role=status]').isVisible(),false,'no comparison when the host has no stored block');assert.deepEqual((await selected()).map(p=>p.argument),['note']);changed=true;await review.getByText('0 of 2 decisions made',{exact:true}).waitFor({timeout:15000});assert.deepEqual((await selected()).map(p=>p.argument),['note'],'poll must not silently reselect the second field');assert.equal(await boxes.last().isChecked(),false);assert.equal(await advanced.evaluate(n=>n.open),true);
  const preview='**/api/exceptions/preview';await page.route(preview,route=>route.fulfill({status:503,body:'Preview unavailable.'}));
  try{await review.getByRole('link',{name:/POST \/item/}).click();assert.match(await card.innerText(),/Suggested: Keep blocking[\s\S]*An exception here would be broad: /);await card.getByText('Preview unavailable.',{exact:true}).waitFor();assert.equal(await card.getByRole('button',{name:'Allow for 1 year'}).count(),0,'no inert action when the preview failed');}finally{await page.unroute(preview);}
  console.log('Unconfirmed source, broad whole-request scope, narrow preview after a live update and no Allow on preview failure');
 }finally{await page.unroute(url);await p.locator('nav [data-tab=overview]').click();}
};
