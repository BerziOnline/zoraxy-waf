'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
module.exports=async({page,p})=>{
 const ips=['2001:0db8:abcd:0123:4567:89ab:cdef:0123','198.51.100.249'];
 // Only the ranking sample is synthetic; render via the normal Overview request.
 await page.route('**/api/summary?*',async route=>{
  const response=await route.fetch(),summary=await response.json();
  summary.ranking={...summary.ranking,attacks:3,distinct_ips:2,ips:ips.map((key,i)=>({key,count:2-i,hosts:['files.example'],categories:['Protocol'],first:summary.ranking.from,last:summary.ranking.from}))};
  await route.fulfill({response,json:summary});
 });
 await p.locator('[data-tab=overview]').click();if(!await p.locator('#activity').evaluate(n=>n.open))await p.locator('#activity > summary').click();await p.locator('[data-period="7d"]').click();
 const chart=p.locator('#top-ips'),card=chart.locator('..');
 await chart.getByText(ips[0],{exact:true}).waitFor();
 const out=process.argv[2]||'build-dev/source-addresses';fs.mkdirSync(out,{recursive:true});
 for(const width of [390,1280]){
  await page.setViewportSize({width,height:844});
  const geometry=await chart.locator('.rank-row').evaluateAll(rows=>rows.map(row=>{
   const label=row.querySelector('.rank-label'),value=row.querySelector('.rank-value');
   const r=document.createRange();r.selectNodeContents(label);
   return {ip:label.textContent,below:value.getBoundingClientRect().top>=label.getBoundingClientRect().bottom,
    unclipped:[...r.getClientRects()].every(rect=>rect.left>=label.getBoundingClientRect().left-1&&rect.right<=label.getBoundingClientRect().right+1&&rect.bottom<=label.getBoundingClientRect().bottom+1),font:getComputedStyle(label).fontFamily,
    targets:[...row.querySelectorAll('a,button')].map(n=>[n.offsetWidth,n.offsetHeight]),overflow:document.documentElement.scrollWidth-innerWidth};}));
  console.log(JSON.stringify({width,geometry}));assert.deepEqual(geometry.map(r=>r.ip),ips);
  for(const r of geometry){assert.ok(r.below&&r.unclipped,'count below the complete IP');assert.match(r.font,/mono/i);assert.equal(r.overflow,0);assert.equal(r.targets.length,2);assert.ok(r.targets.every(([w,h])=>w>=44&&h>=44));}
  await card.screenshot({path:`${out}/top-sources-${width}.png`});
 }
};
