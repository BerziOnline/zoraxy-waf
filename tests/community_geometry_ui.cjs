// Reusable red/green geometry contract. Read real rendered dimensions, not CSS intent.
const assert=require('node:assert/strict');
module.exports=async({page,frame,geometry})=>{
 const failures=[];
 for(const width of [1280,390]){
  await page.setViewportSize({width,height:width===390?844:900});
  const items=await frame.locator('.shield-title-row h2, #community-active-state, .community-badge, .shield-state, .shield-pattern-actions button').evaluateAll(es=>[...new Set(es)].filter(e=>e.getClientRects().length).map(e=>{
   const s=getComputedStyle(e),r=e.getBoundingClientRect();return {tag:e.tagName,id:e.id,cls:e.className,text:e.textContent.trim(),scroll:e.scrollWidth,client:e.clientWidth,height:r.height,width:r.width,lineHeight:parseFloat(s.lineHeight),title:e.matches('.shield-title-row h2')};
  }));
  geometry.push({check:'geometry',width,items});
  for(const item of items){if(item.scroll>item.client+1)failures.push({width,reason:'content overflows control',...item});if(item.title&&(!Number.isFinite(item.lineHeight)||item.height>2.6*item.lineHeight))failures.push({width,reason:'hero title exceeds two line boxes',...item});}
 }
 assert.deepEqual(failures,[],'Community geometry violations: '+JSON.stringify(failures));
 await page.setViewportSize({width:1280,height:900});
};
