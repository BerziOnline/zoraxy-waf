'use strict';
const assert=require('node:assert/strict');
// Fit the whole rendered section inside the real iframe, not a document screenshot
// clipped at the iframe edge. Width stays at the requested mobile/desktop viewport.
module.exports=async({page,section,out,name})=>{
 const previous=page.viewportSize();
 try{for(const width of [390,1280]){
  await page.setViewportSize({width,height:844});
  const height=Math.max(844,Math.ceil(await section.evaluate(n=>n.getBoundingClientRect().height))+180);
  assert.ok(height<8000);await page.setViewportSize({width,height});
  const box=await section.evaluate(n=>{n.scrollIntoView({block:'start'});const b=n.getBoundingClientRect();return {top:b.top,bottom:b.bottom,viewport:innerHeight,width:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth};});
  assert.ok(box.top>=-1&&box.bottom<=box.viewport+1,JSON.stringify(box));assert.equal(box.width,width);assert.equal(box.overflow,0);
  await page.mouse.move(0,0);await page.screenshot({path:`${out}/${name}-${width}.png`});
 }}finally{await page.setViewportSize(previous);}
};
