'use strict';
const assert=require('node:assert/strict');
module.exports=async function alignment({frame,page,geometry}){
 // The img box includes transparent SVG padding. Measure the painted mark,
 // not that box, using alpha bounds from the same-origin, unchanged asset.
 const paint=await frame.evaluate(async()=>{
  const img=document.querySelector('.brand-logo');await img.decode();const canvas=document.createElement('canvas');canvas.width=img.naturalWidth;canvas.height=img.naturalHeight;const ctx=canvas.getContext('2d');ctx.drawImage(img,0,0);const {data}=ctx.getImageData(0,0,canvas.width,canvas.height);let left=canvas.width,top=canvas.height,right=-1,bottom=-1;
  for(let y=0;y<canvas.height;y++)for(let x=0;x<canvas.width;x++)if(data[(y*canvas.width+x)*4+3]>=128){left=Math.min(left,x);right=Math.max(right,x);top=Math.min(top,y);bottom=Math.max(bottom,y);}
  return {left,top,right:right+1,bottom:bottom+1,width:canvas.width,height:canvas.height};
 });
 const wasDark=await frame.evaluate(()=>document.documentElement.classList.contains('dark')),measurements=[];
 try{
  for(const dark of [false,true])for(const width of [1280,390]){
   await page.setViewportSize({width,height:width===390?844:900});await frame.evaluate(d=>{document.documentElement.classList.toggle('dark',d);scrollTo(0,0);},dark);
   const m=await frame.evaluate(paint=>{
    const q=s=>document.querySelector(s),rect=e=>{const b=e.getBoundingClientRect();return {x:b.x,y:b.y,right:b.right,bottom:b.bottom,w:b.width,h:b.height,cy:b.y+b.height/2};},css=e=>getComputedStyle(e),num=(e,k)=>parseFloat(css(e)[k]);
    const img=rect(q('.brand-logo')),logo={x:img.x+paint.left/paint.width*img.w,right:img.x+paint.right/paint.width*img.w,y:img.y+paint.top/paint.height*img.h,bottom:img.y+paint.bottom/paint.height*img.h};logo.cy=(logo.y+logo.bottom)/2;
    const nav=q('nav'),old=nav.scrollLeft;nav.scrollLeft=0;const label=[...q('nav .item').childNodes].find(n=>n.nodeType===3&&n.textContent.trim()),range=document.createRange();range.selectNodeContents(label);const firstText=range.getBoundingClientRect().x;nav.scrollLeft=old;
    const rows=[...document.querySelectorAll('#community-queue > li[data-exception]')].map(e=>({id:e.dataset.exception,chip:rect(e.querySelector('.community-badge')),actions:rect(e.querySelector('.shield-pattern-actions')),buttons:[...e.querySelectorAll('.shield-pattern-actions button')].map(b=>({text:b.textContent,...rect(b)}))}));
    return {paint,logo,image:img,firstText,title:rect(q('#brand-title')),headerChip:rect(q('#community-header-pill')),tabs:rect(q('.tab-strip')),card:rect(q('#community-share-card')),left:[rect(q('.shield-emblem-tile')).x,rect(q('.shield-benefits li .shield-icon')).x,rect(q('.shield-stat strong')).x,...rows.map(r=>r.chip.x)],right:[rect(q('.shield-switch-wrap')).right,rect(q('#community-refresh')).right,rect(q('[data-count="updates"] .shield-stat-icon')).right,...rows.map(r=>r.actions.right)],cards:['#community-share-card','#community-shared-card','#community-updates-card'].map(s=>({id:s,padding:[num(q(s),'paddingLeft'),num(q(s),'paddingRight')]})),bandPadding:[num(q('.shield-band'),'paddingLeft'),num(q('.shield-band'),'paddingRight')],switchPadding:[num(q('.shield-switch-wrap'),'paddingLeft'),num(q('.shield-switch-wrap'),'paddingRight')],stats:[...document.querySelectorAll('.shield-stat')].map(e=>({left:rect(e.querySelector('strong')).x-rect(e).x-num(e,'borderLeftWidth'),right:rect(e).right-num(e,'borderRightWidth')-rect(e.querySelector('.shield-stat-icon')).right})),rows,overflow:Math.max(0,document.documentElement.scrollWidth-innerWidth)};
   },paint);
   const result={check:'alignment',width,dark,...m};geometry.push(result);measurements.push(result);
  }
 }finally{await frame.evaluate(d=>document.documentElement.classList.toggle('dark',d),wasDark);}
 // Collect both widths before asserting: a RED manifest retains all diagnostics.
 for(const m of measurements){
  const inset=m.width===390?16:24;
  assert.ok(Math.max(...m.left)-Math.min(...m.left)<=1,'left edges '+JSON.stringify(m));assert.ok(Math.max(...m.right)-Math.min(...m.right)<=1,'right edges '+JSON.stringify(m));
  for(const c of m.cards)assert.deepEqual(c.padding,[inset,inset]);assert.deepEqual(m.bandPadding,[inset,inset]);assert.deepEqual(m.switchPadding,[16,16]);for(const s of m.stats){assert.ok(Math.abs(s.left-inset)<=1);assert.ok(Math.abs(s.right-inset)<=1);}
  if(m.width===390){for(const x of [m.logo.x,m.firstText,m.card.x])assert.ok(Math.abs(x-16)<=1,'outer edge '+JSON.stringify(m));assert.ok(Math.abs(m.logo.cy-(m.title.y+m.headerChip.bottom)/2)<=1,'mobile logo centre');assert.ok(Math.abs(m.tabs.y-m.headerChip.bottom-12)<=1,'chip/tab gap');}
  else assert.ok(Math.abs(m.logo.cy-m.title.cy)<=1,'desktop logo centre');
  for(const r of m.rows)for(const b of r.buttons){assert.ok(Math.abs(b.cy-r.chip.cy)<=1,'chip/button centre '+JSON.stringify(r));assert.ok(b.h>=(m.width===390?44:36));assert.ok(b.w>=44);}
  assert.equal(m.overflow,0);
 }
};
