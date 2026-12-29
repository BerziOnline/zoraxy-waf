'use strict';
const assert=require('node:assert/strict');
// Walk the live read-only paths; no writes to the fixture. Count targets in the
// rendered document, including the header and controls below the fold. A real
// associated label is a hit area for a checkbox/radio, unlike a nearby caption.
// Visible targets, readability and wording of the shown page (or open dialog).
const measure=p=>p.evaluate(pattern=>{
   const root=document.querySelector('dialog[open]')||document.body;
   const shown=n=>n.checkVisibility({visibilityProperty:true})&&n.getClientRects().length;
   const box=n=>{const b=n.getBoundingClientRect();return [Math.floor(b.width),Math.floor(b.height)];};
   const errors=new Set();if(root.innerText.includes('expired_exceptions'))errors.add('visible config key');if(root.innerText.includes('…'))errors.add('ellipsis in visible text');
   const obsolete=root.innerText.match(new RegExp(pattern,'i'));if(obsolete)errors.add('obsolete wording: '+obsolete[0]);
   // Composite transparent layers before comparing sRGB relative luminance.
   const ctx=document.createElement('canvas').getContext('2d',{willReadFrequently:true}),colors=new Map();const rgb=v=>{if(!colors.has(v)){ctx.clearRect(0,0,1,1);ctx.fillStyle=v;ctx.fillRect(0,0,1,1);const [r,g,b,a]=ctx.getImageData(0,0,1,1).data;colors.set(v,[r,g,b,a/255]);}return colors.get(v);},over=(fg,bg)=>fg.slice(0,3).map((v,i)=>v*fg[3]+bg[i]*(1-fg[3]));
   const lum=v=>v.map(n=>n/255).map(n=>n<=.04045?n/12.92:((n+.055)/1.055)**2.4).reduce((sum,n,i)=>sum+n*[.2126,.7152,.0722][i],0);
   for(const n of root.querySelectorAll('h1,h2,h3,h4,#host-status,#protection-count,#exception-policy,#exception-policy span,.decision-suggestion,.large-reason,:is(#todo,#host-review,#large-requests,#event-card,.exception-group,dialog) :is(p,strong,summary,small,[role=status])')){
    if(!shown(n)||!n.innerText.trim())continue;const s=getComputedStyle(n),layers=[];for(let p=n;p;p=p.parentElement){const st=getComputedStyle(p);layers.push((st.backgroundImage.match(/rgba?\([^)]+\)/g)||[st.backgroundColor]).map(rgb));}
    const backgrounds=layers.reverse().reduce((bs,fs)=>fs.flatMap(f=>bs.map(b=>over(f,b))),[[255,255,255]]);const ratio=Math.min(...backgrounds.map(bg=>{const a=lum(bg),b=lum(over(rgb(s.color),bg));return (Math.max(a,b)+.05)/(Math.min(a,b)+.05);}));
    if(parseFloat(s.fontSize)<14||ratio<4.5)errors.add(`readability ${n.tagName}.${n.className} ${s.fontSize} ${ratio.toFixed(2)}: ${n.innerText.slice(0,36)}`);
   }
   let count=0;
   for(const n of root.querySelectorAll('button,a[href],summary,input:not([type=hidden]),select,textarea,[role=button],[role=link],[tabindex="0"]')){
    if(!shown(n))continue;
    if(n.matches('summary')&&n!==n.parentElement.querySelector(':scope > summary'))continue;
    const text=(n.innerText||n.getAttribute('aria-label')||n.value||'').trim();
    if(n.matches('button,[role=button],a[href]')&&(/(?:…|\.{3})$/.test(text)||/^(Allow…|Edit|Review)$/.test(text)))errors.add('text: '+text);
    if(n.matches(':disabled'))continue;count++;
    const areas=[n,...(n.matches('input[type=checkbox],input[type=radio]')?[...n.labels].filter(shown):[])].map(box);
    if(!areas.some(([w,h])=>w>=44&&h>=44))errors.add((n.id||n.className||n.tagName)+' '+text.slice(0,40)+' '+areas.map(x=>x.join('x')).join('/'));
   }
   return {tab:document.querySelector('.tab:not([hidden])')?.id,count,errors:[...errors],overflow:document.documentElement.scrollWidth-innerWidth};
  },require('./decision_vocabulary.cjs').source);
const audit=async({p,page})=>{
 await page.setViewportSize({width:390,height:844});
 const errors=[];const onError=e=>errors.push(e.message);page.on('pageerror',onError);
 const bad=new Set(),visited=new Set();let targets=0,screens=0;
 const scan=async name=>{
  const m=await measure(p);
  assert.ok(m.count>0,name);visited.add(m.tab);screens++;targets+=m.count;for(const e of m.errors)bad.add(`${name}: ${e}`);if(m.overflow>0)bad.add(`${name}: overflow ${m.overflow}`);
 };
 const expanded=async name=>{await scan(name);const originally=await p.evaluate(()=>{const root=document.querySelector('.tab:not([hidden])');return [...root.querySelectorAll('details')].map((n,i)=>{const was=n.open;n.open=true;return was;});});await scan(name+' expanded');await p.evaluate(old=>document.querySelectorAll('.tab:not([hidden]) details').forEach((n,i)=>{n.open=!!old[i];}),originally);};
 const tab=async id=>{await p.locator(`nav [data-tab=${id}]`).click();await expanded(id);};
 await tab('overview');await require('./todo_tasks.cjs').go(p,/^App profiles ready for/).click();await p.locator('#profile-page .profile-suggestion').first().waitFor();await expanded('app profiles');await p.locator('#profile-back').click();
 await tab('overview');await p.locator('#close-gap').click();await p.locator('#large-requests .large-summary').waitFor();await expanded('large requests');await p.getByRole('link',{name:'‹ Overview'}).click();
 await tab('hosts');await p.locator('#host-list .host-link').first().click();await expanded('host');await p.locator('#host-advanced > summary').click();await p.locator('#address-add').click();await expanded('address editor');await p.locator('#address-cancel').click();await p.locator('#host-decisions').click();await p.locator('#host-review .open-decision').waitFor();await expanded('learning decision');
 await tab('hosts');await p.locator('[data-tab=learning]').click();await expanded('learning history');
 await tab('events');await p.locator('.event-link').first().click();await p.locator('#event-card').waitFor();await expanded('request');
 await tab('exceptions');await p.locator('#exception-filter').selectOption('');await scan('exception hosts');await p.locator('#exception-hosts .settings-item').first().click();await expanded('host exceptions');await p.locator('#exception-list').getByRole('checkbox').first().check();await scan('selected exceptions');await p.locator('#exception-list').getByRole('button',{name:'Remove exception',exact:true}).first().click();await p.locator('dialog[open]').waitFor();await scan('remove confirmation');await p.getByRole('button',{name:'Cancel',exact:true}).click();await p.locator('#exception-add').click();await p.locator('#wizard-state').filter({hasText:/request|stored/}).waitFor();await expanded('add exception');await p.locator('#exception-manual').click();await expanded('exception editor');await p.locator('#exception-cancel').click();
 const date=p.locator('#exception-list a[href="#exception-wizard"]').filter({hasText:/^(Change|Set) review date/}).first();await date.click();await expanded('review date editor');await p.locator('#exception-cancel').click();
 await tab('settings');await p.locator('[data-tab=alerts]').click();await expanded('notifications');await p.locator('#sink-format').selectOption('email');await expanded('mail');await tab('settings');await p.locator('[data-tab=community]').click();await expanded('community');await p.locator('#community-info').click();await expanded('sharing details');await tab('overview');
 page.off('pageerror',onError);assert.deepEqual(errors,[]);assert.deepEqual([...visited].sort(),await p.locator('section.tab').evaluateAll(ns=>ns.map(n=>n.id).sort()));console.log(JSON.stringify({screens,targets,tabs:[...visited],violations:[...bad]}));assert.equal(bad.size,0,'mobile wording and hit areas');
};
module.exports=audit;module.exports.measure=measure;
