'use strict';
const assert=require('node:assert/strict');
const shot=require('./whole_section_screenshot.cjs');
module.exports=async({page,p,out})=>{
 const bad=[],check=(label,ok)=>{if(!ok){bad.push(label);console.log('FAIL:',label);}}, tab=name=>p.getByRole('tab',{name,exact:true}).click();
 const active=p.getByRole('tab',{name:'Overview'});check('selected tab has inner padding',await active.evaluate(n=>parseFloat(getComputedStyle(n).paddingLeft)>0));
 check('visible tasks are separate cards',await p.locator('#todo-list .task:visible').evaluateAll(ns=>ns.length>1&&ns.every((n,i)=>parseFloat(getComputedStyle(n).borderTopWidth)>0&&(!i||n.getBoundingClientRect().top-ns[i-1].getBoundingClientRect().bottom>=6))));
 await tab('Exceptions');check('expiry link names behaviour',await p.getByRole('link',{name:'Change this behaviour in Settings ›'}).count()===1);
 // The tab opens on one card per host (like Settings); the host with due exceptions first, saying how many.
 {const cards=p.locator('#exception-hosts .settings-item');check('exceptions open on host cards',await cards.count()>=1&&/\d+ needs? review/.test(await cards.first().innerText())&&await p.locator('#exception-list').isHidden());}
 await p.locator('#exception-filter').selectOption('due');
 const rows=p.locator('#exception-list tbody tr');assert.ok(await rows.count()>0,'due rows listed');for(const row of await rows.all()){const text=await row.innerText();const parts=[/Due since|Review on|Review by/,/Last matched|Not matched/,/Suggested:|Review individually/,/If you remove:/];const pos=parts.map(re=>text.search(re));check('exception row facts, recommendation and effect: '+text,pos.every((v,i)=>v>=0&&(!i||v>pos[i-1])));if(text.includes('Application note field'))check('reason precedes recommendation',text.indexOf('Application note field')<pos[2]);}
 for(const width of [390,1280]){
  await page.setViewportSize({width,height:844});
  for(const row of await rows.all()){
   const slots=row.locator('.ex-main>strong, .ex-main>p:visible, .exception-editor-links a');
   // Buttons: right of the text at 1280 (top-aligned, like a settings control), below it on a phone.
   {const [m,a]=await Promise.all([row.locator('.ex-main').boundingBox(),row.locator('.row-actions').boundingBox()]);assert.ok(width>700?a.x>=m.x+m.width-1&&Math.abs(a.y-m.y)<12:a.y>=m.y+m.height-1,`buttons beside (1280) or below (390) the text at ${width}: ${JSON.stringify([m,a])}`);}
   const bounds=await slots.evaluateAll(ns=>ns.filter(n=>n.textContent.trim()).map(n=>({text:n.textContent,top:n.getBoundingClientRect().top,bottom:n.getBoundingClientRect().bottom,left:n.getBoundingClientRect().left,right:n.getBoundingClientRect().right})));
   for(let i=1;i<bounds.length;i++)assert.ok(bounds[i].top>=bounds[i-1].bottom-1||Math.abs(bounds[i].top-bounds[i-1].top)<2&&bounds[i].left>=bounds[i-1].right,`overlapping or reversed row at ${width}: ${JSON.stringify(bounds)}`);
   assert.match(bounds[0].text,/^(Large uploads|False alarm:)/);assert.match(bounds[1].text,/^Due since .* · (Last matched|Not matched)/);
   const labels=bounds.map(v=>v.text),at=s=>labels.findIndex(l=>l.startsWith(s));assert.ok(at('If you extend:')>at('If you remove:')&&at('Change review date')>at('If you extend:')&&at('Edit exception')>at('Change review date'));assert.deepEqual(await row.locator('.row-actions button').allTextContents(),['Remove exception','Extend for 1 year']);
  }
 }
 await page.setViewportSize({width:390,height:844});
 await shot({page,section:p.locator('#exceptions'),out,name:'exceptions-past-due'});for(const box of await p.locator('#exception-list input[type=checkbox]').all())await box.check();await shot({page,section:p.locator('#exceptions'),out,name:'exceptions-reapply-selection'});
 await tab('Hosts');await shot({page,section:p.locator('#hosts'),out,name:'hosts-with-restart'});const host='site-000.example',row=p.locator(`tr[data-host="${host}"]`),open=async()=>{await tab('Hosts');await row.locator('.host-link').click();};
 check('host arrow has a visible gap',await row.locator('.host-link').evaluate(n=>parseFloat(getComputedStyle(n,'::after').marginLeft)>0));await open();
 const evidence=await p.evaluate(async host=>(await(await fetch('api/hosts')).json()).hosts.find(h=>h.host===host).suggested_profiles[0].evidence,host);
 assert.match(evidence,/^seen /);check('suggestion gives the observed reason',await p.getByRole('link',{name:'Suggested: Mattermost — paths match ›'}).count()===1);
 check('settings section has a divider',await p.getByRole('heading',{name:'Host settings',exact:true}).evaluate(n=>parseFloat(getComputedStyle(n).borderTopWidth)>0));
 await p.locator('#host-decisions').click();check('back row above host heading',await p.locator('#host-review h2').evaluate(n=>n.previousElementSibling?.textContent==='‹ '+n.textContent));
 await tab('Events');await p.locator('#event-list .event-link').first().click();check('event card starts with its back row',await p.locator('#event-card').evaluate(n=>n.firstElementChild.textContent==='‹ Events'));await p.getByRole('link',{name:'‹ Events'}).click();await open();
 const mode=p.locator('#host-mode');const original=await mode.inputValue();await mode.selectOption('report');check('reset follows mode help',await p.locator('#host-impact').evaluate(n=>n.nextElementSibling?.id==='host-mode-reset'));
 await shot({page,section:p.locator('#host-page'),out,name:'host-settings-and-reset'});
 for(const dest of [()=>tab('Events'),()=>p.locator('#host-decisions').click(),()=>p.locator('#host-exceptions').click(),()=>p.locator('#host-add-exception').click()]){
  await dest();if(await p.locator('#ask[open]').count()){await p.locator('#ask-cancel').click();assert.ok(await mode.isVisible());assert.equal(await mode.inputValue(),'report');}else{assert.fail('Dirty host navigation left without asking');}
 }
 await mode.selectOption(original);
 // Add exception from a host shows that host's exceptions only, same view as "Exceptions for this host".
 {const host=await p.locator('#host-key').inputValue();await p.locator('#host-add-exception').click();await p.locator('#exception-editor').waitFor();
  // Same page as "Exceptions for this host": back to the overview, the host as heading, its boxes by kind.
  const heads=await p.locator('#exception-list h3').allTextContents();
  check('Add exception lists only this host',await p.locator('#exception-back').isVisible()&&await p.locator('#exception-page-title').innerText()===host&&heads.every(h=>/^(Needs review|App profiles|Own exceptions|Address settings|Extra methods) · \d+$/.test(h)));
  await p.locator('#exception-cancel').click();}
 await tab('Overview');assert.deepEqual(bad,[]);
};
