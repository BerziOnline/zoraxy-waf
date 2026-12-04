'use strict';
const assert=require('node:assert/strict');
module.exports=async function logic({frame,page,check,entry,initial,getState,setState,refresh,tab,shot,geometry}){
 const original=structuredClone(getState());
 const reset=async entries=>{setState({...structuredClone(initial),entries});await refresh();};
 const row=id=>frame.locator(`[data-exception="${id}"]`);
 const focused=async(id,key)=>{await frame.waitForFunction(({id,key})=>{const e=document.activeElement;return e.closest('[data-exception]')?.dataset.exception===id&&(key?e.dataset.communityAction===key:e.tagName==='SUMMARY');},{id,key});};
 let release,arrived,fail=false;
 const hold=()=>{let resolve;const promise=new Promise(r=>resolve=r);release={promise,resolve};return resolve;};
 const itemRoute=async r=>{
  const {exception_id,choice}=r.request().postDataJSON();if(arrived){arrived();arrived=null;}if(release)await release.promise;
  if(fail){fail=false;return r.fulfill({status:500,json:{error:'Synthetic item failure'}});}
  const state=getState(),e=state.entries.find(e=>e.exception_id===exception_id);e.choice={...choice};e.excluded=!!choice.excluded;
  if(choice.service&&!e.body){e.proposal={...entry(e.exception_id).proposal,service:choice.service};e.body=JSON.stringify(e.proposal);}
  if(choice.retry){e.failure='';e.state='pending';}
  e.reason=e.excluded?'you chose not to share':e.body?'':e.reason;e.display_state=e.excluded?'Stays local':e.body?'Shared tonight':'Stays local';
  await r.fulfill({json:state});
 };
 await page.route('**/api/community/item',itemRoute);
 try{
  await tab('community');
  await check('identical queued totals in tile, overview count and line',async()=>{
   for(const display_state of ['Shared tonight','Later night','Waiting']){
    await reset([entry('queued',{display_state}),entry('sent',{display_state,state:'sent'}),entry('failed',{display_state,state:'failed'}),entry('failure',{display_state,failure:'failure'}),entry('excluded',{display_state,excluded:true}),entry('receipt',{display_state,fingerprint:'same',last_sent:'same'})]);
    assert.equal(await frame.locator('[data-count="tonight"] strong').innerText(),'1');await tab('overview');assert.equal(await frame.locator('#community-overview-counts b').nth(1).innerText(),'1');assert.match(await frame.locator('.shield-tonight-line').innerText(),/on · 1 pattern queued/);await tab('community');
   }
   await reset(['Shared tonight','Later night','Waiting'].map((display_state,i)=>entry('queue-'+i,{display_state,schedule:i?'a later night (02:00–04:00)':'tonight (02:00–04:00)'})));
   assert.equal(await frame.locator('[data-count="tonight"] strong').innerText(),'3');assert.equal(await frame.locator('[data-count="tonight"] .shield-stat-label').innerText(),'Queued');assert.equal(await frame.locator('[data-count="tonight"] small').innerText(),'Shared at night');await tab('overview');assert.equal(await frame.locator('#community-overview-counts b').nth(1).innerText(),'3');assert.match(await frame.locator('.shield-tonight-line').innerText(),/on · 3 patterns queued\./);await tab('community');
  });
  await check('server pause and matching green or amber dots',async()=>{
   for(const dark of [false,true]){
    await frame.evaluate(d=>document.documentElement.classList.toggle('dark',d),dark);
    for(const error of ['', 'More than 1000 exceptions: automatic sharing is paused.']){
     setState({...structuredClone(initial),entries:structuredClone(original.entries),error});await refresh();
     assert.equal(await frame.locator('#community-header-label').innerText(),'Community Shield · '+(error?'Paused':'Active'));assert.equal(await frame.locator('#community-overview-state').textContent(),error?'Paused':'Active');assert.equal(await frame.locator('#community-sharing-error').isVisible(),!!error);if(error)assert.equal(await frame.locator('#community-sharing-error').innerText(),error);
     assert.ok(await frame.locator('#community-switch').isChecked());const colors=await frame.locator('.shield-live-dot,.shield-dot').evaluateAll(es=>es.map(e=>getComputedStyle(e).backgroundColor));assert.equal(colors.length,2);assert.equal(colors[0],colors[1]);assert.equal(colors[0],error?(dark?'rgb(244, 191, 98)':'rgb(166, 106, 0)'):(dark?'rgb(116, 221, 164)':'rgb(22, 132, 75)'));geometry.push({check:'dots',dark,paused:!!error,colors});
    }
   }
   await frame.evaluate(()=>document.documentElement.classList.remove('dark'));await shot('hero-paused','Enabled sharing paused by server fault: amber header/tab dots and hero error');
   getState().enabled=false;await refresh();assert.equal(await frame.locator('#community-header-label').innerText(),'Community Shield · Off');for(const s of ['.shield-live-dot','.shield-dot'])assert.equal(await frame.locator(s).isVisible(),false);
  });
  await check('unavailable state chips are explicitly hidden',async()=>{
   for(const configured of [false,true]){setState({...structuredClone(initial),configured,broker_url:''});await refresh();for(const id of ['community-active-state','community-overview-state'])assert.equal(await frame.locator('#'+id).getAttribute('hidden'),'');}
  });
  await check('excluded local entries offer app selection or no misleading Share',async()=>{
   const local=extra=>entry('local',{excluded:true,state:'local',display_state:'Stays local',body:'',proposal:null,services:['immich'],choice:{excluded:true},...extra});
   for(const e of [local({reason:'App not recognised'}),local({reason:'you chose not to share'})]){
    await reset([e]);assert.equal(await row('local').getByRole('button',{name:'Share',exact:true}).count(),0);if(await row('local').locator(':scope > details').getAttribute('open')===null)await row('local').locator(':scope > details > summary').click();assert.ok(await row('local').getByRole('combobox').isVisible());
   }
   await shot('excluded-local','Excluded unknown app: no Share action; existing choose-app control retained','#community-shared-card',true);
   await row('local').getByRole('combobox').focus();await row('local').getByRole('combobox').selectOption('immich');await frame.locator('#community-refresh:enabled').waitFor();assert.ok(getState().entries[0].excluded);assert.ok(getState().entries[0].body);assert.equal(await row('local').getByRole('button',{name:'Share',exact:true}).count(),1);await focused('local',null);
   for(const e of [local({reason:'path includes a query or fragment',choice:{excluded:true,service:'immich'}}),local({reason:'you chose not to share',choice:{excluded:true,service:'immich'}})]){await reset([e]);assert.equal(await row('local').getByRole('button',{name:'Share',exact:true}).count(),0);assert.equal(await row('local').getByRole('combobox').count(),0);}
  });
  await check('busy disclosure and row focus after success, disappearance and failure',async()=>{
   await reset([entry('focus')]);let resolve;resolve=hold();const reached=new Promise(r=>arrived=r);
   await row('focus').getByRole('button',{name:"Don't share",exact:true}).click();await reached;assert.ok(await frame.locator('#community-info').isDisabled());resolve();release=null;await frame.locator('#community-refresh:enabled').waitFor();await focused('focus','share');assert.equal(await frame.evaluate(()=>document.activeElement.textContent),'Share');assert.ok(await frame.locator('#community-info').isEnabled());
   fail=true;await row('focus').getByRole('button',{name:'Share',exact:true}).click();await frame.locator('#community-refresh:enabled').waitFor();await focused('focus','share');assert.ok(await frame.locator('#community-message').innerText());
   await reset([entry('local',{state:'local',display_state:'Stays local',reason:'App not recognised',body:'',proposal:null,services:['immich']})]);await row('local').getByRole('button',{name:'Never share',exact:true}).click();await frame.locator('#community-refresh:enabled').waitFor();await focused('local',null);
   await reset([entry('retry',{state:'failed',display_state:'Not sent',failure:'temporary error'})]);await row('retry').getByRole('button',{name:'Try again',exact:true}).click();await frame.locator('#community-refresh:enabled').waitFor();await focused('retry',null);
   await reset([entry('focus')]);resolve=hold();const reachedAgain=new Promise(r=>arrived=r);await row('focus').getByRole('button',{name:"Don't share",exact:true}).click();await reachedAgain;await frame.locator('#community-header-pill').focus();resolve();release=null;await frame.locator('#community-refresh:enabled').waitFor();assert.equal(await frame.evaluate(()=>document.activeElement.id),'community-header-pill');
  });
  setState(structuredClone(original));await refresh();
  await check('visible refresh edge, light switch ring and mobile text alignment',async()=>{
   for(const width of [1280,390]){
    await page.setViewportSize({width,height:900});const m=await frame.evaluate(paint=>{
     const q=s=>document.querySelector(s),r=e=>e.getBoundingClientRect(),text=e=>{const node=[...e.childNodes].find(n=>n.nodeType===3&&n.textContent.trim());const range=document.createRange();range.selectNodeContents(node);return range.getBoundingClientRect();},nav=q('nav'),old=nav.scrollLeft;nav.scrollLeft=0;
     const card=q('#community-shared-card'),s=getComputedStyle(card),b=q('#community-refresh'),bs=getComputedStyle(b),tile=q('.shield-emblem-tile'),title=q('.shield-title-row h2'),sw=getComputedStyle(q('#community-switch'));
     const result={width:innerWidth,logo:r(q('.brand-logo')).x+paint.left/paint.width*r(q('.brand-logo')).width,firstText:text(q('nav .item')).x,titleCenter:r(title).y+r(title).height/2,tileCenter:r(tile).y+r(tile).height/2,infoText:text(q('#community-info')).x,benefitText:text(q('.shield-benefits li')).x,refresh:r(b).right,border:bs.borderRightColor,borderWidth:parseFloat(bs.borderRightWidth),content:r(card).right-parseFloat(s.paddingRight)-parseFloat(s.borderRightWidth),rowRight:r(q('.shield-pattern-actions')).right,iconRight:r(q('[data-count="updates"] .shield-stat-icon')).right,track:sw.backgroundColor,ring:sw.borderColor,ringWidth:parseFloat(sw.borderWidth)};nav.scrollLeft=old;return result;
    },geometry.find(g=>g.check==='alignment'&&g.width===width&&!g.dark).paint);
    assert.equal(m.refresh,m.content);assert.equal(m.rowRight,m.content);assert.equal(m.iconRight,m.content);assert.notEqual(m.border,'rgba(0, 0, 0, 0)');assert.ok(m.borderWidth>=1);assert.equal(m.track,'rgb(125, 211, 252)');assert.equal(m.ring,'rgb(223, 245, 255)');assert.equal(m.ringWidth,1);
    if(width===390){assert.equal(m.logo,16);assert.equal(m.firstText,16);assert.ok(Math.abs(m.titleCenter-m.tileCenter)<1);assert.ok(Math.abs(m.infoText-m.benefitText)<1,JSON.stringify(m));}geometry.push({check:'alignment',...m});
   }
  });
 }finally{release?.resolve();release=null;await page.unroute('**/api/community/item',itemRoute);setState(original);await refresh();}
};
