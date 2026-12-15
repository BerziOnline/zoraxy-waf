'use strict';
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

async function check(shape, hosts, exceptions) {
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {env: {...process.env, WAF_STORED_SETTINGS: shape}, stdio: ['ignore','pipe','inherit']});
  let browser;
  try {
    await new Promise((ok, fail) => {
      const timer = setTimeout(()=>fail(Error('fixture timeout')), 30000);
      fixture.stdout.on('data', chunk=>{if(String(chunk).includes('UI fixture ready')){clearTimeout(timer);ok();}});
      fixture.once('exit', code=>{clearTimeout(timer);fail(Error('fixture exit '+code));});
    });
    browser = await chromium.launch({chromiumSandbox:false});
    const page = await browser.newPage({viewport:{width:390,height:844}});
    await page.goto('http://127.0.0.1:18483/zoraxy.html');
    const p = await (await page.waitForSelector('#pluginContextLoader')).contentFrame();
    if(shape==='config-error'){
      await p.locator('#protection-card > summary').filter({hasText:/System status:/}).waitFor();
      const message=await p.evaluate(async()=>(await(await fetch('api/state')).json()).load_error);assert.ok(message,'fixture must have a real config load error');assert.equal(await p.locator('#system-config-error').innerText(),message);assert.ok(await p.locator('#protection-card').evaluate(n=>n.open));const out=process.argv[2]||'build-dev/request-decisions';require('node:fs').mkdirSync(out,{recursive:true});await require('./whole_section_screenshot.cjs')({page,section:p.locator('#protection-card'),out,name:'system-config-fault'});return;
    }
    await p.locator('#notice').waitFor({state:'hidden'});
    const state = () => p.evaluate(async()=>{
      const get = async name=>{const r=await fetch('api/'+name);if(!r.ok)throw Error(r.status);return r.json();};
      const c=(await get('state')).config, rows=(await get('hosts')).hosts;
      return {config:c,effective:rows.map(({host,mode,methods,override})=>({host,mode,methods,override})).sort((a,b)=>a.host.localeCompare(b.host))};
    });
    if(shape==='update'){
      // A newer version of an applied profile waits for the admin: a task of its own, not a note in System status.
      const tt=require('./todo_tasks.cjs'),title='Profile update for quiet.example';await tt.card(p,title).waitFor({timeout:5000});
      const t=await tt.read(p,title);assert.match(t.detail,/Mattermost/);assert.equal(t.go,'Review update ›');assert.equal(t.hold,false,'protection does not wait for a profile update');
      assert.equal(await p.locator('#todo').getAttribute('data-state'),'todo');
      assert.equal(await p.locator('#protection-list').getByText(/profile version/i).count(),0,'no second entry in System status');
      {const out=process.argv[2]||'build-dev/request-decisions';require('node:fs').mkdirSync(out,{recursive:true});await page.screenshot({path:`${out}/overview-profile-update-390.png`});}
      await tt.go(p,title).click();
      // The review opens on a page of its own and shows only what the update changes,
      // never "Remove these exceptions — resume checking" plus the same list again.
      const page2=p.locator('#profile-page');await page2.waitFor({state:'visible',timeout:5000});
      assert.equal(await p.locator('#learning').isVisible(),false,'the review does not open inside Learning');
      const card=page2.locator('.profile-review[data-profile="mattermost"][data-host="quiet.example"]');
      assert.equal(await card.locator('h3').innerText(),'Mattermost profile update · quiet.example');
      assert.match(await card.locator('.profile-summary').innerText(),/^1 new exception · \d+ unchanged$/);
      assert.equal(await card.getByText(/Remove these exceptions|resume checking|newer exception list/).count(),0);
      const fresh=card.locator('.profile-new > li');assert.equal(await fresh.count(),1);
      assert.match(await fresh.innerText(),/\/api\/v4\/users\/\*\/posts\/\*\/set_unread/);
      const kept=card.locator('details.profile-kept');assert.equal(await kept.evaluate(d=>d.open),false,'unchanged lines stay folded');
      const unchanged=Number((await card.locator('.profile-summary').innerText()).match(/(\d+) unchanged/)[1]);
      assert.equal(await kept.locator(':scope > summary').innerText(),`Unchanged (${unchanged})`);assert.equal(await kept.locator(':scope > ul > li').count(),unchanged);
      assert.equal(await card.locator('li:visible').count(),1,'only the new line is open to read');
      // Hit areas, readability and wording of the update review, folded and unfolded.
      for(const open of [true,false]){await kept.evaluate((d,o)=>{d.open=o;},open);const m=await require('./mobile_control_audit.cjs').measure(p);assert.equal(m.tab,'profile-page');assert.deepEqual(m.errors,[]);assert.ok(m.overflow<=0,'overflow '+m.overflow);}
      {const out=process.argv[2]||'build-dev/request-decisions';await page.screenshot({path:`${out}/profile-update-review-390.png`,fullPage:true});}
      await card.getByRole('button',{name:'Apply update',exact:true}).click();
      await card.locator('.inline-notice').filter({hasText:/Mattermost profile applied\./}).waitFor({timeout:5000});
      await p.locator('#profile-back').click();await p.locator('#overview').waitFor({state:'visible'});
      await p.waitForFunction(()=>![...document.querySelectorAll('#todo-list .task-title')].some(n=>n.offsetParent&&/Profile update/.test(n.textContent)),null,{timeout:5000});
      const after=(await state()).config;
      assert.ok(after.hosts['quiet.example'].profiles.some(x=>x.id==='mattermost'&&x.version===5));
      assert.equal(after.exceptions.filter(x=>x.source==='profile:mattermost@5').length,after.exceptions.length,'every line belongs to version 5');
      console.log('update: the profile update is a To do task and opens its review');return;
    }
    if(shape==='keep-due'||shape==='review'){
      const wording=shape==='keep-due'?'still applied until you decide':'not applied now';
      {const tt=require('./todo_tasks.cjs');assert.ok((await tt.read(p,'3 exceptions past review date')).detail.startsWith(wording[0].toUpperCase()+wording.slice(1)));await tt.go(p,'3 exceptions past review date').click();};
      assert.ok((await p.locator('#exception-policy').innerText()).includes(wording),'header repeats the same expiry rule as Overview');
      assert.ok(await p.locator('#exception-list').getByText(new RegExp('Due since .* – '+wording)).first().isVisible());
      const select=p.locator('#exception-list').getByRole('checkbox');for(const box of await select.all())await box.check();
      const extend=p.locator('#extend-selection');assert.equal(await extend.innerText(),shape==='review'?'Extend 2 for 1 year · 2 apply again':'Extend 2 for 1 year');
      if(shape==='review'){const rev=(await state()).config.revision;await extend.click();assert.match(await p.locator('#ask').innerText(),/2 exceptions apply again/);await p.locator('#ask-cancel').click();assert.equal((await state()).config.revision,rev);}
      await p.getByRole('tab',{name:'Overview'}).click();if(shape==='keep-due')return;
    }
    if(shape==='review'){
      const held=await p.evaluate(async()=>(await(await fetch('api/hosts')).json()).hosts.find(h=>h.host==='site-001.example'));
      assert.equal(held.learning.state,'held');assert.equal(held.dropped_login,1);assert.equal(held.findings.filter(f=>f.status==='open').length,0);
      const {go,titles}=require('./todo_tasks.cjs'),sinks=(await state()).config.alerts?.sinks?.length||0,all=await titles(p),holds=await p.locator('#hold-tasks .task:visible .task-title').allInnerTexts(),rowsNow=all.filter(t=>!holds.includes(t));
      const expectRows=[/^Large requests pass partly unchecked$/,/^\d+ flagged requests?$/,/exceptions? past review date$/,/^App profiles ready for/,...(sinks?[]:[/^Blocks by size limits are not reported$/])];
      assert.equal(rowsNow.length,expectRows.length,rowsNow.join(' | '));for(const re of expectRows)assert.ok(rowsNow.some(t=>re.test(t)),re+' in '+rowsNow.join(' | '));
      // Everything that keeps protection from blocking is a coloured task of its own, first in the list.
      assert.deepEqual(holds,['3 decisions open','Learning must restart on 1 host']);assert.deepEqual(all.slice(0,2),holds);
      assert.equal(await p.locator('#todo-count').innerText(),`${expectRows.length+2} tasks`);
      assert.match(await p.locator('#protection-count').innerText(),/1 needs a learning restart/);assert.ok(!await p.locator('#hero').evaluate(n=>n.classList.contains('state-ok')));
      await go(p,'Learning must restart on 1 host').click();assert.equal(await p.locator('#host-review h2').innerText(),held.host);assert.match(await p.locator('#review-findings').innerText(),/Restart learning in Advanced settings/);
      await p.getByRole('tab',{name:'Hosts',exact:true}).click();assert.match(await p.locator('tr[data-host="site-001.example"]').innerText(),/Not blocking yet · learning must restart/);await p.getByRole('tab',{name:'Overview'}).click();
    }
    const counts=await p.evaluate(async()=>{const r=await(await fetch('api/hosts')).json();return r.hosts.map(h=>[h.host,h.findings.filter(f=>f.status==='open').length]);});
    const waiting=counts.filter(h=>h[1]>0);const decide=p.locator('#hold-tasks .task-title').filter({hasText:/decisions? open$/}),openTotal=waiting.reduce((a,h)=>a+h[1],0);
    if(waiting.length)assert.equal(await decide.innerText(),`${openTotal} decision${openTotal===1?'':'s'} open`);
    else assert.equal(await decide.count(),0);
    assert.equal(await p.locator('#review-tasks').getByText(/decisions? open on/).count(),0,'no second entry for the same decisions');
    if(shape==='review'||shape==='quiet'){
      const active=shape==='review';
      assert.deepEqual(waiting,active?[['site-000.example',2],['site-002.example',1]]:[]);
      const alertSinks=(await state()).config.alerts?.sinks?.length||0;
      if(!active){assert.equal(await p.locator('#todo').getAttribute('data-state'),alertSinks?'clear':'todo');if(alertSinks)await p.getByText('Nothing to do. All protected hosts are running normally.',{exact:true}).waitFor();assert.ok(await p.locator('#hero').evaluate((n,clear)=>n.classList.contains('hero-quiet')&&n.classList.contains('state-ok')===clear,alertSinks>0),await p.locator('#hero').innerText());}
      assert.equal(await p.locator('#todo :is(button,a[href]):visible').count(),(active?6:0)+(alertSinks?0:1),'relevant task types including held learning, app profiles and a missing alert receiver');
      assert.equal(await p.locator('#profile-task .task-go').count(),active?1:0,'profile suggestion remains reachable outside the risk queue');
      assert.equal(await p.locator('#activity').evaluate(n=>n.open),false);
      const out=process.argv[2]||'build-dev/request-decisions';require('node:fs').mkdirSync(out,{recursive:true});
      if(active)await require('./decision_navigation_browser.cjs')({page,p,out});
      await require('./overview_status_browser.cjs')({page,p,active,out});
      for(const width of [390,1280]){await page.setViewportSize({width,height:844});await p.evaluate(()=>scrollTo(0,0));await page.evaluate(()=>scrollTo(0,0));const hero=await p.locator('#hero').boundingBox(),todo=await p.locator('#todo').boundingBox(),first=await p.locator('#todo-list .task:visible .task-go').first().boundingBox();console.log(JSON.stringify({width,active,hero,todo}));
        // The status is information below the box. On a desktop all tasks fit; on a phone at least the first task with its button.
        assert.ok(todo.y>=0&&hero.y>=todo.y+todo.height&&(width>700?todo.y+todo.height<=844:!first||first.y+first.height<=844),'To do first, its tasks in view, the status below');assert.equal(await p.locator('#protection-card').evaluate(n=>n.open),false,'tasks alone are not system faults');
        if(active){const b=await p.locator('#todo-list .task:visible .task-go').evaluateAll(ns=>ns.map(n=>n.getBoundingClientRect()).map(r=>({l:Math.round(r.left),r:Math.round(r.right),h:Math.round(r.height)})));assert.ok(b.length>=6&&b.every(x=>x.r===b[0].r&&x.h===b[0].h&&(width>700||x.l===b[0].l)),'task buttons share their edges and height '+JSON.stringify(b));}
        await page.screenshot({path:`${out}/overview-${active?'decisions':'quiet'}-${width}.png`});}
      if(!active){await require('./learning_scope_browser.cjs')({page,p});await require('./host_status_words.cjs')({page,p,out});}if(active){await page.setViewportSize({width:390,height:844});await require('./mobile_control_audit.cjs')({page,p});await require('./host_decisions_browser.cjs')({page,p,out});}console.log(active?'Overview: four risk rows and a separate app-profile link, two hosts have actionable decisions':'Overview: no tasks');return;
    }
    const before = await state();
    if(shape==='retained'){
      const {card:taskCard,go:taskGo}=require('./todo_tasks.cjs');await taskCard(p,/^2 flagged requests$/).filter({hasText:'From your network'}).waitFor({timeout:2500});const task=taskGo(p,/^2 flagged requests$/);
      await task.waitFor({timeout:2500});await task.click();
      await p.waitForFunction(()=>document.querySelectorAll('#event-list tbody tr').length===2);
      assert.doesNotMatch(await p.locator('#event-list').innerText(),/public\/form/);
      await p.locator('[data-chip="blocked"]').click();
      await p.locator('[data-tab="overview"]').click();
    }
    assert.equal(before.config.exceptions.length,exceptions,'retained exceptions');
    assert.ok(before.config.exceptions.some(e=>e.source?.startsWith('profile:')));
    assert.equal(before.effective.length,hosts); assert.ok(before.effective.every(r=>r.host.endsWith('.example')));
    assert.deepEqual(['structured_oversize','upload_oversize','field_overflow','url_field_overflow','expired_exceptions'].map(k=>before.config[k]),['legacy','legacy','prefix_notify','prefix','disable']);
    const measures=require('./screen_measures.cjs');
    const tabs=p.locator('nav [role=tab]');
    assert.deepEqual(await tabs.allTextContents(),['Overview','Hosts','Events','Exceptions','Settings']);
    const strip=await p.locator('nav').evaluate(n=>({client:n.clientWidth,scroll:n.scrollWidth,width:innerWidth,items:[...n.children].map(b=>[b.innerText,b.offsetWidth,getComputedStyle(b).padding])}));
    console.log(JSON.stringify({strip}));assert.ok(strip.scroll<=strip.client,'tab strip fits at 390');
    if(shape==='retained') {
      const out=process.argv[2]||'build-dev/request-decisions';require('node:fs').mkdirSync(out,{recursive:true});
      const shot=async(name,scope)=>{for(const width of [390,1280]){await page.setViewportSize({width,height:844});await scope.evaluate(n=>n.scrollIntoView({block:'start'}));await page.screenshot({path:`${out}/${name}-${width}.png`});}await page.setViewportSize({width:390,height:844});};
      for(const tab of await tabs.all()){
        const id=await tab.getAttribute('aria-controls');await tab.click();
        const m=await measures.screen(p.locator('#'+id));console.log(JSON.stringify({screen:id,...m}));assert.deepEqual(m.forbidden,[],id);assert.equal(m.horizontalOverflow,false,id);assert.deepEqual(m.shortButtons,[],id);assert.ok(m.maxHelpWords<=40,id);
      }
      await shot('five-tabs',p.locator('nav'));await shot('settings-at-rest',p.locator('#settings h2'));
      for(const page_ of ['protection','expiry','advanced','history']){await p.locator(`#settings-menu [data-settings="${page_}"]`).click();await shot(page_==='advanced'?'advanced-settings':'settings-'+page_,p.locator('#settings'));await p.locator('#settings-back').click();}
      for(const [name,id] of [['Notifications','alerts'],['Community Shield','community']]){await p.locator('#settings-menu .settings-item').filter({hasText:name}).click();await p.locator('#'+id).waitFor();await shot(id,p.locator('#'+id));
        // Both pages lead back to the Settings list, not into the Overview.
        await p.locator('#'+id+' .settings-back').click();await p.locator('#settings-menu').waitFor();}
    }
    await p.locator('[data-tab="settings"]').click();
    const settings = p.locator('#settings');
    // Settings is one list of equal cards (title, current state, ›); each opens a page of its own with one Save.
    const cards=settings.locator('#settings-menu > .settings-item');
    assert.deepEqual(await cards.locator('.settings-item-title').allInnerTexts(),['Protection','Notifications','Community Shield','Exceptions after the review date','Advanced','Change history']);
    assert.equal(await settings.locator('input:visible,select:visible,textarea:visible,button[type=submit]:visible').count(),0,'the list has no fields and no Save');
    for(const width of [390,1280]){await page.setViewportSize({width,height:844});const boxes=await cards.evaluateAll(ns=>ns.map(n=>{const r=n.getBoundingClientRect();return Math.round(r.width)+'x'+Math.round(r.height);}));assert.equal(new Set(boxes).size,1,`cards share one size at ${width}: ${boxes}`);}
    await page.setViewportSize({width:390,height:844});
    assert.match(await cards.nth(0).locator('.settings-item-status').innerText(),/^(Learn, then block|Report only|Block|Off) · learning period \d+ days$/);
    assert.match(await cards.nth(3).locator('.settings-item-status').innerText(),/^(Keep applying; mark for review|Stop applying; check again)$/);
    for(const [i,page_] of [[0,'Protection'],[3,'Exceptions after the review date'],[4,'Advanced'],[5,'Change history']]){
      await cards.nth(i).click();assert.equal(await settings.locator('h2').innerText(),page_);assert.equal(await p.locator('#settings-back').textContent(),'‹ Settings');assert.equal(await cards.first().isVisible(),false);
      assert.ok(await settings.locator('button[type=submit]:visible,#save-expiry-policy:visible').count()<=1,page_+': one Save');
      await p.locator('#settings-back').click();await cards.first().waitFor();
    }
    await cards.nth(0).click();
    assert.equal(await settings.locator('input:visible,select:visible,textarea:visible').count(),2,'Protection shows only protection and learning period');
    assert.equal(await settings.locator('#mode-reach').innerText(),`Applies to ${hosts} hosts without their own setting, and to new hosts.`);
    await settings.locator('#mode').selectOption('report');
    await settings.getByRole('button',{name:'Save settings'}).click();
    const askMeasure=await measures.screen(p.locator('#ask[open]'));console.log(JSON.stringify({screen:'confirm default mode',...askMeasure}));assert.deepEqual(askMeasure.forbidden,[]);assert.match(await p.locator('#ask[open]').innerText({timeout:2000}),new RegExp(`Applies to ${hosts} hosts`));
    await p.locator('#ask-cancel').click();
    assert.deepEqual(await state(),before,'declining lower protection writes nothing');
    await settings.locator('#mode').selectOption('block');
    await measures.startActions(p);
    await p.locator('[data-tab="hosts"]').click();
    assert.deepEqual(await measures.endActions(p),{clicks:1,keys:0});
    const search=await measures.screen(p.locator('#host-search').locator('..'));assert.ok(search.fields>=1);assert.equal(search.horizontalOverflow,false);
    const rows=p.locator('#host-list tr[data-host]');assert.equal(await rows.count(),hosts);
    assert.deepEqual(await p.locator('#host-filter option').allTextContents(),['All','Needs attention','Learning','Decisions open']);
    assert.equal(await rows.first().locator('td').count(),2,'one compact host and status, one action group');
    await p.locator('#host-search').fill('site-000');assert.equal(await rows.count(),1);
    await rows.locator('.host-link').click();assert.equal(await p.locator('#host-body').inputValue(),'48');
    const hostBox=await measures.screen(p.locator('#host-editor'));console.log(JSON.stringify({screen:'host box',...hostBox}));assert.ok(hostBox.fields<=3,'at most three host fields before opening Advanced');assert.equal(hostBox.horizontalOverflow,false);assert.deepEqual(hostBox.forbidden,[]);
    assert.ok(await p.locator('#host-form button[type=submit]').isHidden(),'no unchanged Protection save');
    await p.getByText('Advanced settings for this host',{exact:true}).click();
    await p.getByRole('button',{name:'Save host',exact:true}).click();await p.locator('#host-form .inline-notice').waitFor();
    assert.deepEqual(await state(),before,'effective hosts and complete config including revision');
    if(shape==='retained')await require('./request_decisions_browser.cjs')({page,p,state});
    console.log(`${shape}: ${hosts} hosts, ${exceptions} exceptions, no settings changed`);
    if(shape==='many'){
      await p.locator('[data-tab=settings]').click();await p.locator('#settings-menu [data-settings="protection"]').click();await p.locator('#learn-days').fill(String(before.config.learning.days===7?8:7));await settings.getByRole('button',{name:'Save settings'}).click();
      await settings.getByRole('button',{name:'Undo',exact:true}).waitFor({timeout:2000});assert.equal((await state()).config.revision,before.config.revision+1);
      await settings.getByRole('button',{name:'Undo',exact:true}).click();await p.getByText('Settings restored.',{exact:true}).waitFor();const restored=await state();assert.equal(restored.config.revision,before.config.revision+2);restored.config.revision=before.config.revision;assert.deepEqual(restored,before);console.log('Settings: one save; guarded Undo restored all values');
      // Real save; simulate the service reporting that its previous revision cannot be restored.
      await page.route('**/api/config',async route=>{const res=await route.fetch();await route.fulfill({response:res,headers:{...res.headers(),'x-waf-undo-available':'false'}});},{times:1});
      await settings.locator('#learn-days').fill('9');await settings.getByRole('button',{name:'Save settings'}).click();await settings.getByText('Saved. Undo is not available because the change history could not be written.',{exact:true}).waitFor();assert.equal(await settings.getByRole('button',{name:'Undo',exact:true}).count(),0);assert.equal((await state()).config.learning.days,9);
    }
  } finally {if(browser)await browser.close();if(fixture.exitCode===null){const done=once(fixture,'exit');fixture.kill();await done;}}
}
(async()=>{await check('update',1,0);await check('config-error');await check('review',3,92);await check('quiet',1,0);await check('keep-due',3,92);await check('retained',3,92);await check('many',100,300);})().catch(err=>{console.error(err);process.exitCode=1;});
