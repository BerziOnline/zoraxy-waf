'use strict';
// Settings subpages read as one ordered list: every setting is a row, its
// control sits in one column with one width and one height, and controls that
// used to stand side by side can no longer start at different heights.
// Usage: node tests/settings_layout_browser.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/settings-layout';
const pages = [['protection', '#settings'], ['expiry', '#settings'], ['advanced', '#settings'], ['alerts', '#alerts']];

function measure(sel) {
  const root = document.querySelector(sel);
  const vis = e => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  const controls = [...root.querySelectorAll('select, input:not([type=checkbox]):not([type=radio]):not([type=hidden])')]
    .filter(vis).filter(c => !c.closest('dialog, .field-info-text, #settings-menu'));
  const box = c => { const b = c.getBoundingClientRect(); return {id: c.id || c.name, left: Math.round(b.left), width: Math.round(b.width), height: Math.round(b.height), top: Math.round(b.top)}; };
  const boxes = controls.map(box);
  // Rows that place several controls next to each other.
  const sideBySide = [];
  for (const a of boxes) for (const b of boxes) if (a.id < b.id && a.left !== b.left && Math.abs(a.top - b.top) < 60) sideBySide.push([a.id, a.top, b.id, b.top]);
  const rootBox = root.getBoundingClientRect();
  return {
    count: boxes.length,
    lefts: [...new Set(boxes.map(b => b.left))],
    widths: [...new Set(boxes.map(b => b.width))],
    heights: [...new Set(boxes.map(b => b.height))],
    sideBySide,
    overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
    rootWidth: Math.round(rootBox.width),
    boxes,
  };
}

(async () => {
  fs.mkdirSync(out, {recursive: true});
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {env: {...process.env, WAF_STORED_SETTINGS: 'retained'}, stdio: ['ignore', 'pipe', 'inherit']});
  let browser;
  const report = {};
  try {
    await new Promise((ok, fail) => {
      const timer = setTimeout(() => fail(Error('fixture timeout')), 30000);
      fixture.stdout.on('data', chunk => { if (String(chunk).includes('UI fixture ready')) { clearTimeout(timer); ok(); } });
      fixture.once('exit', code => { clearTimeout(timer); fail(Error('fixture exit ' + code)); });
    });
    browser = await chromium.launch({chromiumSandbox: false});
    const page = await browser.newPage({viewport: {width: 1280, height: 900}});
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    await page.goto('http://127.0.0.1:18483/zoraxy.html');
    const p = await (await page.waitForSelector('#pluginContextLoader')).contentFrame();
    await p.locator('[data-tab=settings]').click();
    await p.locator('#settings-menu').waitFor();
    for (const width of [1280, 390]) {
      for (const [name, sel] of pages) {
        await page.setViewportSize({width, height: 900});
        if (name === 'alerts') await p.locator('#settings-menu .settings-item').filter({hasText: 'Notifications'}).click();
        else await p.locator(`#settings-menu [data-settings="${name}"]`).click();
        await p.locator(sel).waitFor();
        // Open every collapsed group so its controls count too.
        await p.evaluate(s => document.querySelectorAll(s + ' details:not(.profile-picker)').forEach(d => { d.open = true; }), sel);
        const tall = await p.evaluate(() => document.documentElement.scrollHeight);
        await page.setViewportSize({width, height: Math.min(Math.max(tall + 120, 900), 7000)});
        await p.evaluate(() => scrollTo(0, 0));
        await page.waitForTimeout(150);
        const m = await p.evaluate(measure, sel);
        report[`${name}-${width}`] = m;
        // One back control everywhere: a pill of the same size, left-aligned with the heading.
        const back = await p.evaluate(() => { const b = [...document.querySelectorAll('.page-back')].find(x => x.getClientRects().length), h = b?.closest('section')?.querySelector('h2:not([hidden])'); const r = b?.getBoundingClientRect(); return b && {h: Math.round(r.height), left: Math.round(r.left), headLeft: Math.round(h.getBoundingClientRect().left), radius: getComputedStyle(b).borderTopLeftRadius, name: b.textContent}; });
        assert.ok(back && back.h >= 44 && back.left === back.headLeft && back.radius === '22px' && /^‹ (Settings|Hosts|Overview|Events)$/.test(back.name), `${name}-${width}: back control ${JSON.stringify(back)}`);
        await page.screenshot({path: `${out}/${name}-${width}.png`});
        if (name === 'alerts') await p.locator('#alerts .settings-back').click();
        else await p.locator('#settings-back').click();
        await p.locator('#settings-menu').waitFor();
      }
    }
    // The host page uses the same rows.
    for (const width of [1280, 390]) {
      await page.setViewportSize({width, height: 900});
      await p.locator('[data-tab=hosts]').click();
      await p.locator('#host-list tr[data-host] .host-link').first().click();
      await p.locator('#host-page #host-editor:visible').waitFor();
      await p.evaluate(() => document.querySelectorAll('#host-page details:not(.profile-picker)').forEach(d => { d.open = true; }));
      const tall = await p.evaluate(() => document.documentElement.scrollHeight);
      await page.setViewportSize({width, height: Math.min(Math.max(tall + 120, 900), 7000)});
      await p.evaluate(() => scrollTo(0, 0));
      await page.waitForTimeout(150);
      report[`host-${width}`] = await p.evaluate(measure, '#host-page');
      const loose = await p.evaluate(() => [...document.querySelectorAll('a')].filter(a => a.textContent.trim().startsWith('‹') && !a.classList.contains('page-back')).map(a => a.textContent));
      assert.deepEqual(loose, [], 'every back link uses the shared back control');
      // No selected value may be cut off (as in 'Website (GET, HEAD, POST, OPTIO' on a phone).
      const clipped = await p.evaluate(() => [...document.querySelectorAll('#host-page select, #settings select, #alerts select')].filter(n => n.getClientRects().length).filter(n => { const c = document.createElement('canvas').getContext('2d'), st = getComputedStyle(n); c.font = `${st.fontWeight} ${st.fontSize} ${st.fontFamily}`; const text = n.selectedOptions[0]?.textContent || ''; return c.measureText(text).width > n.clientWidth - parseFloat(st.paddingLeft) - 24; }).map(n => n.id + ': ' + (n.selectedOptions[0]?.textContent || '')));
      assert.deepEqual(clipped, [], `host-${width}: dropdown text cut off`);
      // Save sits after the last host setting and before the separate address settings.
      const order = await p.evaluate(() => { const r = id => document.getElementById(id)?.getBoundingClientRect(), save = [...document.querySelectorAll('#host-page button[type=submit]')].find(b => /^Save( host)?$/.test(b.textContent)); return {save: save && save.getBoundingClientRect().top, last: r('host-timeout').bottom, addresses: r('limits-card').top, inForm: !!save?.closest('#host-form')}; });
      assert.ok(order.save > order.last && order.save < order.addresses && order.inForm, `host-${width}: Save host after the advanced settings and before the address settings ${JSON.stringify(order)}`);
      await page.screenshot({path: `${out}/host-${width}.png`});
      // The address form left #host-advanced (it is its own form after Save host) and keeps the same rows.
      await p.locator('#address-add').click();
      await p.locator('#budget-form:visible').waitFor();
      await page.waitForTimeout(150);
      report[`address-${width}`] = await p.evaluate(measure, '#budget-form');
      await p.locator('#budget-form').screenshot({path: `${out}/address-${width}.png`});
      await p.locator('#address-cancel').click();
      await p.locator('#host-cancel').click();
    }
    fs.writeFileSync(`${out}/layout.json`, JSON.stringify(report, null, 1));
    assert.deepEqual(errors, [], 'page errors');
    for (const [key, m] of Object.entries(report)) {
      const brief = JSON.stringify({lefts: m.lefts, widths: m.widths, heights: m.heights, sideBySide: m.sideBySide.slice(0, 4)});
      assert.ok(m.count > 0, key + ': no controls measured');
      assert.equal(m.overflow, false, key + ': horizontal overflow');
      assert.deepEqual(m.sideBySide, [], key + ': controls side by side ' + brief);
      assert.equal(m.lefts.length, 1, key + ': controls start at different x ' + brief);
      assert.equal(m.widths.length, 1, key + ': controls of different width ' + brief);
      assert.equal(m.heights.length, 1, key + ': controls of different height ' + brief);
    }
    console.log(JSON.stringify({result: 'PASS', pages: Object.keys(report).length}));
  } finally {
    if (browser) await browser.close();
    fixture.kill();
  }
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
