'use strict';
// Live refresh must not cause glitches or jumps while the admin decides ("Keep blocking" / "Allow for 1 year").
// Cause: api/hosts changes on every poll on a busy host (requests per host),
// so the host list and the open decision were rebuilt every 9 s: the open decision lost its
// disclosures and focus, re-ran its stored-events check and moved its buttons.
// Here every api/hosts answer carries a ticking request counter, as on a busy instance.
// Usage: node tests/live_refresh_stability.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/live-refresh';
const CYCLE = 9500; // hosts are re-read every third 3-s tick

(async () => {
  fs.mkdirSync(out, {recursive: true});
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {env: {...process.env, WAF_STORED_SETTINGS: 'review'}, stdio: ['ignore', 'pipe', 'inherit']});
  let browser;
  try {
    await new Promise((ok, fail) => {
      const timer = setTimeout(() => fail(Error('fixture timeout')), 30000);
      fixture.stdout.on('data', chunk => { if (String(chunk).includes('UI fixture ready')) { clearTimeout(timer); ok(); } });
      fixture.once('exit', code => { clearTimeout(timer); fail(Error('fixture exit ' + code)); });
    });
    browser = await chromium.launch({chromiumSandbox: false});
    const page = await browser.newPage({viewport: {width: 1280, height: 800}});
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    let tick = 0;
    await page.route(/\/api\/hosts(\?|$)/, async route => {
      const response = await route.fetch(), json = await response.json();
      tick++;
      for (const h of json.hosts || []) { h.requests = (h.requests || 0) + tick * 7; if (h.learning) h.learning.requests = (h.learning.requests || 0) + tick * 7; }
      await route.fulfill({response, json});
    });
    await page.goto('http://127.0.0.1:18483/zoraxy.html');
    const p = await (await page.waitForSelector('#pluginContextLoader')).contentFrame();
    await p.evaluate(() => { window.__shift = 0; new PerformanceObserver(l => { for (const e of l.getEntries()) if (!e.hadRecentInput && e.startTime > (window.__reset || 0)) { window.__shift += e.value; (window.__shifts ||= []).push([Math.round(e.startTime), (window.__rebuilds || []).slice(-3)], (e.sources || []).map(s => [s.node?.nodeName, s.node?.className || s.node?.id || '', (s.node?.textContent || '').slice(0, 40), Math.round(s.previousRect.top), Math.round(s.currentRect.top)])); } }).observe({type: 'layout-shift', buffered: false}); });
    const failures = [];
    const check = (name, ok, detail = '') => { console.log(`${name}: ${ok ? 'PASS' : 'FAIL'} ${detail}`); if (!ok) failures.push(name); };

    // 1. Hosts list: an invisible counter must not rebuild the rows.
    await p.locator('nav [data-tab=hosts]').click();
    await p.locator('#host-list tbody tr[data-host]').first().waitFor();
    await p.evaluate(() => document.querySelectorAll('#host-list tbody tr').forEach(n => { n.__kept = 1; }));
    const ticks0 = tick;
    await page.waitForTimeout(2 * CYCLE);
    check('hosts were re-read meanwhile', tick - ticks0 >= 2, `(${tick - ticks0} reads)`);
    check('host rows kept', await p.evaluate(() => [...document.querySelectorAll('#host-list tbody tr')].every(n => n.__kept === 1)));

    // 2. Open decision: disclosures, focus, its check and its buttons stay while hosts refresh.
    await p.locator('tr[data-host="site-000.example"]').getByRole('link', {name: /^Review \d+ decisions? ›$/}).click();
    const card = p.locator('#review-findings article.open-decision');
    await card.waitFor();
    await page.waitForTimeout(1500);
    await card.locator('summary', {hasText: 'Technical details'}).click();
    const keep = card.getByRole('button', {name: 'Keep blocking', exact: true});
    await keep.focus();
    await page.waitForTimeout(600);
    const before = await p.evaluate(() => { const c = document.querySelector('#review-findings article.open-decision'); c.__kept = 1; window.__shift = 0; window.__shifts = []; window.__reset = Math.round(performance.now()); window.__rebuilds = []; new MutationObserver(m => { for (const r of m) if (r.removedNodes.length) window.__rebuilds.push(Math.round(performance.now())); }).observe(document.getElementById('review-findings'), {childList: true}); const b = [...c.querySelectorAll('button')].map(x => x.getBoundingClientRect().top); return {buttons: b, y: scrollY}; });
    const reads = tick;
    await page.waitForTimeout(2 * CYCLE);
    const after = await p.evaluate(() => { const c = document.querySelector('#review-findings article.open-decision'); return {kept: c?.__kept === 1, open: !!c && [...c.querySelectorAll('details')].some(d => d.open && d.querySelector('summary').textContent === 'Technical details'), focus: document.activeElement?.textContent, buttons: c ? [...c.querySelectorAll('button')].map(x => x.getBoundingClientRect().top) : [], shift: window.__shift, y: scrollY}; });
    check('hosts were re-read during the decision', tick - reads >= 2, `(${tick - reads} reads)`);
    check('open decision kept', after.kept);
    check('Technical details stays open', after.open);
    check('focus stays on Keep blocking', after.focus === 'Keep blocking', `(${after.focus})`);
    check('buttons did not move', JSON.stringify(after.buttons) === JSON.stringify(before.buttons), JSON.stringify([before.buttons, after.buttons]));
    check('no layout shift without input', after.shift < 0.001, `(${after.shift.toFixed(4)}) ${JSON.stringify(await p.evaluate(() => [window.__reset, window.__rebuilds, window.__shifts || []]))}`);

    // 3. Deciding: the next decision opens complete; its buttons do not move afterwards.
    const firstTitle = await card.locator('h3').innerText();
    await keep.click();
    const next = p.locator('#review-findings article.open-decision');
    await p.waitForFunction(t => { const h = document.querySelector('#review-findings article.open-decision h3'); return h && h.textContent !== t; }, firstTitle);
    const tops = () => p.evaluate(() => [...document.querySelectorAll('#review-findings article.open-decision .row-actions button')].map(b => [b.textContent, Math.round(b.getBoundingClientRect().top)]));
    const first = await tops();
    await page.waitForTimeout(1500);
    const later = await tops();
    check('next decision: buttons stay in place', JSON.stringify(first.map(x => x[1])) === JSON.stringify(later.map(x => x[1])), JSON.stringify([first, later]));
    await page.screenshot({path: `${out}/after-decision-1280.png`});
    // Screenshots of one open and one closed decision card at both widths.
    for (const width of [1280, 390]) {
      await page.setViewportSize({width, height: 1500});
      await page.waitForTimeout(300);
      await p.locator('#review-findings').evaluate(n => n.scrollIntoView({block: 'start'}));
      await p.locator('#review-findings').screenshot({path: `${out}/decisions-${width}.png`});
    }
    check('no page errors', !errors.length, errors.join(' | '));
    assert.deepEqual(failures, []);
    console.log('live refresh stability: PASS');
  } finally {
    await browser?.close();
    fixture.kill('SIGTERM');
  }
})().catch(e => { console.error(e); process.exit(1); });
