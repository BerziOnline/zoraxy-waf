'use strict';
// Links in alerts open the plugin page at what the alert is about, and the
// page reports the address it is opened with (unless the admin keeps another).
// Usage: node tests/alert_links_browser.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/alert-links';
const BASE = 'http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';
const ID = '0cbe5f0a1b2c3d4e5f60718293a4b5c6';

(async () => {
  fs.mkdirSync(out, {recursive: true});
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {env: {...process.env, WAF_FIXTURE_SEED: path.resolve('tests/fixtures/alert_links_seed.py')}, stdio: ['ignore', 'pipe', 'inherit']});
  let browser;
  const failures = [];
  const check = (name, ok, detail = '') => { console.log(`${name}: ${ok ? 'PASS' : 'FAIL'} ${detail}`); if (!ok) failures.push(name); };
  try {
    await new Promise((ok, fail) => {
      const timer = setTimeout(() => fail(Error('fixture timeout')), 30000);
      fixture.stdout.on('data', chunk => { if (String(chunk).includes('UI fixture ready')) { clearTimeout(timer); ok(); } });
      fixture.once('exit', code => { clearTimeout(timer); fail(Error('fixture exit ' + code)); });
    });
    browser = await chromium.launch({chromiumSandbox: false});
    const errors = [];
    const open = async (hash, width) => {
      const page = await browser.newPage({viewport: {width, height: 844}});
      page.on('pageerror', e => errors.push(String(e)));
      if (process.env.SCROLL_DEBUG) await page.addInitScript(() => { window.__log = []; addEventListener('scroll', () => window.__log.push([Math.round(performance.now()), scrollY, document.documentElement.scrollHeight]), {passive: true}); });
      await page.goto(BASE + hash);
      await page.locator('nav [data-tab=events]').waitFor();
      return page;
    };
    const link = async page => page.evaluate(async () => (await fetch('api/alert-link')).json());

    // 1. One request: Events opens with exactly this request and its details.
    for (const width of [390, 1280]) {
      const page = await open('#open-event=' + ID, width);
      const card = page.locator('#event-card');
      await card.waitFor({timeout: 15000});
      const rows = await page.locator('#event-list tbody tr:not(.detail-row)').count();
      const active = await page.locator('nav [data-tab=events]').getAttribute('aria-selected');
      const scope = await page.locator('#events-scope').textContent();
      const text = await page.locator('#event-list').textContent();
      check(`event link ${width}: events tab, one row, details open`, active === 'true' && rows === 1 && /client_perf/.test(text) && /from the alert/.test(scope), `rows=${rows} active=${active} scope=${scope}`);
      await page.waitForTimeout(3500);
      const box = await card.boundingBox();
      check(`event link ${width}: focus on the card without a frame`, await page.evaluate(() => document.activeElement?.id === 'event-card' && getComputedStyle(document.activeElement).outlineStyle === 'none'));
      if (process.env.SCROLL_DEBUG) console.log('scrolllog', width, JSON.stringify(await page.evaluate(() => window.__log)));
      // Scrolled to the card as far as the page allows: it starts in the upper
      // part of the view, or the page is at its end and the whole card shows.
      const view = await page.evaluate(() => ({h: innerHeight, atEnd: Math.ceil(scrollY + innerHeight) >= document.documentElement.scrollHeight - 2}));
      check(`event link ${width}: card scrolled into view`, box && box.y >= -2 && (box.y < view.h * 0.4 || (view.atEnd && box.y + box.height <= view.h + 2)), JSON.stringify({box, view}));
      check(`event link ${width}: no horizontal scroll`, await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.screenshot({path: `${out}/event-link-${width}.png`});
      // 2. The page reported its own address.
      await page.waitForFunction(async () => (await (await fetch('api/alert-link')).json()).base !== '', null, {timeout: 10000});
      const l = await link(page);
      check(`address learned ${width}`, l.base === BASE && l.manual === false, JSON.stringify(l));
      await page.close();
    }

    // 3. Several requests: the list filtered to host, request and time.
    {
      const since = new Date(Date.now() - 45 * 60000).toISOString().replace(/\.\d+Z$/, 'Z');
      const page = await open('#open-events?' + new URLSearchParams({host: 'mm.example', method: 'POST', path: '/api/v4/uploads/{id}', limit_kind: 'fields', since}), 1280);
      await page.waitForFunction(() => document.querySelectorAll('#event-list tbody tr').length === 3 && /From an alert/.test(document.querySelector('#events-scope').textContent), null, {timeout: 15000}).catch(() => {});
      const text = await page.locator('#event-list').textContent();
      const rows = await page.locator('#event-list tbody tr').count();
      const chip = await page.locator('#chips [aria-pressed=true]').getAttribute('data-chip');
      check('list link: three upload requests of mm.example only, all results', chip === '' && rows === 3 && !/client_perf/.test(text) && !/other\.example/.test(text), `rows=${rows}`);
      await page.screenshot({path: `${out}/events-link-1280.png`});
      await page.close();
    }

    // 4. A tab.
    {
      const page = await open('#open-tab=exceptions', 390);
      await page.waitForFunction(() => !document.querySelector('#exceptions').hidden, null, {timeout: 10000}).catch(() => {});
      check('tab link: exceptions', !(await page.locator('#exceptions').evaluate(n => n.hidden)));
      await page.close();
    }

    // 5. Kept address: learning no longer changes it; clearing goes back to automatic.
    {
      const page = await open('', 390);
      await page.locator('nav [data-tab=settings]').click();
      await page.locator('[data-tab=alerts].settings-item').click();
      const input = page.locator('#alert-link-base');
      await input.scrollIntoViewIfNeeded();
      await input.fill('https://waf.example/plugin.ui/x/ui');
      await page.locator('#alert-link-save').click();
      await page.waitForFunction(() => /\(kept\)/.test(document.querySelector('#alert-link-state').textContent), null, {timeout: 10000}).catch(() => {});
      check('pinned address shown', /waf\.example\/plugin\.ui\/x\/ui\/ \(kept\)/.test(await page.locator('#alert-link-state').textContent()));
      await page.locator('#alert-link-settings').screenshot({path: `${out}/alert-link-settings-390.png`});
      await page.reload();
      await page.locator('nav [data-tab=events]').waitFor();
      await page.waitForTimeout(1500);
      const kept = await link(page);
      check('reload keeps the pinned address', kept.base === 'https://waf.example/plugin.ui/x/ui/' && kept.manual, JSON.stringify(kept));
      await page.locator('nav [data-tab=settings]').click();
      await page.locator('[data-tab=alerts].settings-item').click();
      await page.locator('#alert-link-base').fill('');
      await page.locator('#alert-link-save').click();
      await page.waitForFunction(() => /\(automatic\)/.test(document.querySelector('#alert-link-state').textContent), null, {timeout: 10000}).catch(() => {});
      const auto = await link(page);
      check('cleared: automatic again', auto.base === BASE && !auto.manual, JSON.stringify(auto));
      await page.close();
    }
    check('no page errors', errors.length === 0, errors.join(' | '));
  } catch (e) {
    console.error(e);
    failures.push('exception');
  } finally {
    if (browser) await browser.close();
    fixture.kill('SIGTERM');
  }
  console.log(failures.length ? `FAILED: ${failures.join(', ')}` : 'ALL PASS');
  process.exit(failures.length ? 1 : 0);
})();
