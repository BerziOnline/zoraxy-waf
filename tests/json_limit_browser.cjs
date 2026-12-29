'use strict';
// JSON the WAF cannot check to the end is refused, also where failed checks let
// requests pass. A harmless chart is checked completely. Large app data that may
// pass with its start checked is logged only. An address too long to check is
// refused as well.
// Usage: node tests/json_limit_browser.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/json-limit';
const BASE = 'http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';
const SQL = "1' OR 1=1-- UNION SELECT password FROM users";
const chart = q => JSON.stringify({dashboard: {panels: [{series: [{values: Array(100).fill(0)}]}]}, q});
const nested = (open, close, n) => `{"x":${open.repeat(n)}0${close.repeat(n)},"q":"${SQL}"}`;

(async () => {
  fs.mkdirSync(out, {recursive: true});
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {env: {...process.env, WAF_FIXTURE_SEED: require('node:path').resolve('tests/fixtures/json_limit_seed.py')}, stdio: ['ignore', 'pipe', 'inherit']});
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
    const page = await browser.newPage({viewport: {width: 390, height: 844}});
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    await page.goto(BASE);
    await page.locator('nav [data-tab=events]').waitFor();
    const send = async (uri, body, ip = '10.0.0.41') => {
      const whole = Buffer.from(body), cut = whole.subarray(0, 48 << 10);
      const r = await page.context().request.post('http://127.0.0.1:18482/inspect', {data: {method: 'POST', host: 'api.example', hostname: 'api.example', request_uri: uri, proto: 'HTTP/1.1', client_ip: ip, remote_addr: ip + ':4000', route_id: 'api.example', protocol_version: 1, body_included: true, body: cut.toString('base64'), body_truncated: cut.length < whole.length, header: {'Content-Type': ['application/json'], 'Content-Length': [String(whole.length)], 'User-Agent': ['demo-client/2.1'], Accept: ['*/*'], Host: ['api.example']}}});
      return r.ok() ? r.json() : {status: r.status(), text: await r.text()};
    };
    const say = r => JSON.stringify(r).slice(0, 160);
    let r = await send('/chart', chart('tom')); check('harmless chart passes', r.action === 'allow' && !r.event_id, say(r));
    r = await send('/chart', chart(SQL)); check('attack behind the chart is blocked', r.action === 'deny' && r.status === 403, say(r));
    r = await send('/deep', nested('{"a":', '}', 1100)); check('nested too deep is refused', r.action === 'deny' && r.status === 400 && r.reason === 'waf-json-depth', say(r));
    r = await send('/wide', nested('[', ']', 700)); check('unpacks to too much is refused', r.action === 'deny' && r.status === 400 && r.reason === 'waf-json-memory', say(r));
    r = await send('/chat', JSON.stringify({t: 'Please check the invoice. '.repeat(4000)})); check('large chat passes', r.action === 'allow', say(r));

    r = await send('/list?fill=' + 'a'.repeat(33 << 10), '{}'); check('address too long is refused', r.action === 'deny' && r.status === 414 && r.reason === 'waf-request-head', say(r));

    const card = page.locator('#event-card'), width = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    await page.waitForTimeout(2100); await page.reload();
    const show = async path => {
      await page.locator('nav [data-tab=events]').click();
      if (await page.locator('#chips [data-chip=""]').isVisible()) await page.locator('#chips [data-chip=""]').click();
      const row = page.locator('#event-list tbody tr:not(.detail-row)', {hasText: 'POST ' + path}).first();
      await row.waitFor();
      return row;
    };
    for (const [path, reason, hint] of [['/deep', 'JSON is nested too deep to check to the end', 'No exception covers this.'], ['/wide', 'JSON unpacks to more than the WAF can check in time', 'raise the field limit for this address'], ['/list', 'Method, address or headers are too long to check', 'No exception covers this.']]) {
      const row = await show(path), text = await row.innerText();
      check(`${path}: listed as blocked with its reason`, /Blocked/.test(text) && /blocked; nothing reached the app/.test(text), text.replace(/\s+/g, ' ').slice(0, 300));
      await row.locator('.event-link').click();
      await card.getByText('No exception covers this.').waitFor();
      const words = (await card.innerText()).replace(/\s+/g, ' ');
      check(`${path}: card names reason and way out`, words.includes(reason) && words.includes(hint) && /Suggested: Keep blocking/.test(words), words.slice(0, 500));
      check(`${path}: nothing to allow`, !await card.getByRole('button', {name: /^Allow/}).isVisible() && !/add an exception|undefined|null/.test(words));
      check(`${path}: no overflow`, await width() <= 0);
      await card.screenshot({path: `${out}/card${path.replace('/', '-')}.png`});
      await card.getByRole('button', {name: /Events$/}).or(card.getByRole('link', {name: /Events$/})).first().click();
    }
    const chat = (await (await show('/chat')).innerText()).replace(/\s+/g, ' ');
    check('chosen partial check: no advice against it, logged only', /as set for this address or host/.test(chat) && /Logged only/.test(chat) && !/Raise the host body limit/.test(chat), chat);
    await page.screenshot({path: `${out}/events.png`, fullPage: true});
    await page.locator('nav [data-tab=overview]').click();
    // The attack behind the chart is a task; requests nothing can allow are none.
    const todo = (await page.locator('#todo').innerText()).replace(/\s+/g, ' ');
    check('no task for them', !/JSON/.test(todo) && /1 flagged request/.test(todo), todo);
    check('no page errors', !errors.length, errors.join(' | '));
  } catch (e) {
    console.error(e);
    failures.push('exception');
  } finally {
    if (browser) await browser.close();
    fixture.kill('SIGTERM');
  }
  assert.deepEqual(failures, [], 'failures: ' + failures.join(', '));
  console.log('json limit: all checks passed');
})().catch(e => { console.error(e.message); process.exit(1); });
