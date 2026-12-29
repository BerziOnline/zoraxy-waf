'use strict';
// A security test of your own network: many different attacks within a second.
// It is one task, no request of it is suggested for Allow, and one click ends it.
// Alone, the same attack is judged by what it shows.
// Usage: node tests/security_test_browser.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/security-test';
const BASE = 'http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';
const JSON_TYPE = 'application/json', OK = JSON.stringify({author: 'demo', text: 'Hello'});
const LARGE = ['POST', '/orders', JSON.stringify({note: 'x'.repeat(90000)})], SQL = JSON.stringify({note: "1' OR 1=1-- UNION SELECT password FROM users"});
// [method, address, body, content type, user agent]
const PROBES = [
  ['PUT', '/comments', OK],
  ['GET', '/download?file=;cat+/etc/passwd', ''],
  LARGE,
  ['POST', '/comments', OK, 'text/x-shellscript'],
  ['POST', '/orders', SQL],
  ['POST', '/comments', OK, JSON_TYPE, 'sqlmap/1.8'],
  ['POST', '/comments?a=%0d%0aGET%20/x%20HTTP/1.1', OK],
];

(async () => {
  fs.mkdirSync(out, {recursive: true});
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {env: {...process.env, WAF_FIXTURE_SEED: require('node:path').resolve('tests/fixtures/block_large_seed.py')}, stdio: ['ignore', 'pipe', 'inherit']});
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
    const send = async ([method, uri, body, type = JSON_TYPE, agent = 'demo-client/2.1'], ip = '10.0.0.41') => {
      const limit = 48 << 10, whole = Buffer.from(body), cut = whole.subarray(0, limit);
      const r = await page.context().request.post('http://127.0.0.1:18482/inspect', {data: {method, host: 'api.example', hostname: 'api.example', request_uri: uri, proto: 'HTTP/1.1', client_ip: ip, remote_addr: ip + ':4000', route_id: 'api.example', protocol_version: 1, body_included: true, body: cut.toString('base64'), body_truncated: whole.length > limit, content_length: whole.length, header: {'User-Agent': [agent], 'Accept': ['*/*'], ...(body ? {'Content-Type': [type], 'Content-Length': [String(whole.length)]} : {})}}});
      return r.ok() ? r.json() : {status: r.status(), text: await r.text()};
    };
    const tasks = () => page.locator('#todo').innerText(), card = page.locator('#event-card');
    // The task list may lag two seconds behind the requests.
    const reload = async () => { await page.waitForTimeout(2100); await page.reload(); await page.waitForFunction(() => !document.getElementById('activity').hidden && document.getElementById('hm-limited').textContent !== '–'); await page.waitForTimeout(500); };
    const width = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    // Newest first, one row per request.
    const open = async (method, path, nth = 0) => {
      await page.locator('nav [data-tab=events]').click();
      const row = page.locator('#event-list tbody tr:not(.detail-row)', {hasText: method + ' ' + path}).nth(nth);
      await row.locator('.event-link').click();
      await card.locator('.decision-suggestion').waitFor();
      await card.getByText(/Checked against stored events since|Unsupported exception|Settings changed/).waitFor();
      await card.getByRole('button', {name: /^Keep|^Ask me/}).waitFor();
      return (await card.locator('.decision-suggestion').innerText()).replace(/\s+/g, ' ');
    };
    for (const p of PROBES) { const r = await send(p); check(`${p[0]} ${p[1]} refused`, r.action === 'deny', JSON.stringify(r).slice(0, 120)); }
    await reload();
    check('one task for the whole test', /Security test or scan/.test(await tasks()) && !/flagged request|Large (request|upload)/.test(await tasks()), await tasks());
    await page.screenshot({path: `${out}/task.png`});
    const cards = [['PUT', '/comments', 0, 'put'], ['POST', '/orders', 0, 'sql'], ['GET', '/download', 0, 'command'], ['POST', '/comments', 2, 'type'], ['POST', '/comments', 0, 'smuggling'], ['POST', '/orders', 1, 'large']];
    for (const [method, path, nth, shot] of cards) {
      const s = await open(method, path, nth);
      check(`${shot}: suggests to keep blocking`, /^Suggested: Keep blocking/.test(s) && /security test or a scan/.test(s), s);
      check(`${shot}: Allow is not highlighted`, !await card.getByRole('button', {name: /^Allow/}).evaluateAll(bs => bs.some(b => b.classList.contains('primary'))));
      check(`${shot}: Keep is highlighted`, await card.locator('.keep-blocking').evaluate(b => b.classList.contains('primary') && b.textContent === 'Keep all 6 blocked'));
      check(`${shot}: no error text`, !/Unsupported|undefined|null/.test(await card.innerText()), '');
      check(`${shot}: no overflow`, await width() <= 0);
      await card.screenshot({path: `${out}/card-${shot}.png`});
      await card.getByRole('button', {name: /Events$/}).or(card.getByRole('link', {name: /Events$/})).first().click();
    }
    await page.setViewportSize({width: 1280, height: 900});
    await open('PUT', '/comments'); await card.screenshot({path: `${out}/card-put-1280.png`});
    await page.setViewportSize({width: 390, height: 844});
    if (process.env.SHOTS_ONLY) throw Error('screenshots only');
    const terms = await card.locator('.decision-facts dt').allInnerTexts();
    check('one fact per line, named', JSON.stringify(terms) === JSON.stringify(['Reason', 'Sent by', 'Seen', 'Where', 'What changes', 'How long', 'Stored requests']), terms.join(' | '));
    // One click decides the whole test, Undo asks again.
    await card.getByRole('button', {name: 'Keep all 6 blocked'}).click();
    await page.getByText(/^All 6 stay blocked\./).waitFor();
    await page.getByRole('button', {name: 'Undo'}).click(); await page.getByText('Listed under To do again.').waitFor();
    await reload(); check('Undo asks about the test again', /Security test or scan/.test(await tasks()), await tasks());
    await open('PUT', '/comments'); await card.getByRole('button', {name: 'Keep all 6 blocked'}).click(); await page.getByText(/^All 6 stay blocked\./).waitFor();
    await reload();
    check('the whole test is done', !/Security test|flagged request|Large (request|upload)/.test(await tasks()), await tasks());
    // The same attacks alone, on another day's terms: the request itself decides.
    const alone = async (p, method, path) => { await send(p, '10.0.0.77'); await reload(); await page.locator('nav [data-tab=events]').click(); return open(method, path); };
    const sql = await alone(['POST', '/reviews', SQL], 'POST', '/reviews');
    check('clear SQL injection alone', /^Suggested: Keep blocking .*3 SQL injection checks hit the same field/.test(sql), sql);
    await card.screenshot({path: `${out}/card-sql-alone.png`});
    check('no page errors', !errors.length, errors.join(' | '));
  } catch (e) {
    console.error(e);
    failures.push('exception');
  } finally {
    if (browser) await browser.close();
    fixture.kill('SIGTERM');
  }
  assert.deepEqual(failures, [], 'failures: ' + failures.join(', '));
  console.log('security test: all checks passed');
})().catch(e => { console.error(e.message); process.exit(1); });
