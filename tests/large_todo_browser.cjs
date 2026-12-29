'use strict';
// A large upload the WAF refuses is a task on the overview: decide it for every
// name in the place at once, or keep it blocked. Both end the task.
// Usage: node tests/large_todo_browser.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/large-todo';
const BASE = 'http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';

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
    const upload = async (path, ip = '10.0.0.41', note = '') => {
      const r = await page.context().request.post('http://127.0.0.1:18482/inspect', {data: {method: 'POST', host: 'api.example', hostname: 'api.example', request_uri: path, proto: 'HTTP/1.1', client_ip: ip, remote_addr: ip + ':4000', route_id: 'api.example', protocol_version: 1, body_included: true, header: {'User-Agent': ['Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0'], Accept: ['*/*'], 'Content-Type': ['multipart/form-data; boundary=b'], 'Content-Length': ['3000000']}, content_length: 3000000, body: Buffer.from((note && '--b\r\nContent-Disposition: form-data; name="prompt"\r\n\r\n' + note + '\r\n') + '--b\r\nContent-Disposition: form-data; name="photo"; filename="cat.jpg"\r\nContent-Type: image/jpeg\r\n\r\n' + 'x'.repeat(48 * 1024)).toString('base64'), body_truncated: true}});
      return r.ok() ? r.json() : {status: r.status(), text: await r.text()};
    };
    const denied = async (path, want) => { const r = await upload(path); check(`${path} ${want ? 'refused' : 'passes'}`, want ? r.action === 'deny' && r.status === 413 : r.action !== 'deny', JSON.stringify(r).slice(0, 200)); };
    const tasks = () => page.locator('#todo').innerText();
    // The task list may lag two seconds behind the requests.
    const reload = async () => { await page.waitForTimeout(2100); await page.reload(); await page.waitForFunction(() => !document.getElementById('activity').hidden && document.getElementById('hm-limited').textContent !== '–'); await page.waitForTimeout(500); };
    await denied('/photo/albums/summer/upload', true);
    await denied('/photo/albums/garden/upload', true);
    await denied('/export', true);
    await reload();
    check('three addresses are one task', /Large requests blocked at 3 addresses/.test(await tasks()), await tasks());
    await page.screenshot({path: `${out}/task.png`});
    await page.getByRole('button', {name: 'Show requests'}).first().click();
    await page.locator('#event-list .event-link').first().waitFor();
    check('lists the three', await page.locator('#event-list tbody tr:not(.detail-row)').count() === 3, await page.locator('#event-list').innerText());
    await page.locator('#event-list tr', {hasText: '/photo/albums/summer/upload'}).locator('.event-link').click();
    const select = page.locator('#event-card .upload-place select');
    await select.waitFor();
    check('says why and offers the wider place', (await select.locator('option').allTextContents()).some(t => t.includes('Any name instead of “summer”')), (await select.locator('option').allTextContents()).join(' | '));
    await select.selectOption('/photo/albums/{any}/upload');
    await page.locator('#event-card .decision-facts').getByText(/\/photo\/albums\/\(any name\)\/upload/).waitFor();
    await page.screenshot({path: `${out}/decide.png`, fullPage: true});
    check('no overflow', await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth) <= 0);
    await page.locator('#event-card').getByRole('button', {name: /^Allow/}).click();
    await page.getByText('Saved one exception for POST api.example/photo/albums/(any name)/upload').waitFor();
    await denied('/photo/albums/summer/upload', false);
    await denied('/photo/albums/next-year/upload', false);
    await denied('/photo/albums/a/b/upload', true);
    await reload();
    check('two addresses are left', /Large requests blocked at 2 addresses/.test(await tasks()), await tasks());
    // Keep the rest blocked, one by one; the last one opens directly.
    await page.getByRole('button', {name: 'Show requests'}).first().click();
    await page.locator('#event-list tr', {hasText: '/photo/albums/a/b/upload'}).locator('.event-link').click();
    await page.locator('#event-card').getByRole('button', {name: 'Keep blocking'}).click();
    await page.getByText('Stays blocked.').waitFor();
    await reload();
    check('one address names itself', /Large upload blocked on api\.example/.test(await tasks()) && /POST \/export/.test(await tasks()), await tasks());
    await page.getByRole('button', {name: 'Decide'}).first().click();
    await page.locator('#event-card').getByRole('button', {name: 'Keep blocking'}).click();
    await page.getByText('Stays blocked.').waitFor();
    await page.screenshot({path: `${out}/kept.png`, fullPage: true});
    await reload();
    check('no task left', !/Large (requests|upload)/.test(await tasks()), await tasks());
    // An attack in an allowed upload: two attack types in one field are never suggested for Allow,
    // and the event names the rule, not the size.
    const attack = await upload('/photo/albums/summer/upload', '10.0.0.41', "1' UNION SELECT password FROM users-- <script>alert(1)</script>");
    check('attack in an allowed upload is refused by a rule', attack.action === 'deny' && attack.status === 403, JSON.stringify(attack).slice(0, 200));
    await reload();
    check('attack is a task', /1 flagged request/.test(await tasks()), await tasks());
    await page.getByRole('button', {name: 'Show requests'}).first().click();
    await page.waitForFunction(() => document.querySelectorAll('#event-list .event-link').length === 1);
    await page.locator('#event-list .event-link').click();
    const suggested = page.locator('#event-card .decision-suggestion');
    await suggested.waitFor();
    check('suggests to keep blocking', /^Suggested: Keep blocking\s+Script injection and SQL injection in one field\./.test(await suggested.innerText()), await suggested.innerText());
    check('names the rule, not the size', /Blocked by a rule, not for its size/.test(await page.locator('#events').innerText()) && !/exceeds the host body limit/.test(await page.locator('#events').innerText()));
    check('Allow stays possible, not highlighted', await page.locator('#event-card').getByRole('button', {name: /^Allow/}).evaluate(b => !b.classList.contains('primary')) && await page.locator('#event-card').getByRole('button', {name: 'Keep blocking'}).evaluate(b => b.classList.contains('primary')));
    await page.screenshot({path: `${out}/attack.png`, fullPage: true});
    check('no overflow on the attack card', await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth) <= 0);
    await page.locator('#event-card').getByRole('button', {name: 'Keep blocking'}).click();
    await page.getByText('Stays blocked.').waitFor();
    await reload();
    check('attack task is done', !/flagged request/.test(await tasks()), await tasks());
    await denied('/export', true);
    await reload();
    check('kept: not asked again', !/Large (requests|upload)/.test(await tasks()), await tasks());
    // The same setting by hand, on the host's page: choose the place, no pattern to type.
    await page.locator('nav [data-tab=hosts]').click(); await page.locator('#host-list tr[data-host="api.example"] .host-link').click();
    await page.locator('#host-advanced > summary').click(); await page.locator('#limit-observations').getByRole('button', {name: 'Review POST /export'}).waitFor();
    const reviews = await page.locator('#limit-observations').innerText();
    check('allowed uploads are not up for review again', !/summer|garden|next-year/.test(reviews) && /a\/b\/upload/.test(reviews), reviews);
    await page.locator('#address-add').click();
    const form = page.locator('#budget-form'), place = form.locator('select').filter({has: page.locator('option', {hasText: 'Any name instead of'})});
    await page.locator('#budget-path').fill('/media/summer/upload');
    await place.selectOption({label: 'Any name instead of “summer”'});
    check('form says what it covers', /\/media\/<any name>\/upload, also names added later/.test(await page.locator('#address-match').textContent()), await page.locator('#address-match').textContent());
    await page.screenshot({path: `${out}/form.png`, fullPage: true});
    await form.getByRole('button', {name: 'Save address settings'}).click(); await page.locator('#ask-ok').click(); await form.waitFor({state: 'hidden'});
    await denied('/media/brand-new/upload', false);
    const saved = async () => page.evaluate(async () => (await (await fetch('api/state')).json()).config.path_budgets.map(p => p.path + ' ' + (p.upload_oversize || '-') + ' ' + (p.body_max_fields || '-')));
    check('form saved the wide setting', (await saved()).includes('/media/{any}/upload prefix -'), (await saved()).join(' | '));
    check('listed in words', /\/media\/\(any name\)\/upload/.test(await page.locator('#budget-list').innerText()), await page.locator('#budget-list').innerText());
    check('no page errors', !errors.length, errors.join(' | '));
  } catch (e) {
    console.error(e);
    failures.push('exception');
  } finally {
    if (browser) await browser.close();
    fixture.kill('SIGTERM');
  }
  assert.deepEqual(failures, [], 'failures: ' + failures.join(', '));
  console.log('large to do: all checks passed');
})().catch(e => { console.error(e.message); process.exit(1); });
