// Walkthrough of exception expiry and e-mail receivers with screenshots (light, dark, mobile).
// Fails on any page error or horizontal overflow on a phone.
// Usage: PLAYWRIGHT_MODULE=... node tests/ui_expiry_walkthrough.cjs <outdir>
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { spawn } = require('node:child_process');
const { join } = require('node:path');
const fs = require('node:fs');
const { showRow } = require('./exception_nav.cjs');
const out = process.argv[2] || '/tmp/ui-expiry';
fs.mkdirSync(out, { recursive: true });
const fixture = spawn('python3', [join(__dirname, 'ui_fixture.py')], { env: process.env, stdio: ['ignore', 'pipe', 'inherit'] });
const base = 'http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';
(async () => {
 let browser; const errors = []; let steps = 0, overflow = 0;
 try {
  await new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error('fixture timeout')), 15000); fixture.stdout.on('data', d => { if (String(d).includes('UI fixture ready')) { clearTimeout(t); resolve(); } }); fixture.once('exit', c => reject(new Error('fixture exit ' + c))); });
  const channel = process.env.PLAYWRIGHT_CHANNEL || 'chrome';
  browser = await chromium.launch({ headless: true, chromiumSandbox: false, ...(channel === 'bundled' ? {} : { channel }) });
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.on('pageerror', e => errors.push(e.message)); page.on('console', m => { if (m.type() === 'error') errors.push(m.text() + ' ' + m.location().url); });
  const shot = async name => { steps++; overflow = Math.max(overflow, await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)); await page.screenshot({ path: join(out, name + '.png'), fullPage: true }); };
  const tab = async t => { if(t==='alerts')await page.locator('[data-tab="settings"]').click();await page.locator(`[data-tab="${t}"]`).click(); await page.waitForTimeout(300); };
  await page.goto(base); await page.locator('#notice').waitFor({ state: 'hidden' });
  await page.locator('#setup-form button[type="submit"]').click(); await page.locator('.inline-notice').filter({ hasText: 'Learning started' }).waitFor();
  // Exceptions in every state: never, a date far away, about to expire, expired, and a line of two rules.
  await page.evaluate(async () => {
   const csrf = document.querySelector('meta[name="waf-csrf"]').content, h = { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'X-WAF-CSRF': csrf };
   const c = (await (await fetch('api/state', { headers: h })).json()).config, at = d => new Date(Date.now() + d * 86400000).toISOString();
   const ex = (id, rule, host, method, path, argument, reason, from, to) => ({ id, rule_id: rule, host, method, path, argument, reason, created_at: at(from), ...(to === null ? { no_expiry: true } : { expires_at: at(to) }) });
   c.field_overflow = 'block_notify'; // exercise explicit rejection policy in learning, not the migration default
   // This expiry/reporting regression exercises an existing installation's
   // partial-body policy. Keep its assertions; fresh rejecting defaults have
   // their own iframe walkthrough and must not change this fixture's meaning.
   c.structured_oversize = 'legacy'; c.upload_oversize = 'legacy';
   c.exceptions.push(ex('a', 942151, 'chat.example.com', 'POST', '/api/v4/posts', 'json.message', 'Chat messages may contain SQL-like text', -200, null),
    ex('b', 930120, 'reports.example.com', 'POST', '/api/import/*', 'json.settings.profile', 'Field name looks like a dotfile, checked', -30, 335),
    ex('c', 920420, 'photos.example.com', 'GET', '/api/server/version', '', 'Mobile app sends a content type without a body', -360, 5),
    ex('d', 941100, 'shop.example.com', 'POST', '/search', 'q', 'Product search with HTML markup, checked', -400, -3),
    ex('e1', 932230, 'chat.example.com', 'POST', '/hooks/*', 'json.text', 'Alert texts quote command lines', -100, 265), ex('e2', 932250, 'chat.example.com', 'POST', '/hooks/*', 'json.text', 'Alert texts quote command lines', -100, 265),
    ex('f', 200005, 'reports.example.com', 'POST', '/api/import', '', 'Bulk import sends several thousand fields', -10, 355),
    { ...ex('s', 0, 'login.example.com', 'POST', '/application/o/token/', 'client_secret', 'Random secret, only compared', -50, 315), all_rules: true });
   const r = await fetch('api/config', { method: 'PUT', headers: h, body: JSON.stringify(c) }); if (!r.ok) throw new Error(await r.text());
  });
  // Requests that pass partly inspected: over the field limit (with the exception for it), a cut JSON body, a cut upload.
  {
   const send = async (uri, ctype, body, cut) => { const r = await page.request.post('http://127.0.0.1:18482/inspect', { data: { method: 'POST', host: 'reports.example.com', hostname: 'reports.example.com', request_uri: uri, proto: 'HTTP/1.1', client_ip: '203.0.113.10', remote_addr: '203.0.113.10:4000', route_id: 'reports.example.com', protocol_version: 1, header: { 'User-Agent': ['Mozilla/5.0'], 'Accept': ['*/*'], 'Content-Type': [ctype], 'Content-Length': [String(body.length)] }, body_included: true, body: Buffer.from(body).toString('base64'), body_truncated: cut } }); const d = await r.json(); if (d.action !== 'allow' || !d.event_id) throw new Error(uri + ': ' + JSON.stringify(d)); };
   await send('/api/import', 'application/json', '{' + Array.from({ length: 1200 }, (_, i) => `"f${i}":"v"`).join(',') + '}', false);
   await send('/api/other', 'application/json', '{' + Array.from({ length: 1200 }, (_, i) => `"f${i}":"v"`).join(',') + '}', false); // no exception: a finding while the host learns
   // Zoraxy cuts by size at a whole KiB; a shorter cut would be a client pause.
   const kib = start => start + 'a'.repeat(1024 - start.length);
   await send('/api/report', 'application/json', kib('{"text":"'), true);
   await send('/files', 'multipart/form-data; boundary=XX', kib('--XX\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n\r\n'), true);
  }
  await page.reload(); await page.locator('#notice').waitFor({ state: 'hidden' });
  await page.locator('#todo-list .task:visible').filter({has:page.locator('.task-title',{hasText:'1 exception past review date'})}).filter({hasText:'Still applied until you decide'}).waitFor();
  if(!await page.locator('#protection-card').evaluate(n=>n.open))await page.locator('#protection-card > summary').click();await page.locator('#protection-list').filter({ hasText: 'Passed partly inspected in the last 24 hours: reports.example.com (3)' }).waitFor();
  { const n = await page.locator('#hm-partial').textContent(); if (n.trim() !== '4') throw new Error('Not fully inspected must count every request that passed partly inspected (2 over the field limit, a JSON body, an upload): ' + n); }
  await shot('overview-light');
  await tab('hosts'); await page.locator('tr[data-host="reports.example.com"]').locator('.host-link').click();await page.locator('#host-advanced > summary').click();await page.locator('#host-context').filter({ hasText: 'Passed partly inspected, 24 h: 2 beyond the field limit active at the time, 1 JSON or form body over the size limit, 1 upload over the size limit' }).waitFor(); await shot('hosts-partial-light');
  await tab('events'); await page.locator('#chips [data-chip="too_large"]').click(); await page.locator('#events').filter({ hasText: '1200 body fields, first 1000 checked; passed with partial inspection.' }).waitFor();
  await page.locator('#event-list').filter({ hasText: 'not blocked (learning/report mode)' }).waitFor();
  for (const t of ['passed with partial inspection', 'Passed: body too large']) await page.locator('#event-list').filter({ hasText: t }).waitFor(); // field-budget rows now show only measurement and outcome
  await shot('events-partial-light');
  await page.locator('#chips [data-chip=""]').click();
  await tab('exceptions'); await page.locator('#exception-filter').selectOption(''); await page.locator('#exception-policy').filter({ hasText: '1 expired' }).waitFor(); await shot('exceptions-hosts-light'); await showRow(page, '/api/import'); await page.locator('#exception-list tbody tr').filter({ hasText: '/api/import' }).filter({ hasText: 'Keep requests with extra app fields; other checks still apply' }).waitFor(); await shot('exceptions-light');
  await page.locator('#exception-add').click(); await page.locator('#exception-manual').click(); await page.locator('#exception-rule').fill('941100'); await page.locator('#exception-host').fill('shop.example.com'); await page.locator('#exception-path').fill('/search'); await page.locator('#exception-reason').fill('Product search with HTML markup, checked');
  await shot('editor-date-light'); await page.locator('#exception-never').check(); await shot('editor-never-light'); await page.locator('#exception-cancel').click();
  // The widest kind of exception (no rule inspects the field) may never expire too; the editor says what a date would be good for.
  await showRow(page, '/application/o/token/'); await page.locator('#exception-list tbody tr').filter({ hasText: '/application/o/token/' }).getByRole('link', { name: 'Change review date ›' }).click(); await page.locator('#exception-never').check();
  { const t = await page.locator('#exception-scope').textContent(); if (!t.includes('No rule inspects this field. With a date you are reminded once a year to check that the service behind login.example.com still only compares this value and never interprets it.')) throw new Error('hint for a never-expiring field exception missing: ' + t); }
  await shot('field-never-light'); await page.locator('#exception-cancel').click();
  await showRow(page, '/hooks/*'); await page.locator('#exception-list tbody tr').filter({ hasText: '/hooks/*' }).getByRole('link', { name: 'Change review date ›' }).click(); await page.locator('#exception-never').check();
  { const t = await page.locator('#exception-scope').textContent(); if (t.includes('No rule inspects')) throw new Error('the hint belongs to field exceptions only: ' + t); } await page.locator('#exception-cancel').click();
  await showRow(page, '/hooks/*'); await page.locator('#exception-list tbody tr').filter({ hasText: '/hooks/*' }).getByRole('link', { name: 'Change review date ›' }).click(); await shot('line-expiry-light');
  await page.locator('#exception-never').check(); await shot('line-never-light'); await page.locator('#exception-cancel').click();
  await tab('exceptions'); await page.getByRole('link',{name:'Change this behaviour in Settings ›'}).click(); await shot('expiry-rule-keep'); await page.locator('#expired-exceptions').selectOption('disable'); await shot('settings-disable-light'); await page.locator('#expired-exceptions').selectOption('keep');
  await tab('alerts'); await shot('alerts-plain-light');
  await page.locator('#sink-format').selectOption('email'); await page.locator('#sink-name').fill('Ops mailbox'); await page.locator('#sink-to').fill('ops@example.com, security@example.com'); await page.locator('#sink-add').click();
  await page.locator('#smtp-host').fill('smtp.example.com'); await page.locator('#smtp-from').fill('waf@example.com'); await page.locator('#smtp-user').fill('waf@example.com'); await page.locator('#smtp-pass').fill('not-a-real-password');
  await shot('alerts-mail-light');
  // Dark and phone.
  await page.evaluate(() => { localStorage.setItem('theme', 'dark'); location.reload(); }); await page.locator('#notice').waitFor({ state: 'hidden' });
  await tab('exceptions'); await page.locator('#exception-filter').selectOption(''); await shot('exceptions-hosts-dark'); await showRow(page, '/hooks/*'); await shot('exceptions-dark'); await showRow(page, '/hooks/*'); await page.locator('#exception-list tbody tr').filter({ hasText: '/hooks/*' }).getByRole('link', { name: 'Change review date ›' }).click(); await shot('line-expiry-dark');
  await page.evaluate(() => localStorage.removeItem('theme'));
  await page.setViewportSize({ width: 390, height: 844 }); await page.reload(); await page.locator('#notice').waitFor({ state: 'hidden' });
  await tab('exceptions'); await page.locator('#exception-filter').selectOption(''); await shot('exceptions-hosts-mobile'); await showRow(page, '/hooks/*'); await shot('exceptions-mobile');
  await showRow(page, '/hooks/*'); await page.locator('#exception-list tbody tr').filter({ hasText: '/hooks/*' }).getByRole('link', { name: 'Change review date ›' }).click(); await shot('line-expiry-mobile'); await page.locator('#exception-cancel').click();
  await page.locator('#exception-add').click(); await page.locator('#exception-manual').click(); await shot('editor-mobile'); await page.locator('#exception-cancel').click();
  await tab('settings'); await shot('settings-mobile');
  await tab('alerts'); await page.locator('#sink-format').selectOption('email'); await shot('alerts-mail-mobile');
  await page.close();
  const result = { out, steps, page_errors: errors.length, errors, mobile_overflow_px: overflow };
  fs.writeFileSync(join(out, 'expiry.json'), JSON.stringify(result, null, 1)); console.log(JSON.stringify(result));
  if (errors.length || overflow > 0) process.exitCode = 1;
 } catch (e) { console.error(e); process.exitCode = 1; } finally { if (browser) await browser.close(); fixture.kill('SIGTERM'); }
})();
