'use strict';
// The overview's numbers open the requests they count: metric numbers, the
// hour and day bars, attack types, top targets, top rules and top sources.
// Usage: node tests/overview_drilldown_browser.cjs [screenshot dir]
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const out = process.argv[2] || 'build-dev/overview-drilldown';
// Names without DNS: the plugin reads this hosts-format file instead (an own-network
// client and the upstream of chat.example.test).
const hostsFile = require('node:path').join(require('node:os').tmpdir(), `waf-hosts-${process.pid}`);
fs.writeFileSync(hostsFile, '10.0.0.41 desk.example\n10.0.0.52 chat-backend.example.test\n');
process.env.ZORAXY_WAF_HOSTS_FILE = hostsFile;
const BASE = 'http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';

(async () => {
  fs.mkdirSync(out, {recursive: true});
  const fixture = spawn('python3', ['tests/ui_fixture.py'], {stdio: ['ignore', 'pipe', 'inherit']});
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

    for (const width of [390, 1280]) {
      const page = await browser.newPage({viewport: {width, height: 844}});
      const errors = [];
      page.on('pageerror', e => errors.push(String(e)));
      await page.goto(BASE);
      await page.locator('nav [data-tab=events]').waitFor();
      if (width === 390) {
        // Turn protection on (learning), as a new admin does.
        await page.getByRole('button', {name: 'Start learning (recommended)'}).click();
        await page.waitForFunction(async () => (await (await fetch('api/state')).json()).config.mode === 'learn', null, {timeout: 20000});
        // Attacks of two types, on two hosts, from two IPs (the fixture's hosts learn: recorded, not blocked).
        const ctx = page.context();
        const attack = (host, ip, q) => ctx.request.post('http://127.0.0.1:18482/inspect', {data: {method: 'GET', host, hostname: host, request_uri: '/search?q=' + encodeURIComponent(q), proto: 'HTTP/1.1', client_ip: ip, remote_addr: ip + ':4000', route_id: host, protocol_version: 1, header: {'User-Agent': ['Mozilla/5.0'], 'Accept': ['text/html'], 'Accept-Language': ['en-US']}}});
        for (const [host, ip, q] of [['shop.example', '203.0.113.10', '<script>alert(1)</script>'], ['shop.example', '203.0.113.10', '<img src=x onerror=alert(2)>'], ['api.example', '203.0.113.11', "1' UNION SELECT password FROM users--"], ['api.example', '10.0.0.41', "1' UNION SELECT password FROM users--"]]) {
          // Learning takes effect once the new settings are in place: a request
          // in that moment is still handled as before (protection off, no event).
          let r, ev;
          for (let i = 0; i < 20 && !ev; i++) { if (i) await page.waitForTimeout(250); r = await attack(host, ip, q); ev = r.ok() && (await r.json()).event_id; }
          check(`attack ${host} ${ip}`, ev, String(r.status()));
        }

        await page.reload();
        await page.locator('nav [data-tab=events]').waitFor();
      }
      const overview = async () => {
        await page.locator('nav [data-tab=overview]').click();
        await page.evaluate(() => { document.getElementById('activity').open = true; });
        await page.locator('#top-hosts .rank-row').first().waitFor({timeout: 20000});
      };
      // Click, then read the request the event list made and what it returned.
      const follow = async (name, click, want) => {
        await overview();
        const res = page.waitForResponse(r => r.url().includes('/api/events?'), {timeout: 15000});
        await click();
        const r = await res;
        const q = new URL(r.url()).searchParams, rows = await r.json();
        await page.locator('#events:not([hidden])').waitFor();
        const scope = await page.locator('#events-scope').textContent();
        const bad = Object.entries(want).filter(([k, v]) => v === true ? !q.get(k) : v === null ? q.has(k) : q.get(k) !== v);
        check(`${width} ${name}: request`, r.status() === 200 && !bad.length, `${r.status()} ${q} ${bad.map(b => b[0]).join(',')}`);
        check(`${width} ${name}: rows`, Array.isArray(rows) && rows.length > 0, `${Array.isArray(rows) ? rows.length : JSON.stringify(rows).slice(0, 120)}`);
        check(`${width} ${name}: scope`, /: [0-9,]+ in the overview · [0-9,]+ stored events? listed\. The WAF keeps only the newest events\.$/.test(scope), scope);
        return {q, rows};
      };
      const host = (await page.locator('#top-hosts .rank-label').first().textContent().catch(() => '')).split(' · ')[0];
      const today = await follow('attacks today', () => page.locator('#hm-today').click(), {action: 'blocked,would_block', means: 'attack', since: true});
      check(`${width} attacks today: from outside only`, today.rows.every(e => !e.client_ip.startsWith('10.')) && String(today.rows.length) === await page.evaluate(() => document.getElementById('hm-today').textContent), String(today.rows.length));
      // The link sets the visible filters: period, both result chips; the period line names it.
      check(`${width} attacks today: period select`, await page.locator('#filter-period').inputValue() === 'today');
      check(`${width} attacks today: chips`, JSON.stringify(await page.locator('#chips [aria-pressed=true]').evaluateAll(b => b.map(x => x.dataset.chip))) === '["blocked","would_block"]');
      check(`${width} attacks today: period line`, /^Period: Today \(\d\d:\d\d – now\)$/.test(await page.locator('#events-period').textContent()), await page.locator('#events-period').textContent());
      // Event IDs: 8 characters in the row; the Event ID filter finds exactly that event.
      const shortIDs = await page.locator('#event-list code.event-id').allTextContents();
      check(`${width} event ids shown`, shortIDs.length > 0 && shortIDs.every(x => /^[0-9a-f]{8}$/.test(x)), shortIDs.join(','));
      if (width === 390) {
        await page.locator('#filters-toggle').click();
        check(`${width} filters panel opens`, await page.locator('#more-filters').isVisible() && await page.locator('#filters-toggle').getAttribute('aria-expanded') === 'true');
        const one = page.waitForResponse(r => r.url().includes('/api/events?') && new URL(r.url()).searchParams.get('id') === shortIDs[0]);
        await page.fill('#filter-id', shortIDs[0]); await page.locator('#filter-id').blur();
        const idRows = await (await one).json();
        check(`${width} event id filter`, idRows.length === 1 && idRows[0].id.startsWith(shortIDs[0]), String(idRows.length));
        await page.locator('#filter-tags .filter-tag').filter({hasText: 'Event ' + shortIDs[0]}).waitFor();
        check(`${width} filters count`, await page.locator('#filters-count').textContent() === '1');
        await page.screenshot({path: `${out}/events-id-filter-${width}.png`});
        const back = page.waitForResponse(r => r.url().includes('/api/') && !new URL(r.url()).searchParams.has('id'));
        await page.locator('#filter-tags .filter-tag').filter({hasText: 'Event '}).click(); await back;
        check(`${width} tag removes the filter`, await page.locator('#filter-id').inputValue() === '' && await page.locator('#filters-count').isHidden());
        await page.locator('#filters-toggle').click();
        // The detail card shows the full ID with copy actions.
        await page.locator('#event-list .event-link').first().click();
        check(`${width} detail id`, /^Event ID [0-9a-f]{32} Copy ID · Copy link$/.test((await page.locator('#event-card .event-id-line').textContent()).replace(/\s+/g, ' ').trim()), await page.locator('#event-card .event-id-line').textContent());
        await page.locator('#event-list .event-link').first().click();
      }
      const st = await page.evaluate(async () => (await (await fetch('api/summary')).json()).history);
      const b = await follow('own network 24 h', () => page.locator('#hm-own').click(), {action: 'blocked,would_block', means: 'own', until: null});
      check(`${width} own network: rows`, b.rows.length > 0 && b.rows.every(e => e.client_ip === '10.0.0.41'), String(b.rows.length));
      // Its host name under the IP.
      check(`${width} client name`, /10\.0\.0\.41\s*desk\.example/.test(await page.locator('#event-list').innerText()), (await page.locator('#event-list').innerText()).slice(0, 300));
      check(`${width} 24 h starts at the first hour bucket`, Date.parse(b.q.get('since')) === Date.parse(st.hours[0].time), b.q.get('since') + ' / ' + st.hours[0].time);
      const h = await follow('top target', () => page.locator('#top-hosts').getByRole('link', {name: 'Events ›'}).first().click(), {action: 'blocked,would_block', means: 'attack', since: true, until: null, rule_ids: null, limit_kind: null});
      check(`${width} top target: host`, h.q.get('host') && h.rows.every(e => e.host === h.q.get('host') || e.route_id === h.q.get('host')), h.q.get('host') + ' / ' + host);
      check(`${width} top target: host select`, await page.locator('#filter-host').inputValue() === h.q.get('host'));
      check(`${width} top target: period select`, ['today', '7d', '30d'].includes(await page.locator('#filter-period').inputValue()), await page.locator('#filter-period').inputValue());
      check(`${width} top target: no panel filter`, await page.locator('#filters-count').isHidden() && await page.locator('#filter-tags .filter-tag').count() === 0);
      const rl = await follow('top rule', () => page.locator('#top-rules').getByRole('link', {name: 'Events ›'}).first().click(), {action: 'blocked,would_block', first_rule: true, rule_id: null});
      // The rule field filters by the rule the list shows (the first detection rule), as the ranking counts.
      check(`${width} top rule: rule field`, await page.locator('#filter-rule').inputValue() === rl.q.get('first_rule') && rl.rows.every(e => String((e.matches || [])[0]?.rule_id) === rl.q.get('first_rule') || String(e.rule) === rl.q.get('first_rule')), rl.q.get('first_rule'));
      check(`${width} top rule: tag`, await page.locator('#filter-tags .filter-tag').filter({hasText: 'Rule ' + rl.q.get('first_rule')}).count() === 1);
      const ip = await follow('top source', () => page.locator('#top-ips').getByRole('link', {name: 'Events ›'}).first().click(), {action: 'blocked,would_block', client_ip: true, since: true});
      check(`${width} top source: ip`, ip.rows.every(e => e.client_ip === ip.q.get('client_ip')), ip.q.get('client_ip'));
      check(`${width} top source: filter field`, await page.locator('#filter-ip').inputValue() === ip.q.get('client_ip'));
      check(`${width} top source: tag and count`, await page.locator('#filter-tags .filter-tag').filter({hasText: 'Client IP: ' + ip.q.get('client_ip')}).count() === 1 && await page.locator('#filters-count').textContent() === '1');
      const c = await follow('attack type', () => page.locator('#chart-categories a.linkish').first().click(), {action: 'blocked,would_block', category: true, since: true});
      check(`${width} attack type: category`, c.rows.every(e => e.category === c.q.get('category')), c.q.get('category'));
      check(`${width} attack type: select`, await page.locator('#filter-category').inputValue() === c.q.get('category'));
      await follow('hour bar', () => page.locator('#chart-hours .pick').last().click(), {action: 'blocked,would_block,error', since: true, until: null, before: null}); // the running hour: open
      check(`${width} hour bar: custom period`, await page.locator('#filter-period').inputValue() === 'custom' && await page.locator('#period-custom').isVisible() && /T\d\d:00$/.test(await page.locator('#filter-since').inputValue()) && await page.locator('#filter-until').inputValue() === '');
      check(`${width} hour bar: result tag`, await page.locator('#filter-tags .filter-tag').filter({hasText: 'Result: Blocked + Not blocked + Errors'}).count() === 1);
      await follow('day bar', () => page.locator('#chart-days .pick').last().click(), {action: 'blocked,would_block,error', since: true, until: null, before: null}); // today: open
      // A custom period ends before its “until” minute: 08:00 to 09:00 is one hour.
      const custom = page.waitForResponse(r => r.url().includes('/api/events?') && new URL(r.url()).searchParams.has('before'));
      await page.fill('#filter-since', '2026-12-20T08:00'); await page.fill('#filter-until', '2026-12-20T09:00'); await page.locator('#filter-until').blur();
      const cq = new URL((await custom).url()).searchParams;
      check(`${width} custom period: one hour`, Date.parse(cq.get('before')) - Date.parse(cq.get('since')) === 36e5 && !cq.has('until'), cq.get('since') + ' ' + cq.get('before'));
      check(`${width} custom period: line`, /^Period: Custom period \((20 Dec,? )?08:00 – (20 Dec,? )?09:00\) · (no events listed|[0-9,]+ events? listed)/.test(await page.locator('#events-period').textContent()), await page.locator('#events-period').textContent());
      // Diagnostics is a card of the overview, not a disclosure.
      await overview();
      check(`${width} diagnostics card`, await page.locator('#activity .card.diagnostics h4').isVisible() && await page.locator('#activity details.advanced').count() === 0);
      check(`${width} own network is no attack source`, !/10\.0\.0\.41/.test(await page.locator('#top-ips').innerText()) && /203\.0\.113\.10/.test(await page.locator('#top-ips').innerText()));
      // Selects in the product's style.
      const sel = await page.evaluate(() => { const s = getComputedStyle(document.getElementById('filter-host')); return [s.appearance, s.borderTopLeftRadius, s.height].join(' '); });
      check(`${width} select style`, sel === 'none 10px 44px', sel);
      // Hosts: four chips, no More; the upstream address under chat.example.test.
      await page.locator('nav [data-tab=hosts]').click();
      await page.locator('#host-list tr[data-host]').first().waitFor();
      check(`${width} host chips`, JSON.stringify(await page.locator('#host-chips button').evaluateAll(b => b.map(x => x.dataset.filter))) === '["","attention","decisions","learning"]' && await page.locator('#host-more').count() === 0);
      // The first host list starts the lookup; a later refresh (every 9 s) shows the address.
      const upstream = await page.waitForFunction(() => /→ 10\.0\.0\.52/.test(document.querySelector('#host-list tr[data-host="chat.example.test"]')?.innerText || ''), null, {timeout: 25000}).then(() => true, () => false);
      check(`${width} upstream address`, upstream, await page.locator('#host-list').innerText().catch(() => ''));
      await page.screenshot({path: `${out}/hosts-${width}.png`});
      // Search and view choice: one row on wide screens (same height), stacked with room on phones.
      const bar = await page.evaluate(() => { const a = document.getElementById('host-search').getBoundingClientRect(), b = document.getElementById('host-chips').getBoundingClientRect(); return {at: Math.round(a.top), ah: Math.round(a.height), bt: Math.round(b.top), bh: Math.round(b.height), gap: Math.round(b.top - a.bottom)}; });
      check(`${width} host toolbar`, width >= 1000 ? bar.at === bar.bt && bar.ah === 44 && bar.bh === 44 : bar.gap >= 8 && bar.ah === 44, JSON.stringify(bar));
      await page.locator('#host-chips [data-filter=attention]').click();
      check(`${width} attention chip`, await page.locator('#host-chips [data-filter=attention]').getAttribute('aria-pressed') === 'true');
      await page.locator('#host-chips [data-filter=""]').click();
      // The host page names the upstream with port, and what its name resolves to.
      await page.locator('#host-list tr[data-host="chat.example.test"] .host-link').click();
      await page.locator('#host-upstream').waitFor();
      check(`${width} host page upstream`, /^→ chat-backend\.example\.test:\d+ · 10\.0\.0\.52$/.test(await page.locator('#host-upstream').textContent()), await page.locator('#host-upstream').textContent());
      await page.locator('#host-cancel').click();
      await page.locator('#host-list tr[data-host]').first().waitFor();
      check(`${width} host page line hidden on the list`, await page.locator('#host-upstream').isHidden());
      // Layout: nothing wider than the phone, the metric links look like the numbers they were.
      await overview();
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      check(`${width} no overflow`, wide <= 0, String(wide));
      await page.locator('#activity').screenshot({path: `${out}/activity-${width}.png`});
      await page.locator('#top-hosts').getByRole('link', {name: 'Events ›'}).first().click();
      await page.locator('#events:not([hidden])').waitFor();
      await page.waitForTimeout(500);
      await page.screenshot({path: `${out}/events-from-target-${width}.png`});
      await page.locator('#filters-toggle').click();
      await page.screenshot({path: `${out}/events-filters-open-${width}.png`, fullPage: true});
      const wideEvents = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      check(`${width} events no overflow`, wideEvents <= 0, String(wideEvents));
      // Grouped list (default view): the export holds the groups shown.
      await page.locator('#filter-clear').click();
      if (await page.locator('#more-filters').isVisible()) await page.locator('#filters-toggle').click();
      await page.locator('#chips [data-chip=""]').click();
      await page.waitForFunction(() => /[?&]grouped=1/.test(document.getElementById('export').getAttribute('href')), null, {timeout: 10000}).catch(() => {});
      const href = await page.locator('#export').getAttribute('href');
      const groupLines = (await (await page.request.get(BASE + href)).text()).trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
      check(`${width} grouped export`, /[?&]grouped=1/.test(href) && await page.locator('#export').textContent() === 'Export groups (JSONL)' && groupLines.length === await page.locator('#event-list tbody tr:not(.detail-row)').count() && groupLines.every(g => g.count >= 1), href + ' ' + groupLines.length);
      check(`${width} result order`, JSON.stringify(await page.locator('#chips button').evaluateAll(b => b.map(x => x.dataset.chip))) === '["blocked","would_block","too_large",""]');
      check(`${width} no page errors`, !errors.length, errors.join(' | '));
      await page.close();
    }
  } catch (e) {
    console.error(e);
    failures.push('exception');
  } finally {
    if (browser) await browser.close();
    fixture.kill('SIGTERM');
    fs.rmSync(hostsFile, {force: true});
  }
  assert.deepEqual(failures, [], 'failures: ' + failures.join(', '));
  console.log('overview drill-down: all checks passed');
})().catch(e => { console.error(e.message); process.exit(1); });
