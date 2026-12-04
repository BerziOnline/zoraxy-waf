'use strict';
import {initQoS} from './qos.js';
const qosUI = initQoS();
import {bars, donut, ranking, spark, fmt} from './charts.js';
import {DEFAULT_FIELD_LIMIT, FIELD_POLICY_LABEL, effectiveFields, fieldImpact, partialDescription} from './field-policy.js';
import {initCommunity} from './community.js';
import {assessFinding, findingHelp, resolveFinding, selfTestAction, exceptionActionLabel} from './rule-help.js';
let ruleFacts = null;
function findingInput(f,host) {const target=host||f.host;return {...f,host:target,mode:hostsData?.hosts?.find(h=>h.host===target)?.mode??f.mode,blocking_threshold:f.blocking_threshold??config?.coraza?.anomaly_threshold};}
function helpForFinding(f,host,decisionActions,exceptionRules) {const input=findingInput(f,host);return findingHelp(input,ruleFacts,{el,openOutside,decisionActions,exceptionRules,showEvents:input.host&&input.method&&input.path?()=>showFindingEvents(input):null,reviewCommunity:async c=>{tab('learning');try{await openProfile(input.host,c.service,'profile-suggest',c.token)}catch(e){notice(e.message,true)}}});}
function showFindingEvents(f){clearFilters();$('filter-host').value=f.host;const evidence=f.evidence&&(!f.limit_kind||f.evidence.samples>0);const rules=(f.rules||[]).map(x=>x.id);findingFilter={inputs:filterValues(),method:f.method,path:f.path,limit_kind:f.limit_kind,rules,last_seen:f.last_seen};if(evidence)Object.assign(findingFilter,{first_seen:f.evidence.since||f.first_seen,last_seen:f.evidence.until||f.last_seen,stored_count:f.evidence.samples||0});$('events-scope').textContent=`${f.host} · ${f.method} ${f.path} · ${evidence?'stored evidence window':f.limit_kind?f.limit_kind+' limit':(rules.length===1?'rule ':'rules ')+rules.join(', ')}`;tab('events');refreshEvents(true).catch(e=>notice(e.message,true));}
import {initFieldBudget} from './field-budget.js';
import {initLimitPolicy, isLimitFinding} from './limit-policy.js';
import {attachFieldInfo} from './field-info.js';
import {initLimitAlerts} from './limit-alerts.js';
const limitAlertsUI = initLimitAlerts();
attachFieldInfo(['max-fields','field-overflow','url-field-overflow','host-max-fields','host-field-overflow','host-url-field-overflow']);
// Path controls are created synchronously by initLimitPolicy during startup.
queueMicrotask(() => attachFieldInfo(['budget-url-max','budget-body-max','budget-url-policy','budget-field-policy']));
const $ = id => document.getElementById(id);
// Field-overflow rules: URL (200004), body (200005). Limits and policy are configurable.
const FIELD_LIMIT_RULES = [200004, 200005];
// Follow Zoraxy's theme switch (same-origin localStorage key written by darktheme.js).
function applyTheme() { document.documentElement.classList.toggle('dark', localStorage.getItem('theme') === 'dark'); }
applyTheme(); window.addEventListener('storage', e => { if (e.key === 'theme') applyTheme(); });
// Jump to a Zoraxy tab from inside the sandboxed plugin iframe (same origin, no top navigation allowed).
const ZORAXY_TABS = {access: 'Access Control', httprp: 'HTTP Proxy', plugins: 'Plugins'};
function zoraxyTab(id) { try { if (window.parent && window.parent !== window && typeof window.parent.openTabById === 'function') { window.parent.openTabById(id); return; } } catch (e) {} notice(`Open ${ZORAXY_TABS[id] || id} in Zoraxy's main menu (this page runs outside Zoraxy).`); }
document.querySelectorAll('[data-zoraxy-tab]').forEach(b => b.addEventListener('click', () => zoraxyTab(b.dataset.zoraxyTab)));
const csrf = document.querySelector('meta[name="waf-csrf"]').content;
let config, capabilities, eventRows = [], exceptionID = '', busy = false, dirty = false, setupRequired = false, hostsData = null, findingsHost = '';
const val = id => $(id).value;
const num = id => Number(val(id));
const clone = () => structuredClone(config);
// Feedback appears where the user acted: after the submit button of a form,
// otherwise at the top of the tab the button was in. Only page-level errors
// (loading failed, live refresh failed) use the bar at the top of the page.
// Success messages disappear after a few seconds; errors stay.
let actionCtx = null, noticeTimer = 0;
document.addEventListener('click', e => { const b = e.target.closest('button'); if (b) actionCtx = {button: b, form: b.closest('form'), section: b.closest('section')}; }, true);
document.addEventListener('submit', e => { const b = e.target.querySelector('button[type="submit"]'); actionCtx = {button: b, form: e.target, section: e.target.closest('section')}; }, true);
function notice(message, error = false, act = null, anchor = null) {
 const ctx = actionCtx; actionCtx = null; clearTimeout(noticeTimer);
 document.querySelectorAll('.inline-notice').forEach(n => n.remove()); $('notice').hidden = true;
 const n = el('div', message, 'inline-notice ui ' + (error ? 'negative' : 'positive') + ' message'); n.setAttribute('role', error ? 'alert' : 'status');
 if (act) { n.classList.add('has-action'); n.append(' '); const b = el('button', act.label, 'linkish'); b.type = 'button'; b.addEventListener('click', () => { n.remove(); Promise.resolve().then(act.fn).catch(e => notice(e.message, true)); }); n.append(b); }
 if (anchor && anchor.isConnected && anchor.offsetParent !== null) { anchor.after(n); n.scrollIntoView({block: 'nearest'}); if (!error && !act) noticeTimer = setTimeout(() => n.remove(), 8000); return; }
 const shown = e => e && e.isConnected && e.offsetParent !== null;
 let section = ctx && ctx.section; while (section && !shown(section)) section = section.parentElement && section.parentElement.closest('section');
 if (ctx && shown(ctx.form)) ctx.form.append(n);
 else if (section) { const h = section.querySelector(':scope > h2'); if (h) h.after(n); else section.prepend(n); }
 else { const top = $('notice'); top.hidden = false; top.textContent = message; top.className = 'ui ' + (error ? 'negative' : 'positive') + ' message'; top.setAttribute('role', error ? 'alert' : 'status'); if (!error) noticeTimer = setTimeout(() => { top.hidden = true; }, 6000); return; }
 n.scrollIntoView({block: 'nearest'});
 if (!error && !act) noticeTimer = setTimeout(() => n.remove(), 6000);
}
async function api(path, options = {}) {
 const response = await fetch(path, {credentials: 'same-origin', ...options, headers: {'Content-Type':'application/json','X-CSRF-Token':csrf,'X-WAF-CSRF':csrf, ...options.headers}});
 // A Zoraxy restart or logout invalidates the session of an open page: say so instead of a raw error.
 const stale = 'Your Zoraxy session has changed (Zoraxy restarted or you were logged out). Reload the page and try again.';
 if (response.redirected && /login/.test(response.url) || response.ok && !/json/.test(response.headers.get('Content-Type') || '')) { const e = new Error(stale); e.status = 401; throw e; }
 if (!response.ok) { const text = (await response.text()).trim(); const e = new Error(response.status === 403 && /csrf/i.test(text) ? stale : text || `HTTP ${response.status}`); e.status = response.status; throw e; }
 return response.json();
}
const tabNav = document.querySelector('nav[role="tablist"]');
const tabButtons = [...tabNav.querySelectorAll('[data-tab]')];
function tabFade() { tabNav.parentElement.classList.toggle('has-more-tabs', tabNav.scrollLeft + tabNav.clientWidth < tabNav.scrollWidth - 2); tabNav.parentElement.classList.toggle('has-previous-tabs', tabNav.scrollLeft > 2); }
function revealActiveTab() {
 const b = tabNav.querySelector('.active'); if (!b) return;
 const r = b.getBoundingClientRect(), n = tabNav.getBoundingClientRect();
 if (r.left < n.left) tabNav.scrollLeft += r.left - n.left;
 else if (r.right > n.right - 20) tabNav.scrollLeft += r.right - n.right + 20;
 tabFade();
}
function tab(id) {
 document.querySelectorAll('.inline-notice.has-action').forEach(n => n.remove());
 document.querySelectorAll('.tab').forEach(s => s.hidden = s.id !== id);
 tabButtons.forEach(b => { const selected = b.dataset.tab === id; b.classList.toggle('active', selected); b.setAttribute('aria-selected', String(selected)); b.tabIndex = selected ? 0 : -1; });
 revealActiveTab();
}
tabButtons.forEach((b, i) => {
 b.id = 'tab-' + b.dataset.tab; b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', b.dataset.tab);
 const panel = $(b.dataset.tab); panel.setAttribute('role', 'tabpanel'); panel.setAttribute('aria-labelledby', b.id);
 b.addEventListener('click', () => tab(b.dataset.tab));
 b.addEventListener('keydown', e => {
  const next = e.key === 'ArrowRight' ? (i + 1) % tabButtons.length : e.key === 'ArrowLeft' ? (i + tabButtons.length - 1) % tabButtons.length : e.key === 'Home' ? 0 : e.key === 'End' ? tabButtons.length - 1 : -1;
  if (next < 0) return; e.preventDefault(); tabButtons[next].focus({preventScroll:true}); tabButtons[next].click();
 });
});
tabNav.addEventListener('scroll', tabFade);window.addEventListener('resize', revealActiveTab);
tab('overview');requestAnimationFrame(revealActiveTab);
function localDate(date) { const d = new Date(date); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0,16); }
function setCapabilities(selected = config.engine) {
 const same = selected === config.engine;
 const supportsPL = same ? capabilities.paranoia_levels : selected === 'coraza';
 const supportsExceptions = same ? capabilities.rule_exclusions : selected === 'coraza';
 $('coraza-settings').hidden = !supportsPL; $('crowdsec-settings').hidden = selected !== 'crowdsec';
 $('field-policy-settings').hidden = selected !== 'coraza'; $('host-field-policy').hidden = config.engine !== 'coraza'; $('limits-card').hidden = config.engine !== 'coraza';
 $('max-fields').disabled = $('field-overflow').disabled = selected !== 'coraza';
 // Host/exception forms edit the active engine, not the unsaved selector.
 $('host-pl-field').hidden = !capabilities.paranoia_levels;
 $('exception-add').hidden = !capabilities.rule_exclusions; if (!capabilities.rule_exclusions) $('exception-editor').hidden = true;
 $('exception-unsupported').hidden = capabilities.rule_exclusions;
 $('paranoia').disabled = !supportsPL; $('threshold').disabled = !supportsPL;
 return supportsExceptions;
}
let sinks = [], alertsDirty = false;
const SINK_TYPE = {text: 'Mattermost / Slack', json: 'Webhook (JSON)', email: 'E-mail'};
const SMTP_PORT = {starttls: 587, tls: 465, none: 25};
// The test goes to the saved receivers, so it waits until nothing is pending;
// after a clean save it becomes the recommended (primary) next step.
const sinkDraft = () => ['sink-url', 'sink-to', 'sink-name', 'sink-token', 'sink-mention'].some(id => val(id).trim());
// The fields of the chosen receiver type; the mail server shows with the first e-mail receiver.
function renderSinkFields() {
 const mail = val('sink-format') === 'email', show = (id, on) => { $(id).closest('.field').hidden = !on; };
 show('sink-url', !mail); show('sink-token', !mail); show('sink-to', mail); show('sink-mention', val('sink-format') === 'text');
 $('sink-format').closest('.fields').className = (mail ? 'three' : 'four') + ' fields'; // no gap where the token field was
 $('sink-name').placeholder = mail ? 'Ops mailbox' : 'Mattermost #security';
 // The mail server shows with the first e-mail receiver and for as long as one is saved, so it can be changed or removed.
 $('smtp-settings').hidden = !(mail || sinks.some(k => k.format === 'email') || !!(config && config.alerts.smtp && config.alerts.smtp.host));
 renderSmtpPass();
}
// The stored password is kept for the same server and user name only; the field says which case applies.
const SMTP_NOTE = "One mail server for all e-mail receivers and reports; to remove it, clear the Server field. Its certificate is verified; a login is only sent encrypted.";
function smtpPassKept() { const old = (config && config.alerts.smtp) || {}; return !!old.password && old.host === val('smtp-host').trim() && old.username === val('smtp-user').trim(); }
function renderSmtpPass() {
 const old = (config && config.alerts.smtp) || {}, kept = smtpPassKept();
 $('smtp-pass').placeholder = kept ? 'Leave blank to keep the stored password' : '';
 $('smtp-note').textContent = SMTP_NOTE + (old.password && !kept && val('smtp-host').trim() && val('smtp-user').trim() ? ' The stored password applies only to the server and user name saved before: enter the password for this one.' : '');
}
for (const id of ['smtp-host', 'smtp-user']) $(id).addEventListener('input', renderSmtpPass);
function renderAlertTest() {
 const saved = config ? (config.alerts.sinks || []).length : 0, pending = alertsDirty || sinkDraft(), ready = saved > 0 && !pending;
 $('alerts-test').disabled = $('report-send').disabled = !ready; $('alerts-test').classList.toggle('primary', ready); $('alerts-save').classList.toggle('primary', !ready);
 $('alerts-test-note').textContent = !saved ? 'Save a receiver to send a test.' : pending ? 'Save first: the test goes to the saved receivers.' : !config.alerts.enabled ? 'Alerts are off: only the test and reports reach the receivers. Tick "Enable alerts" and save to get warnings.' : '';
}
function setAlertsDirty(v) { alertsDirty = v; renderAlertTest(); }
function renderSinks() {
 table('sinks', ['Name', 'Type', 'Address', 'Token', 'Mention', ''], sinks.map((k, i) => [k.name || k.id, SINK_TYPE[k.format] || k.format, k.format === 'email' ? k.to : k.url, k.token ? 'set' : '–', k.mention || '–', button('Remove', () => { sinks.splice(i, 1); renderSinks(); setAlertsDirty(true); })]), 'No receiver yet.');
 renderSinkFields();
}
function fillAlerts() {
 const a = config.alerts, m = a.smtp || {}; sinks = structuredClone(a.sinks || []);
 limitAlertsUI.fill(a);
 $('smtp-host').value = m.host || ''; $('smtp-security').value = m.security || 'starttls'; $('smtp-port').value = m.port || SMTP_PORT[val('smtp-security')]; $('smtp-from').value = m.from || ''; $('smtp-user').value = m.username || ''; $('smtp-pass').value = ''; smtpPortTyped = false;
 renderSinks(); setAlertsDirty(false);
 $('alerts-enabled').checked = a.enabled; $('alerts-engine').checked = a.engine_health;
 const r = a.report || {}; $('report-weekly').checked = !!r.weekly; $('report-monthly').checked = !!r.monthly; $('report-short-ips').checked = !!r.short_ips;
 for (const [id, v] of Object.entries({'alerts-burst': a.burst_count, 'alerts-window': a.burst_window_min, 'alerts-factor': a.burst_factor, 'alerts-expiry': a.exception_expiry_days, 'alerts-cooldown': a.cooldown_min})) $(id).value = v;
}
function renderAlertStats(st) { if (!st) return; $('alerts-status').textContent = (st.LimitWarning ? st.LimitWarning + ' ' : '') + `Delivered ${fmt(st.Sent)} · failed ${fmt(st.Failed)}` + (st.LastSentAt && st.LastSentAt !== '0001-01-01T00:00:00Z' ? ` · last ${new Date(st.LastSentAt).toLocaleString(LOCALE, FULL)}` : '') + (st.LastError ? ` · last error: ${st.LastError}` : ''); }
function addSink() {
 const id = Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join(''), format = val('sink-format');
 if (format === 'email') {
  const to = val('sink-to').split(',').map(x => x.trim()).filter(Boolean);
  if (!to.length || to.some(x => !/^[^@\s<>]+@[^@\s<>]+$/.test(x))) throw new Error('Enter one or more e-mail addresses like ops@example.com, separated by commas.');
  if (to.length > 10) throw new Error('At most 10 addresses per receiver; add a second receiver for more.');
  sinks.push({id, name: val('sink-name').trim() || to[0], format, url: '', to: to.join(', ')});
 } else {
  const url = val('sink-url').trim(); if (!/^https?:\/\//.test(url)) throw new Error('The webhook URL must start with http:// or https://');
  sinks.push({id, name: val('sink-name').trim() || 'receiver', format, url, token: val('sink-token'), mention: format === 'text' ? val('sink-mention').trim() : ''});
 }
 for (const id of ['sink-name', 'sink-url', 'sink-to', 'sink-token', 'sink-mention']) $(id).value = ''; renderSinks(); setAlertsDirty(true);
}
$('sink-add').addEventListener('click', () => { try { addSink(); } catch (e) { notice(e.message, true); } });
$('alerts-form').addEventListener('input', e => { if (['sink-name', 'sink-url', 'sink-to', 'sink-token', 'sink-format', 'sink-mention'].includes(e.target.id)) renderAlertTest(); else setAlertsDirty(true); });
// A mention is chat text; a JSON webhook gets none; e-mail has addresses and the mail server.
// What was typed for the other type does not come along unseen.
$('sink-format').addEventListener('change', () => { const f = val('sink-format'); for (const id of f === 'email' ? ['sink-url', 'sink-token', 'sink-mention'] : f === 'text' ? ['sink-to'] : ['sink-to', 'sink-mention']) $(id).value = ''; renderSinkFields(); });
// The usual port follows the encryption until a port is typed.
let smtpPortTyped = false;
$('smtp-port').addEventListener('input', () => { smtpPortTyped = val('smtp-port').trim() !== ''; });
$('smtp-security').addEventListener('change', () => { if (!val('smtp-port') || !smtpPortTyped && Object.values(SMTP_PORT).includes(num('smtp-port'))) $('smtp-port').value = SMTP_PORT[val('smtp-security')]; });
// The mail server as it is saved. Its fields show while one is saved or an e-mail receiver is in play; emptying the
// server field without an e-mail receiver removes it. A blank password keeps the stored one for the same server and
// user name.
function smtpSettings() {
 const mailSink = sinks.some(k => k.format === 'email'), old = config.alerts.smtp || {};
 if ($('smtp-settings').hidden) return old.host ? old : null;
 const m = {host: val('smtp-host').trim(), port: num('smtp-port'), security: val('smtp-security'), username: val('smtp-user').trim(), password: val('smtp-pass'), from: val('smtp-from').trim()};
 if (!m.host && !mailSink) return null;
 if (!m.host) throw new Error('Enter the mail server for the e-mail receiver.');
 if (!(m.port >= 1 && m.port <= 65535)) throw new Error('Enter the port of the mail server (usually 587 with STARTTLS, 465 with TLS).');
 if (!/^[^@\s<>]+@[^@\s<>]+$/.test(m.from.replace(/^.*<(.*)>$/, '$1'))) throw new Error('Enter the sender address the mail server accepts, like waf@example.com.');
 if (m.security === 'none' && m.username && !['localhost', '127.0.0.1', '::1'].includes(m.host)) throw new Error('A login needs STARTTLS or TLS. Without encryption, leave user name and password blank.');
 if (!m.username) m.password = '';
 else if (!m.password && smtpPassKept()) m.password = 'stored';
 else if (!m.password) throw new Error(old.password ? 'Enter the password for this mail server: the stored one applies only to the server and user name saved before.' : 'Enter the password, or leave the user name blank for a server without login.');
 return m;
}
onForm('alerts-form', async () => {
 if ((val('sink-format') === 'email' ? val('sink-to') : val('sink-url')).trim()) addSink(); // a filled-in receiver counts, no separate click needed
 const alerts = {...limitAlertsUI.read(), enabled: $('alerts-enabled').checked, engine_health: $('alerts-engine').checked, burst_count: num('alerts-burst'), burst_window_min: num('alerts-window'), burst_factor: num('alerts-factor'), exception_expiry_days: num('alerts-expiry'), cooldown_min: num('alerts-cooldown'), sinks: sinks.map(k => k.format === 'email' ? {id: k.id, name: k.name, format: k.format, url: '', to: k.to} : {id: k.id, name: k.name, format: k.format, url: k.url, token: k.token || '', mention: k.mention || ''}),
  report: {weekly: $('report-weekly').checked, monthly: $('report-monthly').checked, short_ips: $('report-short-ips').checked}};
 const smtp = smtpSettings(); if (smtp) alerts.smtp = smtp;
 if (alerts.enabled && !alerts.sinks.length) throw new Error('Add at least one receiver before enabling alerts.');
 if ((alerts.report.weekly || alerts.report.monthly) && !alerts.sinks.length) throw new Error('Add at least one receiver before turning on reports.');
 await save(c => { c.alerts = structuredClone(alerts); }, alerts.enabled ? 'Alerts saved. Send a test to check the receivers.' : 'Saved. Alerts are off.'); fillAlerts(); renderFieldsImpact();
});
$('alerts-test').addEventListener('click', async () => { try { const st = await api('api/alerts/test', {method: 'POST', body: '{}'}); renderAlertStats(st); notice(`Test alert sent to ${config.alerts.sinks.length} receiver${config.alerts.sinks.length === 1 ? '' : 's'}.`); } catch (e) { notice(e.message, true); } });
$('report-send').addEventListener('click', async () => { try { const r = await api('api/report/send', {method: 'POST', body: JSON.stringify({period: '7d'})}); renderAlertStats(r.stats); notice(!r.error && r.sent === r.total ? `Report of the last 7 days accepted by ${r.total === 1 ? 'the e-mail address or webhook' : `all ${r.total} e-mail addresses or webhooks`}.` : `Report delivery incomplete: ${r.sent} of ${r.total} e-mail addresses or webhooks accepted the report. ${r.error || ''}`, !!r.error || r.sent !== r.total); } catch (e) { notice(e.message, true); } });
function fillAll() { fillSettings(); fillAlerts(); fillFailure(); }
function fillFailure() { $('fail-closed').value = config.fail_closed ? 'closed' : 'open'; renderFailureLabel(); $('failure-hosts').value = config.invert_failure_hosts.join('\n'); }
function fillSettings() {
 const c = config;
 for (const [id, value] of Object.entries({'engine':c.engine,'mode':c.mode,'max-body':c.max_body_kb,'body-timeout':c.body_timeout_ms,'max-concurrent':c.max_concurrent,'paranoia':c.coraza.paranoia_level,'threshold':c.coraza.anomaly_threshold,'appsec-url':c.crowdsec.url,'appsec-timeout':c.crowdsec.timeout_ms,'ring-size':c.events.ring_size,'max-file':c.events.max_file_kb,'max-files':c.events.max_files,'learn-days':c.learning.days,'expired-exceptions':c.expired_exceptions})) $(id).value=value;
 $('max-fields').value = c.max_fields || DEFAULT_FIELD_LIMIT; $('field-overflow').value = c.field_overflow || 'prefix_notify'; limitUI.fillGlobal(); renderFieldsImpact();
 renderExpiredNote();
 $('mode').disabled=setupRequired;
 $('appsec-key').value=''; $('reject-oversize').checked=!!c.reject_oversize; for(const r of document.querySelectorAll('input[name="gc-target"]')) r.checked=Number(r.value)===c.gc_target; dirty=false; setCapabilities();
}
function renderSpeed(state) {
 // The chosen level sets the plugin's own GC target at once. Only GOGC=off on the
 // Zoraxy service is respected (never re-enabled); Zoraxy's own GC is not touched.
 const gc=state.gc_percent, want=config.gc_target, note=$('speed-inactive');
 $('speed-active').textContent=gc<0?'':`Running: level ${gc}.`;
 note.hidden=gc===want;
 note.textContent=gc<0?'Speed has no effect: Zoraxy runs with GOGC=off.':`Saved level ${want} is not running yet (running: ${gc}). Save again or restart the plugin.`;
 $('speed-cores').textContent=`Uses all ${state.cpu_cores} CPU cores.`;
}
function renderHealth(state) {
 const clientLeft = state.stats?.ClientLeft || 0;
 $('client-left').hidden = clientLeft <= 0;
 $('client-left').textContent = clientLeft > 0 ? `${fmt(clientLeft)} ${clientLeft === 1 ? 'request was' : 'requests were'} ended by the client before the check finished; ${clientLeft === 1 ? 'it did not reach' : 'none of them reached'} the app.` : '';
 if (state.load_error) notice(state.load_error,true);
 renderSpeed(state);
 renderAlertStats(state.alert_stats);
 const e=state.event_stats;$('feed-line').textContent=`Event log: ${fmt(e.written)} written · ${fmt(e.dropped)} dropped · ${fmt(e.write_errors)} write errors.`;
}
// One date style everywhere, as in the report: 24 h, day before month ("8 Nov, 21:10").
const LOCALE = 'en-GB', HOUR = {hour: '2-digit', minute: '2-digit'}, DAY = {day: 'numeric', month: 'short'};
const DATE = {day: 'numeric', month: 'short', year: 'numeric'}, FULL = {...DATE, hour: '2-digit', minute: '2-digit'};
const narrow = () => ($('chart-hours').clientWidth || 600) < 480;
const PERIOD = {today: 'Today', '7d': 'Last 7 days', '30d': 'Last 30 days'};
let period = '7d';
const summaryURL = () => 'api/summary?period=' + period;
const ips = r => `${fmt(r.ips)}${r.ips_capped ? '+' : ''} IP${r.ips === 1 && !r.ips_capped ? '' : 's'}`;
// Change against the 24 hours before; '' when both are zero.
const vs = (cur, prev) => cur === prev ? (cur ? 'same as previous 24 h' : '') : !prev ? 'none in the previous 24 h' : `${cur > prev ? '+' : '−'}${Math.round(100 * Math.abs(cur - prev) / prev)} % vs. previous 24 h`;
// One time when first and last fall in the same minute.
const seen = (a, b) => Math.abs(Date.parse(b) - Date.parse(a)) < 60e3 ? when(a) : `${when(a)} – ${when(b)}`;
const joined = (...parts) => parts.filter(Boolean).join(' · ');
document.querySelectorAll('[data-period]').forEach(b => b.addEventListener('click', async () => { period = b.dataset.period; try { renderOverview(await api(summaryURL())); } catch (e) { notice(e.message, true); } }));
$('report-open').addEventListener('click', () => openOutside('report?period=' + (period === 'today' ? '7d' : period)));
function renderOverview(sum) {
 qosUI.render(sum.stats);
 $('dashboard').hidden = setupRequired; if (setupRequired) { communityUI.overview(false); return; }
 communityUI.overview();
 const h = sum.history, hero = $('hero');
 // Headline and colour follow what the inspected hosts really do, not the default mode alone.
 const L = sum.learning, n = L.hosts, hs = k => `${k} host${k === 1 ? '' : 's'}`;
 const byMode = !n ? (sum.mode === 'block' ? 'block' : sum.mode === 'learn' ? 'learn' : sum.mode === 'report' ? 'report' : 'off') : '';
 const noHost = !n && (byMode === 'block' || byMode === 'learn'); // switched on, but no route sends requests to the WAF
 const state = !sum.health.Engine.ok ? 'bad' : n ? (L.blocking === n ? 'ok' : L.open || L.report || L.off ? 'warn' : L.learning ? 'learn' : 'off') : noHost ? 'warn' : {report: 'warn', off: 'off'}[byMode];
 hero.className = 'hero state-' + state;
 $('hero-headline').textContent = state === 'bad' ? 'Engine problem'
  : n && L.blocking === n ? (sum.uncovered?.length ? `Blocking attacks on ${n === 1 ? 'the inspected host' : `all ${n} inspected hosts`}` : `Blocking attacks on ${n === 1 ? 'the' : 'all ' + n} host${n === 1 ? '' : 's'}`)
  : n && L.blocking ? `${L.blocking} of ${hs(n)} block${L.blocking === 1 ? 's' : ''} attacks`
  : n && L.learning ? 'Learning: nothing is blocked yet'
  : n && L.report ? 'Report only: nothing is blocked'
  : n ? 'Inspection is off'
  : noHost ? 'No host is inspected yet'
  : {report: 'Report only: nothing is blocked', off: 'Inspection is off'}[byMode];
 const parts = [];
 if (state === 'bad') parts.push(sum.health.Engine.detail);
 if (noHost) parts.push('Add the WAF tag to a route in Zoraxy (HTTP Proxy); hosts appear with their first request');
 const mix = [[L.blocking, 'blocking'], [L.learning, 'learning'], [L.report, 'report only'], [L.off, 'off']].filter(x => x[0]);
 if (mix.length > 1) parts.push(mix.map(([k, t]) => `${k} ${t}`).join(' · '));
 if (sum.uncovered?.length) parts.push(`${sum.uncovered.length} Zoraxy route${sum.uncovered.length === 1 ? '' : 's'} not inspected (no WAF tag)`);
 if (L.next_host) parts.push(Date.parse(L.next_at) <= Date.now() ? `${L.next_host} has learned long enough and blocks once its open findings are resolved`
  : `${L.next_host} can block from ${when(L.next_at)} (in ${left(Date.parse(L.next_at) - Date.now())})${L.next_open ? ', once its open findings are resolved' : ''}`);
 const act = $('hero-action'); act.hidden = !L.open;
 if (!act.hidden) act.textContent = `Review ${L.open} open finding${L.open === 1 ? '' : 's'}`;
 $('hero-sub').textContent = parts.join(' · ');
 const hourly = h.hours.map(p => p.blocked + p.would_block); $('hero-spark').hidden = hourly.filter(Boolean).length < 2; spark($('hero-spark'), hourly, '#ffffff');
 const attacks = c => c.blocked + c.would_block;
 $('hm-today').textContent = fmt(attacks(h.today));
 $('hm-today-note').textContent = h.usual_days ? `since midnight · usually ${h.usual_day.toFixed(1)} per day (last ${h.usual_days} full day${h.usual_days > 1 ? 's' : ''})` : 'since midnight';
 $('hm-blocked').textContent = fmt(h.h24.blocked); $('hm-blocked-note').textContent = vs(h.h24.blocked, h.prev_h24.blocked);
 $('hm-recorded').textContent = fmt(h.h24.would_block); $('hm-recorded-note').textContent = joined('learning or report only', vs(h.h24.would_block, h.prev_h24.would_block));
 const partial = c => c.error + (c.partial || 0); // same number as the report and the Zoraxy status card
 $('hm-partial').textContent = fmt(partial(h.h24)); $('hm-partial-note').textContent = joined('engine errors, overload, passed partly inspected', vs(partial(h.h24), partial(h.prev_h24)));
 $('hm-p95').textContent = sum.stats.LatencyP95MS ? `Inspection time p95: ${sum.stats.LatencyP95MS.toFixed(2)} ms (last 1,024 requests)` : '';
 // Status checklist: each item that needs you names the action and opens its tab.
 const list = $('protection-list'), clientLeft = $('client-left'); list.replaceChildren(clientLeft);
 for (const it of sum.protection.items) {
  const li = document.createElement('li'); li.className = it.ok ? 'ok' : it.info ? 'info' : 'missing'; li.append(it.label);
  if (!it.ok && it.action) { const b = document.createElement('button'); b.type = 'button'; b.className = 'linkish'; b.textContent = it.action; b.addEventListener('click', () => { tab(it.tab); if (it.tab === 'learning' || it.tab === 'hosts') refreshHosts().then(() => { renderHosts(); renderLearning(); }).catch(e => notice(e.message, true)); }); li.append(' ', b); }
  if (!it.ok && it.hint) li.append(el('span', it.hint, 'hint'));
  list.append(li);
 }
 const series = [{name: 'blocked', color: '#3B6FF5'}, {name: 'not blocked', color: '#FBBF0F'}, {name: 'errors', color: '#E02424'}];
 const vals = c => [c.blocked, c.would_block, c.error]; // requests over a limit are no errors: they have their own number above
 bars($('chart-hours'), h.hours.map(p => ({label: new Date(p.time).toLocaleTimeString(LOCALE, HOUR), values: vals(p)})), series, {every: narrow() ? 6 : 4, label: 'Attacks per hour, last 24 hours'});
 const count = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many}`;
 $('hours-sub').textContent = `Last 24 hours · ${count(h.h24.blocked + h.h24.would_block, 'attack', 'attacks')} · ${count(h.h24.allowed, 'clean request', 'clean requests')}`;
 bars($('chart-days'), h.days.map(p => ({label: new Date(p.time).toLocaleDateString(LOCALE, DAY), values: vals(p)})), series, {every: narrow() ? 7 : 5, label: 'Attacks per day, last 30 days'});
 $('days-sub').textContent = h.since ? `Last 30 days · ${count(h.days.reduce((a, p) => a + p.blocked + p.would_block, 0), 'attack', 'attacks')}` : 'Last 30 days';
 // Rankings cover a named period (daily counts), never "the latest N events".
 const rk = sum.ranking, total = rk.attacks, none = `No attacks ${sum.period === 'today' ? 'today' : 'in this period'}`;
 document.querySelectorAll('[data-period]').forEach(b => b.classList.toggle('active', b.dataset.period === sum.period));
 // A report covers closed periods; for today it shows the last 7 days and says so.
 $('report-open').textContent = sum.period === 'today' ? 'Printable report (last 7 days)' : 'Printable report';
 const since = rk.since && Date.parse(rk.since) > Date.parse(rk.from) ? `on record since ${new Date(rk.since).toLocaleDateString(LOCALE, DAY)}` : '';
 $('period-sub').textContent = joined(PERIOD[sum.period], total ? `${fmt(total)} attack${total === 1 ? '' : 's'} from ${rk.more_ips ? 'more than ' : ''}${ips({ips: rk.distinct_ips})}` : '', since);
 donut($('chart-categories'), rk.categories.map(c => ({label: `${c.key} · ${ips(c)}`, value: c.count})), {label: 'Attack types', empty: none});
 ranking($('top-hosts'), rk.hosts, {total, note: ips, empty: none, rest: 'attacks on other hosts'});
 ranking($('top-rules'), rk.rules, {total, empty: none, rest: 'attacks from other rules'});
 ranking($('top-ips'), rk.ips, {total, empty: none, rest: 'attacks from other IPs',
  note: r => joined(r.country, r.hosts.join(', '), r.categories.join(', '), seen(r.first, r.last)),
  action: r => {
   const show = el('button', 'events', 'linkish rank-action'); show.type = 'button'; show.title = 'Show the events of this IP';
   show.addEventListener('click', () => { clearFilters(); $('filter-ip').value = r.key; $('events-scope').textContent = `Stored events of ${r.key}. The rankings count longer back than events are kept, so older attacks may be missing here.`; tab('events'); refreshEvents(true).catch(e => notice(e.message, true)); });
   const block = el('button', 'block in Zoraxy…', 'linkish rank-action'); block.type = 'button'; block.title = 'Copies the IP and opens Zoraxy Access Control, where you add it to the blacklist';
   block.addEventListener('click', () => blockInZoraxy(r.key));
   const d = el('span'); d.append(show, block); return d;
  }});
 const st = sum.stats;
 donut($('chart-decisions'), [{label: 'allowed', value: st.Allowed, color: '#21ba45'}, {label: 'blocked', value: st.Blocked, color: '#3B6FF5'}, {label: 'not blocked', value: st.WouldBlock, color: '#FBBF0F'}, {label: 'errors', value: st.Errors, color: '#E02424'}, {label: 'over a limit', value: st.Oversize, color: '#8B5CF6'}], {label: 'Decisions since start'});
 $('decisions-sub').textContent = `Since the plugin started: ${fmt(st.Inspected)} inspected · ${fmt(st.Saturated)} waited for a free slot · ${fmt(st.Skipped)} skipped`;
}
function button(label, fn, disabled = false, cls = '') {const b=document.createElement('button');b.type='button';b.className='ui small button'+(cls?' '+cls:'');b.textContent=label;b.disabled=disabled;b.addEventListener('click',()=>Promise.resolve().then(fn).catch(e=>notice(e.message,true)));return b;}
function table(id,headers,rows,empty='No entries') {
 const t=document.createElement('table');t.className='ui compact celled table labeled';const head=t.createTHead().insertRow();headers.forEach(h=>{const th=document.createElement('th');th.textContent=h;head.append(th);});const body=t.createTBody();
 rows.forEach(row=>{const tr=body.insertRow();row.forEach((value,i)=>{const td=tr.insertCell();if(headers[i])td.dataset.label=headers[i];if(value instanceof Node) td.append(value);else td.textContent=String(value??'');});});
 if (!rows.length){const td=body.insertRow().insertCell();td.colSpan=headers.length;td.textContent=empty;}$(id).replaceChildren(t);
}
function actions(...nodes) {const d=document.createElement('div');d.className='row-actions';d.append(...nodes);return d;}
function renderPolicies() {
 renderHosts(); renderLearning();
 // One row per entry (a profile line has up to 38 rules), not per rule.
 // What is due comes first: expired, then expiring, each by host; the rest keeps its order.
 const due = g => { const s = expiryState(g.items); return s.expired ? 0 : s.soon ? 1 : 2; };
 table('exception-list', ['Rule', 'Host / route', 'Applies to', 'Reason', 'Expires', ''], byEntry(config.exceptions).map((g, i) => [due(g), i, g]).sort((a, b) => a[0] - b[0] || (a[0] < 2 ? (a[2].ex.host || '').localeCompare(b[2].ex.host || '') : 0) || a[1] - b[1]).map(([, , g]) => {
  const ex = g.ex, n = g.items.length, ids = new Set(g.items.map(e => e.id));
  const what = ex.all_rules ? `field ${ex.argument}` : n === 1 ? `rule ${ex.rule_id}` : `${n} rules`;
  const question = ex.all_rules ? `Remove the exception for field ${ex.argument} on ${ex.host}? All rules then check this field on ${ex.path} again.`
   : n === 1 ? `Remove the exception for rule ${ex.rule_id} on ${ex.host}? The rule then checks ${ex.path} again.`
   : `Remove the exceptions for ${n} rules on ${ex.host}? These rules then check ${ex.path} again.`;
  // One rule: edit everything. A group (profile line, several rules, a field): set its expiry as a whole.
  // A single rule that is due gets the short way to a new date as well.
  const group = ex.all_rules || n > 1, state = expiryState(g.items);
  const expiry = () => button(ex.no_expiry ? 'Set expiry…' : 'Extend…', () => openExpiry(g, n > 1 && !ex.all_rules ? `the exceptions for ${n} rules` : `the exception for ${what}`), !capabilities.rule_exclusions);
  const extend = !group && (state.soon || state.expired) ? expiry() : null;
  const edit = group
   ? expiry()
   : button('Edit', () => draft(ex, ex.id), !capabilities.rule_exclusions);
  return [stack(el('div', ex.all_rules ? 'all' : n === 1 ? String(ex.rule_id) : ruleText(g.rules).replace(/^Rules /, ''), 'nowrap'), allRules(g.rules), communityUI.badge([...ids])), stack(ex.host, muted(ex.source ? 'Exact host (profile)' : 'Host or route, including aliases')), `${ex.method || 'any method'} ${ex.path || 'any path'} · ${ex.all_rules ? 'field ' + ex.argument + ' not inspected' : ex.argument ? 'parameter ' + ex.argument : g.rules.every(r => FIELD_LIMIT_RULES.includes(Number(r))) ? `field-overflow rejection disabled in the ${g.rules.some(r => Number(r) === 200004) ? 'URL or body' : 'body'}; other rules still apply` : 'whole request'}`, stack(ex.reason, ex.source ? el('span', ex.source.replace('profile:', ''), 'profile-label') : null), expiryCell(g.items, ex.created_at),
   actions(...[extend, edit].filter(Boolean), button('Remove', async () => { if (!await ask(question)) return; await save(c => { c.exceptions = c.exceptions.filter(e => !ids.has(e.id)); }, `${n > 1 && !ex.all_rules ? 'Exceptions' : 'Exception'} for ${what} removed.`); communityUI.saved(); }, false, 'basic red'))];
 }), 'No exceptions. Add them from a finding on the Learning tab or from an event.');
 renderExceptionPolicy();
}
// ---- expiry of exceptions ----
const DAY_MS = 86400000, warnDays = () => (config.alerts && config.alerts.exception_expiry_days) || 14;
// A row has one expiry (rows are grouped by it): never, expired, soon, or a date.
function expiryState(items) {
 if (items[0].no_expiry) return {never: true};
 const at = Math.min(...items.map(e => Date.parse(e.expires_at))), left = at - Date.now();
 return {at, expired: left <= 0, soon: left > 0 && left <= warnDays() * DAY_MS, days: Math.ceil(left / DAY_MS)};
}
function expiryCell(items, created) {
 const s = expiryState(items), day = t => new Date(t).toLocaleDateString(LOCALE, DATE);
 // Two lines: the date (or "Never"), and what it means now.
 if (s.never) return stack(el('div', 'Never', 'nowrap'), el('div', `created ${day(created)}`, 'expiry-state muted'));
 // Red where the rule checks again; amber where the exception still applies and waits for review.
 if (s.expired) { const keep = config.expired_exceptions === 'keep', cls = keep ? 'warn-text' : 'due-text'; return stack(el('div', day(s.at), 'nowrap ' + cls), el('div', keep ? 'expired, still applies' : 'expired, not applied', 'expiry-state ' + cls)); }
 if (s.soon) return stack(el('div', day(s.at), 'nowrap warn-text'), el('div', s.days <= 1 ? 'expires within a day' : `expires in ${s.days} days`, 'expiry-state warn-text'));
 return el('div', day(s.at), 'nowrap');
}
// One line above the list: what is due, and what an expired exception does.
function renderExceptionPolicy() {
 // Counted per exception, like the Overview (a row of several rules counts each).
 const rows = config.exceptions.map(e => expiryState([e])), expired = rows.filter(s => s.expired).length, soon = rows.filter(s => s.soon).length, keep = config.expired_exceptions === 'keep';
 const due = [expired ? `${expired} expired` : '', soon ? `${soon} ${soon === 1 ? 'expires' : 'expire'} within ${warnDays()} days` : ''].filter(Boolean).join(', ');
 // Only when something is due: that stands out, the rule behind it reads as a plain note.
 const out = $('exception-policy'); out.hidden = !due;
 out.replaceChildren(...(due ? [el('span', due[0].toUpperCase() + due.slice(1) + '.', expired && !keep ? 'due-text' : 'warn-text'), ' '] : []), keep ? 'Past its expiry date an exception keeps applying and is marked for review.' : 'Past its expiry date an exception stops applying: its rule checks again.', ' Change this in Settings.');
 renderExpiredNote(); // its count follows the list
}
let expiryGroup = null; // {ids, what} of the row whose expiry is being set
function openExpiry(g, what) {
 const ex = g.ex, s = expiryState(g.items);
 closeExceptionEditor(); expiryGroup = {ids: new Set(g.items.map(e => e.id)), what: `${what} on ${ex.host}`, from: document.activeElement, allRules: !!ex.all_rules, host: ex.host};
 $('expiry-title').textContent = `Expiry of ${what} on ${ex.host}`;
 $('expiry-never').checked = false; $('expiry-date').value = localDate(Date.now() + 365 * DAY_MS); // a date is what both buttons are for: one year from today, like a new exception
 renderExpiryScope(); $('expiry-editor').hidden = false; $('expiry-editor').scrollIntoView({block: 'nearest'}); $('expiry-date').focus();
}
// Closing returns the keyboard to where the editor was opened from, if that button is still there.
function closeExpiry() { const from = expiryGroup && expiryGroup.from; expiryGroup = null; $('expiry-editor').hidden = true; if (from && from.isConnected) from.focus(); }
function renderExpiryScope() {
 if (!expiryGroup) return;
 const never = $('expiry-never').checked, d = new Date(val('expiry-date')); $('expiry-date').disabled = never;
 $('expiry-scope').textContent = never ? `Saving keeps ${expiryGroup.what} without an expiry date.` + (expiryGroup.allRules ? ` No rule inspects this field. With a date you are reminded once a year to check that the service behind ${expiryGroup.host} still only compares this value and never interprets it.` : '')
  : isNaN(d) ? 'Choose a date, or tick "Never expires".' : `Saving keeps ${expiryGroup.what} until ${d.toLocaleDateString(LOCALE, DATE)}.`;
}
$('expiry-date').addEventListener('input', renderExpiryScope); $('expiry-never').addEventListener('change', renderExpiryScope);
$('expiry-cancel').addEventListener('click', closeExpiry);
$('expiry-editor').addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('input')) { e.preventDefault(); $('expiry-save').click(); } else if (e.key === 'Escape') closeExpiry(); });
$('expiry-save').addEventListener('click', async () => {
 try {
  const never = $('expiry-never').checked, d = new Date(val('expiry-date')), {ids, what} = expiryGroup;
  if (!never && isNaN(d)) throw new Error('Choose an expiry date, or tick "Never expires".');
  if (!never && d <= new Date()) throw new Error('The expiry must be in the future.');
  // Someone else may have removed the line meanwhile: say so instead of "Saved".
  await save(c => { let n = 0; for (const e of c.exceptions) if (ids.has(e.id)) { n++; if (never) { delete e.expires_at; e.no_expiry = true; } else { e.expires_at = d.toISOString(); delete e.no_expiry; } } if (!n) throw new Error('This exception no longer exists. Close this and check the list.'); },
   never ? `Saved: ${what} without an expiry date.` : `Saved: ${what} until ${d.toLocaleDateString(LOCALE, DATE)}.`);
  closeExpiry();
 } catch (e) { notice(e.message, true, null, $('expiry-scope')); }
});
function renderExpiredNote() {
 // Switching acts at once on exceptions that are already past their date: say how many before saving.
 const pick = val('expired-exceptions'), n = config && pick !== config.expired_exceptions ? config.exceptions.filter(e => expiryState([e]).expired).length : 0;
 const note = $('expired-exceptions-note'); note.classList.toggle('warn-text', !!n); note.classList.toggle('muted', !n);
 note.textContent = pick === 'keep'
  ? (n ? `Saving lets ${n} expired exception${n === 1 ? '' : 's'} apply again at once. Later ones keep applying past their expiry date and are marked for review.`
   : 'Nothing changes on the date itself. The Overview, and the alerts while they are on, remind you until you extend the exception, let it never expire, or remove it.')
  : (n ? `Saving stops ${n} expired exception${n === 1 ? '' : 's'} from applying at once: on a blocking host, requests ${n === 1 ? 'it' : 'they'} covered are blocked. Check the Exceptions tab first. Later ones stop on their expiry date; the Overview warns beforehand, and so do the alerts while they are on.`
   : 'From that date its rule checks again: on a blocking host, requests the exception covered are blocked. The Overview warns beforehand, and so do the alerts while they are on.');
}
$('expired-exceptions').addEventListener('change', renderExpiredNote);
async function load() {const state=await api('api/state');config=state.config;capabilities=state.capabilities;setupRequired=state.setup_required;renderSetup();fillAll();renderModeImpact();renderHealth(state);renderOverview(await api(summaryURL()));await refreshHosts();renderPolicies();await refreshChanges();await refreshEvents();$('notice').hidden=true;if(state.load_error||state.learning_error)notice(state.load_error||state.learning_error,true);}
// Reload the saved configuration without touching what is typed in the forms.
async function refreshConfig() {const state=await api('api/state');config=state.config;capabilities=state.capabilities;setupRequired=state.setup_required;}
// rebase puts a change (base → mine) on a newer configuration (theirs): only
// the fields the change touched are taken over. A field both changed to
// different values is a conflict; nothing else of theirs is overwritten.
function rebase(base, mine, theirs) {
 const same = (a, b) => JSON.stringify(a) === JSON.stringify(b), plain = v => !!v && typeof v === 'object' && !Array.isArray(v);
 const byID = v => Array.isArray(v) && v.every(x => plain(x) && typeof x.id === 'string');
 let conflict = '';
 const walk = (b, m, t, path) => {
  if (same(b, m)) return t;
  if (same(b, t) || same(m, t)) return m;
  if (byID(b) && byID(m) && byID(t)) {
   // Lists of receivers or exceptions: merged per entry (id), in their order.
   const B = new Map(b.map(x => [x.id, x])), M = new Map(m.map(x => [x.id, x])), out = [];
   for (const x of t) {
    if (B.has(x.id) && !M.has(x.id)) { if (!same(B.get(x.id), x)) conflict ||= [...path, x.id].join(' › '); continue; } // removed here
    out.push(M.has(x.id) ? walk(B.get(x.id), M.get(x.id), x, [...path, x.id]) : x);
   }
   for (const x of m) if (!t.some(y => y.id === x.id)) {
    if (!B.has(x.id)) out.push(x); // added here
    else if (!same(B.get(x.id), x)) conflict ||= [...path, x.id].join(' › '); // edited here, deleted there
   }
   return out;
  }
  if (plain(b) && plain(m) && plain(t)) {
   const out = {...t};
   for (const k of new Set([...Object.keys(b), ...Object.keys(m)])) { const v = walk(b[k], m[k], t[k], [...path, k]); if (v === undefined) delete out[k]; else out[k] = v; }
   return out;
  }
  conflict ||= path.join(' › ') || 'the configuration';
  return t;
 };
 const config = walk(base, mine, theirs, []);
 return conflict ? {conflict} : {config};
}
// save applies a change to the saved configuration. When it changed
// meanwhile (an automatic switch to blocking, another tab), the change goes
// on top of the newest revision with only the fields it touched.
async function save(mutate, message, strictRevision = false) {
 if (busy) throw new Error('A save is already running.');busy=true;
 document.querySelectorAll('button[type="submit"]').forEach(b=>b.disabled=true);
 const base=clone(), mine=clone();
 const put=async c=>{const retention=JSON.stringify(config.events)!==JSON.stringify(c.events);config=await api('api/config',{method:'PUT',body:JSON.stringify(c)});return retention;};
 try {await mutate(mine);let retention;try{retention=await put(mine);}catch(e){if(strictRevision||e.status!==409||!/configuration changed/.test(e.message))throw e;await refreshConfig();const r=rebase(base,mine,config);if(r.conflict){await refreshHosts().catch(()=>{});throw new Error(`Not saved: ${r.conflict} was changed meanwhile (an automatic switch or another tab). Your input is still here; saving again applies it over that change.`);}retention=await put(r.config);}
  const done=(message||`Saved (revision ${config.revision}).`)+(retention?' Event storage changes apply after a plugin restart.':'');
  try{const state=await api('api/state');capabilities=state.capabilities;setupRequired=state.setup_required;renderSetup();setCapabilities(val('engine'));await refreshHosts();renderPolicies();renderHealth(state);renderModeImpact();renderOverview(await api(summaryURL()));await refreshChanges();}
  catch(e){notice(done+' The page could not refresh: reload it to see the current state.',true);return false;}
  notice(done);limitUI.renderList();limitUI.renderEstimates();return true;}
 finally {busy=false;document.querySelectorAll('button[type="submit"]').forEach(b=>b.disabled=false);}
}
// Zoraxy shows plugins in an iframe sandboxed with only allow-scripts and
// allow-same-origin: the browser drops every form submission before a submit
// event fires. Forms are therefore driven by their submit button and the
// Enter key; the submit event is only stopped (standalone page).
function onForm(id, fn) {
 const form = $(id);
 const run = b => {
  actionCtx = {button: b, form, section: form.closest('section')};
  if (!form.checkValidity()) { // show the first problem, also inside a collapsed section
   const bad = form.querySelector(':invalid:not(fieldset)'); for (let d = bad && bad.closest('details'); d; d = d.parentElement.closest('details')) d.open = true;
   form.reportValidity(); return;
  }
  Promise.resolve().then(fn).catch(err => notice(err.message, true));
 };
 form.addEventListener('click', e => { const b = e.target.closest('button[type="submit"]'); if (!b || !form.contains(b)) return; e.preventDefault(); if (!b.disabled) run(b); });
 form.addEventListener('keydown', e => { const t = e.target; if (e.key !== 'Enter' || e.isComposing || !(t instanceof HTMLInputElement) || ['checkbox', 'radio', 'button', 'submit', 'reset', 'file'].includes(t.type)) return; e.preventDefault(); const b = form.querySelector('button[type="submit"]'); if (b && !b.disabled) run(b); });
 form.addEventListener('submit', e => e.preventDefault());
}
// confirm() returns false at once in that sandbox (no allow-modals): ask in the page instead.
function ask(text, ok = 'Confirm', danger = false) {
 return new Promise(resolve => {
  const d = $('ask'), yes = $('ask-ok'), no = $('ask-cancel'), ctx = actionCtx;
  $('ask-text').textContent = text; yes.textContent = ok; yes.className = 'ui button ' + (danger ? 'red' : 'primary');
  const done = v => { yes.onclick = no.onclick = d.oncancel = null; if (d.open) d.close(); actionCtx = ctx; resolve(v); };
  yes.onclick = () => done(true); no.onclick = () => done(false); d.oncancel = e => { e.preventDefault(); done(false); };
  d.showModal(); no.focus();
 });
}
// New windows and downloads are blocked in the sandbox, too; the Zoraxy page
// itself is not sandboxed and same-origin, so links open from there.
function openOutside(url, download = '') {
 let doc = document; try { if (window.top !== window && window.top.document.body) doc = window.top.document; } catch (e) {}
 const u = new URL(url, location.href); if (!/^https?:$/.test(u.protocol)) return; // web pages only (plugin pages, whois)
 const a = doc.createElement('a'); a.href = u.href; a.rel = 'noopener';
 if (download) a.download = download; else a.target = '_blank';
 a.style.display = 'none'; doc.body.append(a); a.click(); a.remove();
}
async function copyText(text) {
 try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
 const t = el('textarea'); t.value = text; t.setAttribute('readonly', ''); t.style.position = 'fixed'; t.style.opacity = '0'; document.body.append(t); t.select();
 let ok = false; try { ok = document.execCommand('copy'); } catch (e) {} t.remove(); return ok;
}
$('settings-form').addEventListener('input',()=>dirty=true);$('engine').addEventListener('change',()=>setCapabilities(val('engine')));
const MODE_IMPACT = {off: 'Hosts with the default mode are not inspected and nothing is recorded.',
 learn: 'Each host learns for the learning period, then blocks on its own once its open findings are resolved. New hosts learn first, too.',
 report: 'Hosts with the default mode record attacks but never block.',
 block: 'Hosts with the default mode block attacks right away (403), new hosts too, without learning.'};
const RANK = {off: 0, report: 1, learn: 2, block: 3};
function renderModeImpact() {
 const m = val('mode'), saved = config && config.mode; let t = MODE_IMPACT[m] || '';
 if (setupRequired) { $('mode-impact').textContent = 'Turn protection on from the Overview first.'; $('mode-impact').classList.remove('loss'); return; }
 if (saved && saved !== m) {
  t = `Not saved yet. ${t} Hosts with their own mode keep it.`;
 }
 $('mode-impact').textContent = t; $('mode-impact').classList.toggle('loss', !!(saved && RANK[m] < RANK[saved]));
}
$('mode').addEventListener('change', renderModeImpact);
// History in words: known fields get a sentence, the raw change stays in the tooltip.
const unset = v => v === undefined || v === '' || v === 'undefined' || v === 'null';
const modeName = v => MODE_LABEL[String(v).replace(/"/g, '')] || (String(v) === 'inherit' || String(v) === '"inherit"' ? 'default mode' : String(v));
function describe(c) {
 const f = c.field, from = c.from, to = c.to; let m;
 if (['learning.activated_at', 'revision', 'schema_version', 'hosts', 'alerts'].includes(f)) return '';
 if (f === 'mode') return `Default mode: ${modeName(from)} → ${modeName(to)}`;
 if (f === 'learning.days') return `Learning period: ${from} → ${to} days`;
 if (f === 'gc_target') return `Speed level: ${from} → ${to}`;
 if (f === 'max_fields') return `Fields inspected per source: ${from} → ${to}`;
 if (f === 'field_overflow') return `Field overflow: ${FIELD_POLICY_LABEL[String(to).replace(/"/g, '')] || 'global policy'}`;
 if (f === 'fail_closed') return `When inspection fails: ${to === 'true' ? 'reject (503)' : 'let the request through'}`;
 if (f === 'invert_failure_hosts') return 'Failure handling per host changed';
 if (f === 'alerts.enabled') return to === 'true' ? 'Alerts turned on' : 'Alerts turned off';
 if (f === 'alerts.sinks') return 'Alert receivers changed';
 if (f.startsWith('alerts.smtp')) return 'Mail server for alerts changed';
 if (f === 'expired_exceptions') return `Expired exceptions: ${String(to).replace(/"/g, '') === 'keep' ? 'keep applying, marked for review' : 'stop applying'}`;
 if (f.startsWith('alerts.report')) return 'Scheduled reports changed';
 if (f === 'alerts.engine_health') return to === 'true' ? 'Engine problem alerts turned on' : 'Engine problem alerts turned off';
 if (f.startsWith('alerts.')) return 'Alert thresholds changed';
 if (f.startsWith('exceptions')) return 'Exceptions changed';
 if ((m = /^hosts\.(.+)\.(mode|methods|max_body_kb|body_timeout_ms|paranoia_level|max_fields|field_overflow)$/.exec(f))) {
  const host = m[1];
  if (m[2] === 'max_fields') return `${host}: fields per source ${Number(to) > 0 ? to : 'as globally set'}`;
  if (m[2] === 'field_overflow') return `${host}: ${FIELD_POLICY_LABEL[String(to).replace(/"/g, '')] || 'global field policy'}`;
  if (unset(to)) return m[2] === 'mode' ? `${host}: own settings removed` : m[2] === 'methods' ? `${host}: methods Website` : '';
  if (m[2] === 'mode') return String(to).replace(/"/g, '') === 'inherit' ? `${host}: follows the default mode` : `${host}: mode ${modeName(to)}`;
  if (m[2] === 'methods') { const list = String(to).replace(/[\[\]"]/g, '').split(/,\s*/).filter(Boolean); return `${host}: methods ${!list.length ? 'Website' : hostsData && same(list, hostsData.app_methods) ? 'App / API' : 'Website + ' + list.join(', ')}`; }
  return `${host}: ${m[2] === 'max_body_kb' ? 'body limit' : m[2] === 'body_timeout_ms' ? 'timeout' : 'paranoia level'} ${to}`;
 }
 return `${f}: ${unset(from) ? 'not set' : from} → ${unset(to) ? 'not set' : to}`.slice(0, 120);
}
async function refreshChanges() {
 const list = await api('api/changes');
 if (!list.length) { $('changes').textContent = 'No changes saved yet.'; return; }
 const rows = list.map(e => {
  const changes = document.createElement('ul'); changes.className = 'changes';
  if (e.note) changes.append(el('li', e.note, 'note'));
  for (const c of e.changes || []) { const t = describe(c); if (!t || [...changes.children].some(li => li.textContent === t)) continue; const li = el('li', t); li.title = `${c.field}: ${c.from || 'not set'} → ${c.to || 'not set'}`; changes.append(li); }
  if (!changes.children.length) changes.append(el('li', 'no visible change', 'muted'));
  const act = e.revision === config.revision ? 'current' : button('Restore', async () => {
   // Restoring undoes every revision after this one: list those changes.
   const undo = []; for (const x of list) if (x.revision > e.revision) for (const c of x.changes || []) { const t = describe(c); if (t && !undo.includes(t)) undo.push(t); }
   const lines = undo.slice(0, 10).map(t => '• ' + t).join('\n') + (undo.length > 10 ? `\n• and ${undo.length - 10} more` : '');
   if (!await ask(`Go back to revision ${e.revision}? This undoes the later changes:\n${lines || '• no visible change'}\n\nUnsaved edits on this page are lost. The current state stays in the history.`, 'Restore')) return;
   await api('api/changes/revert', {method: 'POST', body: JSON.stringify({revision: e.revision})}); await load();
   notice(`Settings from revision ${e.revision} restored (now revision ${config.revision}).`, false, null, $('history-title'));
  });
  return [new Date(e.time).toLocaleString(LOCALE, {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'}), String(e.revision), changes, act];
 });
 table('changes', ['When', 'Revision', 'Change', ''], rows);
}

onForm('settings-form',async()=>{
 await save(c=>{c.engine=val('engine');c.mode=val('mode');c.fail_closed=val('fail-closed')==='closed';c.invert_failure_hosts=val('failure-hosts').split(/\r?\n/).map(x=>x.trim()).filter(Boolean);c.max_body_kb=num('max-body');c.body_timeout_ms=num('body-timeout');c.max_concurrent=num('max-concurrent');c.reject_oversize=$('reject-oversize').checked;c.expired_exceptions=val('expired-exceptions');
 if(c.engine==='coraza') { c.coraza={paranoia_level:num('paranoia'),anomaly_threshold:num('threshold')};c.max_fields=num('max-fields');c.field_overflow=val('field-overflow');c.url_field_overflow=val('url-field-overflow');c.structured_oversize=val('structured-oversize');c.upload_oversize=val('upload-oversize'); }
 if(c.engine==='crowdsec') c.crowdsec={url:val('appsec-url'),api_key:val('appsec-key'),timeout_ms:num('appsec-timeout')};
 c.events={ring_size:num('ring-size'),max_file_kb:num('max-file'),max_files:num('max-files')};c.learning={...c.learning,days:num('learn-days')};c.gc_target=Number((document.querySelector('input[name="gc-target"]:checked')||{value:config.gc_target}).value);});$('appsec-key').value='';dirty=false;renderExpiredNote();
});
$('reload').addEventListener('click',async()=>{if(dirty&&!await ask('Discard your unsaved changes in Settings?','Discard'))return;fillSettings();fillFailure();renderModeImpact();});
function renderFailureLabel() { $('failure-hosts-label').textContent = val('fail-closed') === 'closed' ? 'Let the request through instead for these hosts (one per line)' : 'Reject instead for these hosts (one per line)'; }
// The list names the exceptions to the default; flipping the default would
// silently flip every listed host, so the list is cleared on request only.
$('fail-closed').addEventListener('change', async () => {
 const listed = val('failure-hosts').split(/\r?\n/).filter(x => x.trim()).length;
 if (listed && !await ask(`The ${listed} host${listed === 1 ? '' : 's'} in the list would then do the opposite of now. Clear the list?`, 'Clear list')) {
  $('fail-closed').value = $('fail-closed').value === 'closed' ? 'open' : 'closed'; return;
 }
 if (listed) $('failure-hosts').value = '';
 renderFailureLabel();
});

// ---- host editor ----
const HOST_IMPACT = {inherit: () => `Follows the default mode (${MODE_LABEL[config.mode] || config.mode}).`, off: h => `Requests to ${h} are not inspected.`, learn: h => `${h} learns first and blocks on its own once its open findings are resolved.`, report: h => `${h} records attacks but never blocks.`, block: h => `${h} blocks attacks right away, including mistakes of the rules.`};
function renderHostImpact() { const h = val('host-key').trim() || 'This host'; $('host-impact').textContent = (HOST_IMPACT[val('host-mode')] || (() => ''))(h); renderFieldsImpact(); }
function renderFieldsImpact() {
 if (!config) return; const ready = !!(config.alerts?.enabled && config.alerts?.sinks?.length);
 $('fields-impact').textContent = fieldImpact(num('max-fields') || DEFAULT_FIELD_LIMIT, val('field-overflow'), val('mode'), ready);
 const mode = val('host-mode') === 'inherit' ? config.mode : val('host-mode');
 $('host-fields-impact').textContent = fieldImpact(num('host-max-fields') || config.max_fields || DEFAULT_FIELD_LIMIT, val('host-field-overflow') || config.field_overflow || 'prefix_notify', mode, ready);
}
for (const id of ['max-fields','field-overflow','host-max-fields','host-field-overflow','mode']) $(id).addEventListener('input', renderFieldsImpact);
$('host-mode').addEventListener('change', renderHostImpact); $('host-key').addEventListener('input', renderHostImpact);
function closeHostEditor() { $('host-editor').hidden = true; $('host-add').hidden = false; $('host-key').readOnly = false; placeHostEditor(); }
$('host-cancel').addEventListener('click', closeHostEditor);
$('host-add').addEventListener('click', () => fillHostForm('', null));
onForm('host-form',()=>{const key=val('host-key').trim().toLowerCase();const h={mode:val('host-mode'),max_body_kb:num('host-body'),body_timeout_ms:num('host-timeout'),paranoia_level:capabilities.paranoia_levels?num('host-pl'):0,max_fields:num('host-max-fields'),field_overflow:val('host-field-overflow'),url_field_overflow:val('host-url-field-overflow'),structured_oversize:val('host-structured-oversize'),upload_oversize:val('host-upload-oversize')};const m=formMethods();if(m.length)h.methods=m;
 return save(c=>{c.hosts[key]={...c.hosts[key],...h,methods:m};},`Saved ${key}: ${h.mode==='inherit'?'default mode':MODE_LABEL[h.mode]}, ${methodsLabel(m)}.`).then(fresh=>{if(!fresh)return;$('host-form-title').textContent=`Settings for ${key}`;$('host-key').readOnly=true;$('host-cancel').textContent='Close';
  // A chosen profile is applied only after its review: open the review instead of dropping the choice.
  if(val('host-profile'))return openProfile(key,val('host-profile'),'host-profile-review').then(()=>notice(`Saved ${key}. Check the profile review above and apply it.`,false,null,$('host-profile-review')));});});
$('host-methods').addEventListener('change',()=>{$('host-methods-custom-field').hidden=val('host-methods')!=='custom';});
// ---- exception editor ----
let draftFinding = null, draftRules = [], draftFrom = ''; // finding {host, key}; rules when several flag the request; tab the draft came from
function draft(ex, id = '', rules = [], evidence = '', finding = null) {
 const from = document.querySelector('.tab:not([hidden])')?.id || '';
 closeExpiry(); exceptionID = id; draftFinding = finding; draftRules = rules.length >= 2 ? rules : []; draftFrom = from === 'exceptions' ? '' : from; tab('exceptions');
 $('exception-editor').hidden = false; $('exception-add').hidden = true;
 $('exception-cancel').textContent = finding ? 'Cancel, back to the finding' : draftFrom === 'events' ? 'Cancel, back to the events' : 'Cancel';
 for (const [input, field] of Object.entries({'exception-rule': 'rule_id', 'exception-host': 'host', 'exception-method': 'method', 'exception-path': 'path', 'exception-argument': 'argument', 'exception-reason': 'reason'})) $(input).value = ex[field] || '';
 // Several rules: one checkbox each, all ticked; each exception keeps its rule's parameter.
 const multi = draftRules.length > 0, list = $('exception-rule-list'); list.replaceChildren();
 $('exception-rules').hidden = !multi; $('exception-rule-field').hidden = multi; $('exception-argument-field').hidden = multi; $('exception-rule').required = !multi;
 const allWhole = draftRules.every(r => !r.argument);
 for (const r of draftRules) { const l = el('label', '', 'rule-check'); const c = document.createElement('input'); c.type = 'checkbox'; c.checked = !!r.argument || allWhole; c.value = String(draftRules.indexOf(r)); l.append(c, ` ${r.id} ${r.message || ''} · `, el('strong', r.argument ? 'parameter ' + r.argument : 'whole request')); list.append(l); }
 $('exception-title').textContent = id ? `Edit exception for rule ${ex.rule_id}` : multi ? `New exceptions: ${draftRules.length} rules flag this request (not saved yet)` : 'New exception (not saved yet)';
 $('exception-editor').querySelector('button[type="submit"]').textContent = multi ? 'Save exceptions' : 'Save exception';
 $('exception-evidence').hidden = !evidence; $('exception-evidence').textContent = evidence;
 let help=$('exception-rule-help');if(!help){help=el('div');help.id='exception-rule-help';$('exception-evidence').after(help)}
 const source=resolveFinding(hostsData?.hosts,ex,finding);
 const helpFinding=findingInput(source||{host:ex.host,method:ex.method,path:ex.path,rules:rules.length?rules:ex.rule_id?[{id:ex.rule_id,argument:ex.argument}]:[]},ex.host);
 help.replaceChildren(helpForFinding(helpFinding,helpFinding.host));help.hidden=!helpFinding.rules?.length;
 $('exception-editor').querySelector('button[type="submit"]').classList.toggle('primary',assessFinding(helpFinding,ruleFacts).primary==='exception');
 $('exception-never').checked = !!ex.no_expiry; $('exception-expiry').value = localDate(ex.expires_at || Date.now() + 365 * DAY_MS);
 renderExceptionScope();
 $('exception-editor').scrollIntoView({block: 'nearest'}); $('exception-reason').focus();
}
// One sentence above Save: exactly what stops being checked, and until when.
function renderExceptionScope() {
 const out = $('exception-scope'), never = $('exception-never').checked, exp = new Date(val('exception-expiry')), where = `${val('exception-method').trim().toUpperCase() || 'any method'} ${val('exception-host').trim() || '(host)'}${val('exception-path') || ''}`;
 $('exception-expiry').disabled = never; // a disabled field is neither required nor sent
 const keeps = config.expired_exceptions === 'keep';
 const until = never ? ', with no expiry date' : isNaN(exp) ? '' : keeps ? `, to be reviewed by ${exp.toLocaleDateString(LOCALE, DATE)}` : ` until ${exp.toLocaleDateString(LOCALE, DATE)}`;
 let groups;
 if (draftRules.length) {
  const picked = new Set([...$('exception-rule-list').querySelectorAll('input:checked')].map(c => draftRules[Number(c.value)])), by = new Map();
  for (const r of draftRules) if (picked.has(r)) { const k = r.argument || ''; by.set(k, [...(by.get(k) || []), r.id]); }
  groups = [...by].map(([a, ids]) => `${a ? 'in parameter ' + a : 'on the whole request'}: ${ids.join(', ')}`);
  if (draftRules.some(r => picked.has(r) && !r.argument && Number(r.id)===920420)) groups.push('any content-type label; the content itself must be empty, JSON or form data and is still checked');
  const kept = draftRules.filter(r => !picked.has(r)).map(r => r.id);
  if (kept.length) groups.push(`still checked: ${kept.join(', ')}${draftFinding ? ' (the finding stays open)' : ''}`);
  if (picked.size === 0) groups = [];
 } else groups = val('exception-rule') ? [`${val('exception-argument').trim() ? 'in parameter ' + val('exception-argument').trim() : 'on the whole request'}: ${val('exception-rule')}`] : [];
 const one = draftRules.length ? $('exception-rule-list').querySelectorAll('input:checked').length === 1 : true;
 const after = never || isNaN(exp) ? '' : keeps ? ' Past that date the exception keeps applying and is marked for review.' : ' After that date the rule checks again.';
 out.textContent = groups.length ? `Saving stops ${one ? 'this rule' : 'these rules'} from checking ${where}${until}. ${groups.map(g => g[0].toUpperCase() + g.slice(1)).join('. ')}.${after}`
  : draftRules.length ? 'Tick at least one rule.' : 'Enter a rule ID to see what this exception stops checking.';
 // The field limit is not a check of a value: say what passes instead.
 const pickedIds = draftRules.length ? [...$('exception-rule-list').querySelectorAll('input:checked')].map(c => Number(draftRules[Number(c.value)].id)) : val('exception-rule') ? [Number(val('exception-rule'))] : [];
 if (pickedIds.length && pickedIds.every(i => FIELD_LIMIT_RULES.includes(i)))
  out.textContent = `Saving disables field-overflow rejection ${pickedIds.includes(200004) ? 'in the URL or body' : 'in the body'} on ${where}${until}. It does not raise the inspection budget (${effectiveFields(config, val('exception-host').trim()).limit} fields per source); other rules and body limits still apply.` + (never || isNaN(exp) ? '' : keeps ? ' Past that date the exception keeps applying and is marked for review.' : ' After expiry the selected field-overflow policy applies again.');
 if (!config.exceptions.find(e => e.id === exceptionID)?.source) out.textContent += ' Manual scope also matches the Zoraxy route ID and its aliases; profile exceptions stay exact-host.';
}
$('exception-form').addEventListener('input', renderExceptionScope); $('exception-form').addEventListener('change', renderExceptionScope);
function closeExceptionEditor() { exceptionID = ''; draftFinding = null; draftRules = []; draftFrom = ''; $('exception-form').reset(); $('exception-editor').hidden = true; $('exception-add').hidden = !capabilities.rule_exclusions; }
// Cancel goes back to where the draft was opened (a finding, the events).
$('exception-cancel').addEventListener('click', () => {
 const f = draftFinding, from = draftFrom; closeExceptionEditor();
 if (f) { findingsHost = f.host; tab('learning'); renderLearning(); } else if (from === 'events') tab('events');
});
$('exception-add').addEventListener('click', () => draft({}));

const newID = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
onForm('exception-form',async()=>{
 const previous=config.exceptions.find(e=>e.id===exceptionID);const now=new Date();
 if(!$('exception-never').checked&&isNaN(new Date(val('exception-expiry'))))throw new Error('Choose an expiry date, or tick "Never expires".');
 const base={...(previous?.protocol ? {protocol:previous.protocol} : {}),...(previous?.source ? {source:previous.source} : {}),host:val('exception-host').trim(),method:val('exception-method'),path:val('exception-path'),reason:val('exception-reason'),created_at:previous?.created_at||now.toISOString(),...($('exception-never').checked?{no_expiry:true}:{expires_at:new Date(val('exception-expiry')).toISOString()})};
 if(!base.no_expiry&&new Date(base.expires_at)<=now)throw new Error('The expiry must be in the future. Choose a later date, or tick "Never expires".');if(!base.path||(!(base.path.endsWith('*')&&base.path.indexOf('*')===base.path.lastIndexOf('*'))&&base.path.split('/').some(s=>s.includes('*')&&s!=='*')))throw new Error('Use * for one path segment; a final * keeps prefix matching.');
 let list;
 if (draftRules.length) {
  const picked = new Set([...$('exception-rule-list').querySelectorAll('input:checked')].map(c => draftRules[Number(c.value)]));
  if (!picked.size) throw new Error('Tick at least one rule.');
  list = draftRules.filter(r => picked.has(r)).map(r => ({...base, id: newID(), rule_id: Number(r.id), argument: r.argument || '', ...(!r.argument && Number(r.id)===920420 ? {protocol:'body-form'} : {})}));
 } else list = [{...base, id: exceptionID || newID(), rule_id: num('exception-rule'), argument: val('exception-argument')}];
 const finding = draftFinding;
 const done = list.length === 1 ? `Exception for rule ${list[0].rule_id} on ${base.host} saved.` : `${list.length} exceptions for ${base.host} ${base.path} saved.`;
 const fresh = await save(c=>{const ids=new Set(list.map(e=>e.id));c.exceptions=c.exceptions.filter(e=>!ids.has(e.id));c.exceptions.push(...list);}, done);
 closeExceptionEditor();
 // Saved, but the page could not reload: say so where it stays visible, and claim nothing about the finding.
 if (!fresh) { notice(`${done} The page could not refresh: reload it to see the current state${finding ? ' of the finding' : ''}.`, true, null, document.querySelector('#exceptions > h2')); return; }
 const sharing = await communityUI.saved(list.map(e => e.id));
 const viewSharing = {label:'View', fn:async () => { tab('community'); await communityUI.refresh(); }};
 if (!finding) { notice(done + ' ' + sharing, false, viewSharing, document.querySelector('#exceptions > h2')); return; }
 // State of the finding as the plugin reports it now, not as the tick boxes suggest.
 const f = ((hostsData.hosts.find(r => r.host === finding.host) || {findings: []}).findings).find(x => x.key === finding.key);
 const still = f ? [...new Set(f.rules.filter((x, i) => !f.rule_resolved[i]).map(x => x.id))] : [];
 findingsHost = finding.host; tab('learning'); renderLearning(); // the filter stays as the admin set it
 notice((!f || f.status === 'resolved' || !still.length ? `${done} The finding on ${finding.host} is resolved.` : `${done} The finding stays open: ${still.join(', ')} still flag${still.length === 1 ? 's' : ''} it.`) + ' ' + sharing, false, viewSharing, $('learn-intro'));
});
// Filters apply on "Apply filters" (or a chip / drill-down); the live refresh keeps the applied set.
let appliedQuery = 'limit=200', resultFilter = '', findingFilter = null;
function query() {const q=new URLSearchParams({limit:'200'});if(resultFilter)q.set('action',resultFilter);for(const [id,key] of Object.entries({'filter-host':'host','filter-rule':'rule_id','filter-ip':'client_ip','filter-text':'text'}))if(val(id))q.set(key,val(id));if(val('filter-since'))q.set('since',new Date(val('filter-since')).toISOString());if(findingFilter){if(findingFilter.stored_count>0){q.set('limit',String(Math.min(10000,findingFilter.stored_count)));q.set('since',findingFilter.first_seen);q.set('until',findingFilter.last_seen);}q.set('method',findingFilter.method);q.set('path_pattern',findingFilter.path);if(findingFilter.limit_kind)q.set('limit_kind',findingFilter.limit_kind);else q.set('rule_ids',findingFilter.rules.join(','));}return q.toString();}
function clearFilters() { resultFilter = ''; findingFilter = null; for (const id of ['filter-host', 'filter-rule', 'filter-ip', 'filter-text', 'filter-since']) $(id).value = ''; $('events-scope').textContent = ''; scopeFor = ''; }
async function suggestions(ev) {
 const rows = await api(`api/events/${encodeURIComponent(ev.id)}/suggestions`);
 if (!rows.length) { notice('This event has no rule an exception could cover.'); return; }
 const s0 = rows[0], msg = Object.fromEntries((ev.matches || []).map(m => [m.rule_id, m.message]));
 draft({...s0, reason: ''}, '', rows.map(r => ({id: r.rule_id, message: msg[r.rule_id] || '', argument: r.argument})), `From the event ${ev.method} ${ev.path} on ${ev.host || ev.route_id} (${new Date(ev.time).toLocaleString(LOCALE, FULL)}).`);
}
function ago(iso) { const s = Math.max(0, (Date.now() - new Date(iso)) / 1000); const t = document.createElement('time'); t.dateTime = iso; t.title = new Date(iso).toLocaleString(LOCALE, FULL); t.textContent = s < 60 ? `${Math.round(s)} s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : new Date(iso).toLocaleString(LOCALE, FULL); return t; }
function hostCell(ev) { const d = document.createElement('div'); d.append(ev.host || ev.route_id || '–'); if (ev.route_id && ev.route_id !== ev.host) { const s = document.createElement('span'); s.className = 'muted'; s.textContent = ev.route_id === '/' ? ' · default site' : ' · route ' + ev.route_id; d.append(s); } return d; }
// The plugin never edits Zoraxy's blacklist itself: it copies the IP and opens Access Control.
async function blockInZoraxy(ip) {
 const copied = await copyText(ip);
 if (await ask(`${copied ? `${ip} is copied. ` : ''}Open Zoraxy's Access Control and add ${ip} to the blacklist there?`, 'Open Access Control')) zoraxyTab('access');
}
function ipCell(ip) {
 const d = document.createElement('div'); d.className = 'ip-cell'; d.append(ip || '–'); if (!ip) return d;
 const only = el('button', 'filter', 'linkish'); only.type = 'button'; only.title = 'Show only this IP'; only.addEventListener('click', () => { $('filter-ip').value = ip; refreshEvents(true).catch(e => notice(e.message, true)); });
 const whoURL = 'https://www.whois.com/whois/' + encodeURIComponent(ip), who = document.createElement('a'); who.href = whoURL; who.target = '_blank'; who.rel = 'noopener'; who.textContent = 'whois'; who.addEventListener('click', e => { e.preventDefault(); openOutside(whoURL); });
 const block = el('button', 'block in Zoraxy…', 'linkish'); block.type = 'button'; block.title = 'Copies the IP and opens Zoraxy Access Control, where you add it to the blacklist';
 block.addEventListener('click', () => blockInZoraxy(ip));
 d.append(' ', only, ' ', who, ' ', block); return d;
}
// "SQL injection in field comment" first, method, path and rule below; never a value.
function requestCell(ev) {
 const req = `${ev.method} ${ev.path}`;
 if (!ev.rule) return stack(req, (ev.matches || []).length ? muted(ev.category) : null);
 return stack(el('div', ev.where ? `${ev.category} in ${ev.where}` : ev.category), muted(`${req} · rule ${ev.rule}`));
}
const RESULT = {blocked: 'Blocked', would_block: 'Not blocked', error: 'Error', oversize: 'Body too large', allowed: 'Allowed'};
// What a partly inspected request left uninspected (event field "partial").
const partialText = partialDescription;
// Over a limit with nothing found: say whether the request went on (default) or was rejected (413 with "reject oversize").
const overLimit = ev => `${ev.status >= 400 ? 'Rejected' : 'Passed'}: ${ev.partial === 'fields' ? 'too many fields' : 'body too large'}`;
const notChecked = ev => ev.action === 'error' || (ev.coverage === 'unknown' && ['time', 'capacity'].includes(ev.inspection_limit));
const rejectedUnchecked = ev => ['blocked', 'fail_closed'].includes(ev.limit_action);
function resultCell(ev) {
 if(ev.field_budget && ev.content_class==='structured' && (ev.inspection_limit==='fields'||ev.partial==='fields')) return el('p',ev.limit_text||'','event-explanation');
 const unchecked = notChecked(ev), rejected = rejectedUnchecked(ev);
 const t = unchecked ? (rejected ? (['time', 'capacity'].includes(ev.inspection_limit) && !String(ev.limit_text||'').startsWith('The check did not finish; the older plugin version') ? 'Rejected (WAF busy)' : 'Rejected (WAF failed)') : ev.limit_action === 'fail_open' ? 'Passed unchecked' : 'Not checked — outcome unknown') : ev.action === 'would_block' ? `Not blocked (${ev.mode === 'learn' ? 'learning' : 'report only'})` : ev.action === 'oversize' ? overLimit(ev) : RESULT[ev.action] || ev.action;
 const explanation=(ev.limit_text||ev.error||'').replace(t==='Not checked — outcome unknown'?/\s*Not checked — outcome unknown\.$/:/$^/,'');
 return stack(el('div', t, unchecked ? (rejected ? 'bad-text' : 'warn-text') : ''), ev.coverage === 'partial' ? muted(partialText(ev)) : null, explanation ? el('p', explanation, 'event-explanation') : null, ev.severity==='log' ? el('p','Logged only — no alert sent','muted') : null);
}
let openDetailID = '', techOpen = false; // the open event and whether its technical details are unfolded
function toggleDetail(ev) { openDetailID = openDetailID === ev.id ? '' : ev.id; techOpen = false; renderEvents(); }
function insertDetailRow() {
 if (!openDetailID) return;
 const i = eventRows.findIndex(e => e.id === openDetailID); if (i < 0) { openDetailID = ''; return; }
 const ev = eventRows[i], tr = $('event-list').querySelector('tbody').rows[i]; const row = document.createElement('tr'); row.className = 'detail-row'; const td = row.insertCell(); td.colSpan = tr.cells.length;
 const ul = el('ul', '', 'changes'); for (const m of ev.matches || []) ul.append(el('li', `${m.rule_id} ${m.message || ''}${(m.targets || []).length ? ' · in ' + m.targets.join(', ') : ''}`));
 if (!ul.children.length && !notChecked(ev)) ul.append(el('li', 'No rule details (engine without rule names).', 'muted'));
 const tech = el('details'); tech.open = techOpen; tech.addEventListener('toggle', () => { techOpen = tech.open; }); tech.append(el('summary', 'Technical details')); const pre = el('pre', JSON.stringify(ev, null, 2)); tech.append(pre);
 // CRS reports the score only when it reaches the blocking threshold.
 const score = ev.anomaly_score ? `Anomaly score ${ev.anomaly_score}` : (ev.matches || []).length ? 'Below the blocking score' : 'No rule matched';
 if (!notChecked(ev)) td.append(el('div', `${score} · inspected in ${Number(ev.duration_ms || 0).toFixed(1)} ms${ev.coverage === 'partial' ? ' · ' + partialText(ev) : ''}`, 'muted'), ul);
 td.append(tech); tr.after(row);
}
function eventExceptionButton(ev) {
 const b=button('Exception…',()=>suggestions(ev),!capabilities.rule_exclusions||!(ev.matches||[]).length);
 if(!(ev.matches||[]).length)return stack(b,muted('No rule was recorded — nothing to except'));
 return b;
}
function renderEvents() {
 const aq = new URLSearchParams(appliedQuery);
 document.querySelectorAll('#chips [data-chip]').forEach(x => { const active = x.dataset.chip === (aq.get('action') || ''); x.classList.toggle('active', active); x.setAttribute('aria-pressed', String(active)); });
 const hidden = ['rule_id', 'since'].filter(k => aq.get(k)).length;
 $('more-filters').querySelector('summary').textContent = hidden ? `More filters (${hidden} active)` : 'More filters';
 table('event-list', ['When', 'Host', 'Client', 'Request', 'Result', ''], eventRows.map(ev => [ago(ev.time), hostCell(ev), ipCell(ev.client_ip), stack(requestCell(ev), ev.content_class==='structured' && (ev.inspection_limit==='fields'||ev.partial==='fields') ? fieldBudgetUI(occurrenceBudget(ev)) : null), resultCell(ev), actions(button(openDetailID === ev.id ? 'Close' : 'Details', () => toggleDetail(ev)), eventExceptionButton(ev))]), findingFilter && appliedQuery === scopeFor ? `No stored events for this finding: last seen ${new Date(findingFilter.last_seen).toLocaleString(LOCALE, FULL)}${oldestKept && Date.parse(findingFilter.last_seen) < Date.parse(oldestKept) ? ', before the oldest kept event' : ''}.` : 'No events match the filters.');
 insertDetailRow();
}
// The live refresh redraws only when something changed, so an open detail,
// the scroll position and the keyboard focus stay.
let eventsSeen = '', scopeFor = '', oldestKept = null;
async function refreshEvents(apply = false, chip = false) {
 const dropScope = apply && !chip && findingFilter && findingFilter.inputs !== filterValues();
 const savedFinding = findingFilter;
 if (dropScope) findingFilter = null;
 let nextQuery;
 try {
  nextQuery = apply ? query() : appliedQuery;
  if (chip) { const q = new URLSearchParams(appliedQuery); if (resultFilter) q.set('action', resultFilter); else q.delete('action'); nextQuery = q.toString(); }
 } finally { findingFilter = savedFinding; }
 const rows = await api('api/events?' + nextQuery);
 if (dropScope) dropFindingScope();
 if (apply) {
  appliedQuery = nextQuery;
  // Commit scope and rows together, only after the new request succeeds.
  if ($('events-scope').textContent && (!scopeFor || findingFilter)) scopeFor = appliedQuery;
  else if (appliedQuery !== scopeFor && !findingFilter) { $('events-scope').textContent = ''; scopeFor = ''; }
 }
 oldestKept = findingFilter && !rows.length ? (await api('api/events-retention')).oldest_kept : null;
 const seen = appliedQuery + JSON.stringify(rows) + oldestKept;
 $('export').href = 'api/export?' + appliedQuery;
 if (!apply && seen === eventsSeen) return;
 eventsSeen = seen; eventRows = rows; renderEvents();
}
onForm('selftest-form', async () => {
 const target = $('selftest-result'); target.textContent = 'Checking…';
 try {
  const result = await api('api/selftest', {method: 'POST', body: JSON.stringify({host: val('selftest-host')})});
  const passed = result.checks.filter(c => c.pass).length, allPassed = passed === result.checks.length;
  const actionText = c => selfTestAction(c,result.mode);
  target.replaceChildren(el('div', `Self-test ${allPassed ? 'passed' : 'failed'} for ${result.host}: ${passed} of ${result.checks.length} check${result.checks.length === 1 ? '' : 's'} · ${new Date().toLocaleTimeString(LOCALE, HOUR)}`, allPassed ? 'ok-text' : 'bad-text'), ...result.checks.map(c => {
   const label = c.name === 'benign' ? 'Normal request' : c.name === 'case-sqli' ? 'SQL injection' : c.name === 'bulk-4800' && Number.isFinite(c.fields) ? `${fmt(c.fields)} field${c.fields === 1 ? '' : 's'}` : c.name;
   const actual = c.name === 'bulk-4800' && c.limit_rejected && !c.error ? (Number.isFinite(c.limit) && c.limit > 0 ? `rejected as configured (more than ${fmt(c.limit)} fields)` : 'rejected as configured (field limit)') : c.name === 'bulk-4800' && c.action === 'allow' && !c.error ? 'allowed as configured' : actionText(c), expected = c.name === 'case-sqli' ? (result.mode === 'learn' || result.mode === 'report' ? 'detected (SQL injection rule)' : 'blocked (SQL injection rule)') : c.name === 'bulk-4800' ? 'allowed, or rejected by your field limit' : 'allowed';
   const coverage = c.action === 'allow' && !c.error && Number.isFinite(c.checked_fields) ? (c.checked_fields < c.fields ? `, first ${fmt(c.checked_fields)} checked` : `, all ${fmt(c.checked_fields)} checked`) + (c.checked_fields_from_limit ? ' (field limit)' : '') : '';
   return el('div', `${c.pass ? '✓' : '✗'} ${label} — ${c.pass ? actual + coverage : `expected ${expected}; actual ${actual}`}`, c.pass ? 'ok-text' : 'bad-text');
  }));
 } catch (error) { target.textContent = 'Self-test did not finish.'; throw error; }
});
function filterValues() { return JSON.stringify(['filter-host', 'filter-ip', 'filter-text', 'filter-rule', 'filter-since'].map(val)); }
function dropFindingScope() { findingFilter = null; $('events-scope').textContent = ''; scopeFor = ''; }
onForm('filter-form', () => refreshEvents(true));
$('export').addEventListener('click', e => { e.preventDefault(); openOutside($('export').getAttribute('href'), 'waf-events.jsonl'); });
$('filter-clear').addEventListener('click', () => { clearFilters(); refreshEvents(true).catch(e => notice(e.message, true)); });
document.querySelectorAll('#chips [data-chip]').forEach(b => b.addEventListener('click', () => { resultFilter = b.dataset.chip; refreshEvents(true, true).catch(e => notice(e.message, true)); }));
// Live refresh every 3 s: health and events; overview, hosts and findings
// every third time. Views redraw only when their data changed.
let refreshing = false, ticks = 0, overviewSeen = '', hostsSeen = '', liveFailed = false;
setInterval(async () => {
 if (refreshing || busy || !config) return;
 refreshing = true; ticks++;
 try {
  renderHealth(await api('api/state'));
  if (!$('overview').hidden && ticks % 3 === 0) { const sum = await api(summaryURL()), seen = JSON.stringify(sum); if (seen !== overviewSeen) { overviewSeen = seen; renderOverview(sum); } }
  if ((!$('hosts').hidden || !$('learning').hidden) && ticks % 3 === 0) {
   await refreshHosts(); const seen = JSON.stringify(hostsData);
   if (seen !== hostsSeen) { hostsSeen = seen; if (!$('learning').hidden) renderLearning(); if (!$('hosts').hidden && $('host-editor').hidden) renderHosts(); } // unchanged: open details and focus stay
  }
  if (!$('events').hidden && $('live').checked) await refreshEvents(); // the checkbox pauses the event list only
  if (liveFailed) { liveFailed = false; $('notice').hidden = true; }
 } catch (e) { liveFailed = true; $('notice').hidden = false; $('notice').className = 'ui negative message'; $('notice').textContent = 'Live refresh failed: ' + e.message; }
 finally { refreshing = false; }
}, 3000);

// ---- activation, hosts, learning ----
function renderSetup() {
 $('setup').hidden = !setupRequired; $('dashboard').hidden = setupRequired;
 if (config) $('setup-days').value = config.learning.days || 7;
}
async function activate(mode) {
 const days = num('setup-days');
 if (mode === 'learn' && !(days >= 1 && days <= 90)) throw new Error('Learning period must be 1–90 days.');
 if (mode === 'block' && !await ask('Block every request the rules flag from now on, without learning? Mistakes of the rules then block real users.', 'Block now', true)) return;
 await api('api/activate', {method: 'POST', body: JSON.stringify({mode, days, accept_risk: mode === 'block' && $('setup-risk').checked})});
 await load();
 notice(mode === 'learn' ? `Learning started: each host learns ${days} days from its first request.` : 'Blocking is on for every host.');
}
onForm('setup-form', () => activate('learn'));
$('setup-risk').addEventListener('change', () => { $('setup-block').disabled = !$('setup-risk').checked; });
$('setup-block').addEventListener('click', () => activate('block').catch(e => notice(e.message, true)));
async function refreshHosts() { [hostsData, profileCatalogue,ruleFacts] = await Promise.all([api('api/hosts'), api('api/profiles'),ruleFacts ? Promise.resolve(ruleFacts) : api('api/rule-facts').catch(()=>null)]); fillProfileSelect(); }
const same = (a, b) => a.length === b.length && a.every(x => b.includes(x));
function methodsLabel(m) { if (!m || !m.length) return 'Website'; if (hostsData && same(m, hostsData.app_methods)) return 'App / API'; return 'Website + ' + m.join(', '); }
function formMethods() {
 const v = val('host-methods'); if (v === 'website') return []; if (v === 'app') return [...hostsData.app_methods];
 return [...new Set(val('host-methods-custom').toUpperCase().split(/[\s,]+/).filter(Boolean))];
}
function fillHostForm(host, o) {
 o = o || {mode: 'inherit'}; const m = o.methods || [];
 $('host-max-fields').value = o.max_fields || ''; $('host-max-fields').placeholder = `global: ${config.max_fields || DEFAULT_FIELD_LIMIT}`; $('host-field-overflow').value = o.field_overflow || '';
 $('host-key').value = host; $('host-key').readOnly = !!host; $('host-mode').value = o.mode || 'inherit'; $('host-body').value = o.max_body_kb || ''; $('host-timeout').value = o.body_timeout_ms || ''; $('host-pl').value = o.paranoia_level || '';
 // Empty = the global value, shown as the placeholder.
 $('host-body').placeholder = `global: ${config.max_body_kb}`; $('host-timeout').placeholder = `global: ${config.body_timeout_ms}`; $('host-pl').placeholder = `global: ${config.coraza?.paranoia_level || 1}`;
 $('host-methods').value = !m.length ? 'website' : same(m, hostsData.app_methods) ? 'app' : 'custom'; $('host-methods-custom').value = m.join(' '); $('host-methods-custom-field').hidden = val('host-methods') !== 'custom';
 $('host-profile').value = ''; $('host-profile-review').replaceChildren();
 const applied = (hostsData.hosts.find(r => r.host === host)?.applied_profiles || []).map(p => `${p.name} v${p.version}`);
 $('host-profile-applied').textContent = host ? (applied.length ? `Applied: ${applied.join(', ')}` : 'No profile applied.') : '';
 $('host-form-title').textContent = host ? `Settings for ${host}` : 'Settings for a host'; $('host-cancel').textContent = 'Cancel';
 document.querySelectorAll('#host-form .inline-notice').forEach(n => n.remove());
 tab('hosts'); $('host-editor').hidden = false; $('host-add').hidden = true; limitUI.fillHost(o); renderHostImpact(); placeHostEditor();
 $('host-editor').scrollIntoView({block: 'nearest'}); (host ? $('host-mode') : $('host-key')).focus();
}
// The editor opens directly under the row it edits; a new host is edited below the list.
function placeHostEditor() {
 const ed = $('host-editor'), key = !ed.hidden && $('host-key').readOnly ? val('host-key') : '';
 document.querySelectorAll('#host-list tr.editing').forEach(r => r.classList.remove('editing'));
 document.querySelectorAll('#host-list tr.editor-row').forEach(r => { if (!r.contains(ed)) r.remove(); });
 const tr = key && [...document.querySelectorAll('#host-list tbody tr')].find(r => r.cells[0] && r.cells[0].textContent === key && !r.classList.contains('editor-row'));
 if (!tr) { if (ed.parentElement.tagName === 'TD') ed.closest('tr').remove(); $('host-add').before(ed); return; }
 tr.classList.add('editing');
 let row = ed.closest('tr.editor-row');
 if (!row) { row = document.createElement('tr'); row.className = 'editor-row'; row.insertCell(); }
 row.cells[0].colSpan = tr.cells.length; row.cells[0].append(ed); tr.after(row);
}
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function stack(...lines) { const d = document.createElement('div'); for (const l of lines) if (l) d.append(l instanceof Node ? l : el('div', l)); return d; }
const MODE_LABEL = {off: 'Off', learn: 'Learn, then block', report: 'Report only', block: 'Block'};
const muted = t => el('div', t, 'muted');
const when = iso => new Date(iso).toLocaleString(LOCALE, {weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'});
function left(ms) {
 if (ms <= 0) return 'less than a minute';
 const m = Math.ceil(ms / 60000), d = Math.floor(m / 1440), h = Math.floor(m % 1440 / 60);
 return d ? `${d} d ${h} h` : h ? `${h} h ${m % 60} min` : `${m} min`;
}
// Learning progress of one host, from its first request to the moment it
// switches to blocking. The bar and countdown move with the clock; the
// plugin checks every minute, so blocking starts within a minute of the end.
function learnBar(l, state) {
 const wrap = el('div', '', 'learn-wrap'), bar = el('div', '', 'learn-bar ' + state), label = el('div', '', 'muted learn-when');
 bar.setAttribute('role', 'progressbar'); bar.setAttribute('aria-label', 'Learning period'); bar.setAttribute('aria-valuemin', '0'); bar.setAttribute('aria-valuemax', '100');
 bar.dataset.since = l.since || ''; bar.dataset.until = l.until || ''; bar.dataset.open = l.open || 0;
 bar.append(el('div', '', 'fill')); wrap.append(bar, label); updateLearnBar(wrap); return wrap;
}
function updateLearnBar(wrap) {
 const bar = wrap.firstChild, label = wrap.lastChild, s = Date.parse(bar.dataset.since), u = Date.parse(bar.dataset.until), now = Date.now();
 const p = bar.classList.contains('learning') && u > s ? Math.max(0, Math.min(1, (now - s) / (u - s))) : 1, pct = Math.round(p * 100);
 bar.firstChild.style.width = (p * 100).toFixed(2) + '%'; bar.setAttribute('aria-valuenow', String(pct));
 const open = +bar.dataset.open, cond = open ? ` if the ${open} open finding${open === 1 ? ' is' : 's are'} resolved` : '';
 let t;
 if (bar.classList.contains('learning')) t = now < u ? `blocks ${when(bar.dataset.until)} · in ${left(u - now)}${cond}` : `period over, blocks at the next check${cond}`;
 else if (bar.classList.contains('held')) t = `period over since ${when(bar.dataset.until)} · blocks once the ${open} open finding${open === 1 ? ' is' : 's are'} resolved`;
 else t = 'blocks at the next check (within a minute)';
 label.textContent = t; bar.setAttribute('aria-valuetext', `${pct}% of the learning period · ${t}`);
}
setInterval(() => document.querySelectorAll('.learn-wrap').forEach(updateLearnBar), 5000);
function learnText(r) {
 const l = r.learning; if (!l) return stack(r.mode === 'block' ? 'blocking' : r.mode === 'off' ? 'not inspected' : r.mode === 'report' ? 'records only, never blocks' : '–');
 if (l.state === 'waiting') return stack('waiting for the first request', muted(`then ${l.days} days`));
 const open = l.open ? el('div', `${l.open} open finding${l.open === 1 ? '' : 's'}`, 'warn-text') : null;
 const lost = r.dropped_login ? el('div', `${r.dropped_login} finding(s) with a login not kept (storage limit): restart learning once the others are resolved`, 'warn-text') : null;
 if (l.state === 'learning') return stack(`day ${l.day} of ${l.days} · ${fmt(l.requests)} requests`, learnBar(l, 'learning' + (l.open ? ' open' : '')), open, lost);
 if (l.state === 'held') return stack(`period over · ${fmt(l.requests)} requests`, learnBar(l, 'held'), open, lost, muted('keeps learning until resolved'));
 return stack('ready', learnBar(l, 'ready'));
}
function methodsCell(m) { const label = methodsLabel(m); return stack(label.startsWith('Website +') ? 'Website + extra' : label, muted(!m || !m.length ? 'GET HEAD POST OPTIONS' : '+ ' + m.join(' '))); }
function zoraxyCell(r) {
 const tags = hostsData.routes.tags || [];
 if (r.in_zoraxy) {
  if (r.disabled) return stack('route disabled in Zoraxy');
  if (r.protected) return stack('inspected', muted('tag ' + r.tags.filter(t => tags.includes(t)).join(', ') + (r.route ? ' · alias of ' + r.route + ', own settings' : '')));
  const go = el('button', tags.length ? `add tag ${tags.join(' / ')} in Zoraxy` : 'assign the plugin to a tag in Zoraxy', 'linkish'); go.type = 'button'; go.addEventListener('click', () => zoraxyTab(tags.length ? 'httprp' : 'plugins'));
  return stack(el('div', 'not inspected', 'warn-text'), go);
 }
 if (r.seen_only) return stack('inspected', muted('seen in traffic' + (hostsData.routes.loaded ? ', not a Zoraxy route' : '')));
 return stack('only configured here', muted(hostsData.routes.loaded ? 'not a Zoraxy route, no traffic' : 'Zoraxy route list unavailable'));
}
async function allowMethods(host, methods, findingKey = '') {
 const done = `${methods.join(', ')} allowed on ${host} only.`;
 const fresh = await save(c => { const h = c.hosts[host] ? {...c.hosts[host]} : {mode: 'inherit'}; h.methods = [...new Set([...(h.methods || []), ...methods])]; c.hosts[host] = h; }, done);
 if (!fresh || !findingKey) return;
 const f = (hostsData.hosts.find(r => r.host === host)?.findings || []).find(x => x.key === findingKey);
 const still = f ? [...new Set(f.rules.filter((x, i) => !f.rule_resolved[i]).map(x => x.id))] : [];
 notice(!f || f.status === 'resolved' || !still.length ? `${done} The finding is resolved.` : `${done} The finding stays open: ${still.join(', ')} still flag${still.length === 1 ? 's' : ''} it.`, false, null, $('learn-intro'));
}
async function setHostMode(host, mode, question) {
 if (question && !await ask(question, MODE_LABEL[mode] || mode, mode === 'block')) return;
 await save(c => { const h = c.hosts[host] ? {...c.hosts[host]} : {}; h.mode = mode; c.hosts[host] = h; }, `${host}: ${MODE_LABEL[mode] || mode}.`);
}
function openFindings(host, open) { findingsHost = host; $('findings-all').checked = !open; tab('learning'); renderLearning(); }
// Rare or risky row actions sit behind "More" so Edit and the open findings stay in front.
function more(...buttons) { const b = buttons.filter(Boolean); if (!b.length) return null; const d = el('details', '', 'more'); d.append(el('summary', 'More')); const box = el('div', '', 'more-menu'); box.append(...b); d.append(box); return d; }
// Requests of the last 24 hours that reached the host partly inspected.
function partialNote(r) {
 const p = r.partial_h24; if (!p) return null;
 const parts = [p.fields ? `${fmt(p.fields)} beyond the field limit active at the time` : '', p.body ? `${fmt(p.body)} JSON or form bod${p.body === 1 ? 'y' : 'ies'} over the size limit` : '', p.upload ? `${fmt(p.upload)} upload${p.upload === 1 ? '' : 's'} over the size limit` : ''].filter(Boolean);
 return parts.length ? stack(muted(`Passed partly inspected, 24 h: ${parts.join(', ')}`),...(p.fields ? (hostsData.field_budgets||[]).filter(v=>v.host===r.host).map(v=>stack(el('div',`${v.method} ${v.path}`),fieldBudgetUI(v))) : [])) : null;
}
function renderHosts() {
 if (!hostsData || !config) return;
 const ri = hostsData.routes, tags = (ri.tags || []).join(' / ');
 $('routes-note').textContent = !ri.available ? 'Zoraxy has not given this plugin access to its route list yet. Restart Zoraxy once after installing or updating the plugin; until then the list shows hosts from traffic.' : ri.error ? `Zoraxy route list: ${ri.error}${ri.loaded ? ' (showing the last list read)' : ''}.` : ri.loaded ? (tags ? `Only Zoraxy routes with the tag ${tags} are inspected.` : 'No Zoraxy tag sends traffic to this plugin yet: assign the plugin to a tag in Zoraxy → Plugins.') : 'Reading the route list from Zoraxy…';
 const ed = $('host-editor'); if (ed.closest('#host-list')) $('host-add').before(ed); // keep the editor (and what is typed) across the rebuild
 table('host-list', ['Host', 'Zoraxy', 'Mode', 'Methods', 'Service profiles', 'Learning', ''], hostsData.hosts.map(r => {
  const acts = [];
  if (r.open) acts.push(button(`Review ${r.open} finding${r.open === 1 ? '' : 's'}`, () => openFindings(r.host, true), false, 'primary'));
  acts.push(button('Edit', () => fillHostForm(r.host, r.override)));
  const restartable = r.protected && !r.disabled && r.mode !== 'off' && (!r.learning || r.learning.state !== 'waiting');
  const rare = [
   r.findings.length && !r.open ? button(`Findings (${r.findings.length})`, () => openFindings(r.host, false)) : null,
   r.learning ? button('Block now', () => setHostMode(r.host, 'block', `Block attacks on ${r.host} now, before its learning period is over?` + (r.open ? ` Its ${r.open} open finding${r.open === 1 ? '' : 's'} may then block real users.` : '')), false, 'basic red') : null,
   restartable ? button(!r.learning && r.mode === 'report' ? 'Start learning' : 'Restart learning', async () => { if (!await ask(`Let ${r.host} learn for ${config.learning.days} days from its next request, then block on its own?` + (r.findings.length ? ` Its ${r.findings.length} finding${r.findings.length === 1 ? ' is' : 's are'} cleared.` : ''))) return; await api('api/hosts/restart', {method: 'POST', body: JSON.stringify({host: r.host})}); await refreshConfig(); await refreshHosts(); renderPolicies(); await refreshChanges(); notice(`${r.host} learns again from its next request.`); }) : null,
   r.override ? button('Remove own settings', async () => { if (!await ask(`Remove the settings for ${r.host}? It then follows the default mode with website methods.`)) return; await save(c => { delete c.hosts[r.host]; }, `${r.host} follows the default settings again.`); if (val('host-key') === r.host) closeHostEditor(); }, false, 'basic red') : null];
  const m = more(...rare); if (m) acts.push(m);
  return [r.host, zoraxyCell(r), stack(MODE_LABEL[r.mode] || r.mode, r.inherited ? muted('default mode') : muted('set for this host'), partialNote(r)), methodsCell(r.methods), appliedProfilesCell(r), learnText(r), actions(...acts)];
 }), 'No hosts yet.');
 placeHostEditor();
 const open = hostsData.learning.open; const lt = document.querySelector('[data-tab="learning"]'); lt.textContent = open ? `Learning · ${open} open` : 'Learning'; lt.title = open ? `${open} open finding${open === 1 ? '' : 's'}` : '';
}
const STATUS = {open: 'Open: holds the host', scanner: 'No login, from the internet: does not hold the host', dismissed: 'Marked as attack', resolved: 'Resolved'};
function renderLearning() {
 if (!hostsData || !config) return;
 const L = hostsData.learning;
 $('learn-intro').textContent = setupRequired ? 'Protection is not on yet. Start learning on the Overview.' : config.mode === 'learn' || L.learning ? `${L.learning} host${L.learning === 1 ? '' : 's'} learning${L.held ? ` (${L.held} past the period, held by open findings)` : ''} · ${L.blocking} host${L.blocking === 1 ? '' : 's'} blocking.${!hostsData.hosts.some(r => r.protected) ? ' Hosts appear here with their first inspected request.' : ''}` : 'No host is learning. Set the default mode to Learn, then block (Settings) or restart learning on a host (Hosts).';
 renderProfileSuggestions();
 const sug = $('learn-suggest'); sug.replaceChildren();
 for (const r of hostsData.hosts) for (const sg of r.suggest_methods) {
  if (findingsHost && r.host !== findingsHost) continue;
  const box = el('div', '', 'ui info message suggest'); box.append(el('p', `${r.host} sent ${sg.method} ${fmt(sg.count)} times (${fmt(sg.with_login)} with a login header). Web apps use ${sg.method}; allow it on this host?`));
  box.append(button(`Allow ${sg.method} on ${r.host}`, () => allowMethods(r.host, [sg.method]), false, 'primary'));
  if (hostsData.app_methods.includes(sg.method)) box.append(' ', button(`Allow ${hostsData.app_methods.join(', ')} (App / API)`, () => allowMethods(r.host, hostsData.app_methods)));
  sug.append(box);
 }
 const all = $('findings-all').checked; const rows = [];
 for (const r of hostsData.hosts) {
  if (findingsHost && r.host !== findingsHost) continue;
  for (const storedFinding of r.findings) {
   const f = findingInput({...storedFinding,local_ignored:r.local_ignored, rules: storedFinding.rules || [], rule_resolved: storedFinding.rule_resolved || []},r.host);
   if (!all && f.status !== 'open') continue;
   const done = new Set(f.rules.filter((x, i) => f.rule_resolved[i])), open = f.rules.filter(x => !done.has(x));
   const args = [...new Set(f.rules.map(x => x.argument || ''))], oneArg = args.length === 1 ? args[0] : null;
   const grouped=[...new Set(f.rules.map(x=>x.id))].map(id=>f.rules.filter(x=>x.id===id));
   const line = group => {const x=group[0],resolved=group.every(r=>done.has(r)),fields=[...new Set(group.map(r=>r.argument).filter(Boolean))];return el('div',`${resolved?'✓ ':''}${x.id||''} ${x.message||''}${oneArg===null&&fields.length?' · in '+fields.join(', '):''}`,resolved?'muted':'')};
   const rules = stack(oneArg ? muted(`in parameter ${oneArg}`) : null, ...grouped.slice(0,1).map(line));
   if(grouped.length>1){const d=el('details','','more-rules');d.append(el('summary',`${grouped.length-1} more rule${grouped.length===2?'':'s'} matched here`),...grouped.slice(1).map(line));rules.append(d)}
   const acts = [];
   const limitFinding = isLimitFinding(f);
   const exRules = open.filter(x => x.id !== 911100 && x.id !== 0 && !FIELD_LIMIT_RULES.includes(Number(x.id))).map(x => ({...x, argument:f.exception_arguments?.[f.rules.indexOf(x)] ?? x.argument}));
   if (limitFinding && f.status !== 'resolved') {
    if (f.limit_kind === 'body') acts.push(button('Review host body size…', () => {
     fillHostForm(r.host, config.hosts[r.host]); const d = $('host-body').closest('details'); d.open = true; $('host-body').focus(); $('host-body').scrollIntoView({block:'nearest'});
    }));
    else {
     const v=(hostsData.field_budgets||[]).find(v=>v.host===r.host&&v.method===f.method&&v.path===(f.example||f.path));
     if(v)acts.push(fieldBudgetUI(v));
     else acts.push(button('Raise limit for this path…', () => { tab('hosts'); return limitUI.openFinding(r.host, f); }));
    }
    acts.push(button('Inspect first part on this path…', () => { tab('hosts'); return limitUI.openFinding(r.host, f, true); }));
   }
   if (open.some(x => x.id === 911100)) acts.push(button(`Allow ${f.method} on ${r.host}`, () => allowMethods(r.host, [f.method], f.key), false, f.status === 'open' ? 'primary' : ''));
   if (exRules.length) acts.push(button(exceptionActionLabel(exRules), () => draft({rule_id: exRules[0].id, host: r.host, method: f.method, path: f.exception_path, argument: exRules[0].argument}, '', exRules, `Lifetime finding: ${fmt(f.count)} requests, ${fmt(f.with_login)} had a login header (not verified), from ${fmt(f.client_count)}${f.client_count>=32?'+':''} client${f.client_count === 1 ? '' : 's'}. Latest: ${f.example}`, {host: r.host, key: f.key}), !capabilities.rule_exclusions));
   if (f.status !== 'resolved') acts.push(button(f.dismissed ? 'Reopen' : limitFinding ? 'Accept rejection' : 'Mark as attack', async () => {
    if (limitFinding && !f.dismissed && !await ask(`Accept rejection for ${r.host}: ${f.method} ${f.path}? This resolves its learning hold; once the learning period and other holds end, requests over the saved limits can be rejected. This does not raise a limit or permit partial inspection.`, 'Accept rejection', true)) return;
    const flip = d => api('api/findings/dismiss', {method: 'POST', body: JSON.stringify({host: r.host, key: f.key, dismissed: d})}).then(refreshHosts).then(() => { renderHosts(); renderLearning(); });
    await flip(!f.dismissed);
    const now = hostsData.hosts.find(x => x.host === r.host)?.learning, over = now && ['held', 'ready'].includes(now.state);
    const then = !over ? `after the learning period ${r.host} blocks such requests.` : now.open ? `${now.open} open finding${now.open === 1 ? '' : 's'} still hold${now.open === 1 ? 's' : ''} ${r.host}.` : `${r.host} has no open findings left and starts blocking within a minute.`;
    notice(f.dismissed ? 'Finding reopened.' : `${f.method} ${f.path} ${limitFinding ? 'rejection accepted' : 'marked as attack'}: ${then}`, false, f.dismissed ? null : {label: 'Undo', fn: () => flip(false)}, document.querySelector('#learning .findings-filter'));
   }));
   if (!f.dismissed && f.status !== 'resolved') acts[acts.length - 1].title = `No longer holds ${r.host} back; after the learning period such requests are blocked.`;
   const ev = el('button', 'events', 'linkish'); ev.type = 'button'; ev.title = 'Show the events of this request'; ev.addEventListener('click', () => showFindingEvents(f));
   const req = stack(el('div', `${f.method} ${f.path}`), f.example && ![f.path, `${f.method} ${f.path}`].includes(f.example) ? muted('Latest: ' + f.example) : null, ev);
   const st = el('div', STATUS[f.status] || f.status, f.status === 'open' ? 'warn-text' : '');
   const assessment=assessFinding(f,ruleFacts);
   for(const b of acts) {
    if(!limitFinding) b.classList.toggle('primary',!f.dismissed&&f.status!=='resolved'&&((assessment.primary==='attack'&&b.textContent==='Mark as attack')||(assessment.primary==='exception'&&/^Exceptions? for|^Allow /.test(b.textContent))));
   }
   rows.push([r.host, req, rules, st, helpForFinding(f,r.host,actions(...acts),exRules)]);
  }
 }
 table('findings', ['Host', 'Request', 'Rules', 'Status', 'Decision'], rows, all ? 'No findings.' : 'No open findings.');
 const lostOn = hostsData.hosts.filter(r => r.dropped_login && (!findingsHost || r.host === findingsHost));
 if (lostOn.length) $('findings').append(el('p', `Not kept (storage limit): ${lostOn.map(r => `${r.dropped_login} finding${r.dropped_login === 1 ? '' : 's'} with a login on ${r.host}`).join(', ')}. Resolve the others, then restart learning on the host so they are seen again.`, 'warn-text'));
 const proxied = hostsData.hosts.filter(r => r.local_ignored && (!findingsHost || r.host === findingsHost)).map(r => r.host);
 if (proxied.length) $('findings').append(el('p', `Many findings on ${proxied.join(', ')} come from private addresses. Zoraxy probably sits behind another proxy and does not see the real client addresses, so these findings do not hold the host.`, 'muted'));
 const note = $('findings-host-note'); note.replaceChildren();
 if (findingsHost) { note.append(`Only ${findingsHost} · `); const b = el('button', 'all hosts', 'linkish'); b.type = 'button'; b.addEventListener('click', () => { findingsHost = ''; renderLearning(); }); note.append(b); }
}
$('findings-all').addEventListener('change', renderLearning);
for (const [t, render] of [['learning', renderLearning], ['hosts', renderHosts]]) document.querySelector(`[data-tab="${t}"]`).addEventListener('click', () => { if (t === 'learning') findingsHost = ''; refreshHosts().then(render).catch(e => notice(e.message, true)); });
$('hero-action').addEventListener('click', () => { findingsHost = ''; $('findings-all').checked = false; tab('learning'); refreshHosts().then(() => { renderHosts(); renderLearning(); }).catch(e => notice(e.message, true)); });
$('setup-days').addEventListener('input', () => { const d = num('setup-days'); $('setup-text').textContent = `Each host learns ${d >= 1 ? d : 7} day${d === 1 ? '' : 's'} from its first request and blocks nothing. Then it starts blocking on its own, once you have decided on the suspicious requests it found (open findings).`; });

// ---- service profile review (no policy changes until explicit Apply) ----
let profileCatalogue = [], profileReviews = new Map(), profileMessages = new Map();
const profileKey = (host, id) => host + ':' + id;
async function openProfile(host, id, target = 'profile-suggest', catalogueToken = '') {
 const preview = await api('api/profiles/preview?host=' + encodeURIComponent(host) + '&id=' + encodeURIComponent(id) + (catalogueToken ? '&source=community&catalogue_token=' + encodeURIComponent(catalogueToken) : ''));
 profileReviews.set(profileKey(host, id), {preview, target});
 if (target === 'community-profile-review') renderCommunityReview();
 else if (target === 'profile-suggest') renderLearning(); else renderManualProfile();
}
function renderCommunityReview() {
 const wrap = $('community-profile-review'); wrap.replaceChildren();
 for (const entry of profileReviews.values()) if (entry.target === 'community-profile-review') wrap.append(profileReviewCard(entry));
}
// Exceptions that differ only in the rule form one entry: same host, method,
// path, field and reason (a profile line, or one exception made from an event).
function byEntry(list) {
 const groups = new Map();
 for (const ex of list) {
  const k = [ex.host, ex.method, ex.path, ex.argument, ex.all_rules ? 'all' : '', ex.reason, ex.source, ex.no_expiry ? 'never' : ex.expires_at].join('\n'); // one expiry per row
  if (!groups.has(k)) groups.set(k, {ex, items: [], rules: []});
  const g = groups.get(k); g.items.push(ex); g.rules.push(ex.rule_id);
 }
 return [...groups.values()];
}
const ruleText = r => r.length === 1 ? 'Rule ' + r[0] : r.length > 5 ? `${r.length} rules (${Math.min(...r)}–${Math.max(...r)})` : 'Rules ' + r.join(', ');
// Long rule lists stay one click away.
function allRules(r) {
 if (r.length <= 5) return null;
 const d = document.createElement('details'), s = document.createElement('summary'); s.textContent = `All ${r.length} rules`; d.append(s, el('div', r.join(', ')));
 return d;
}
// One entry per method + path + field: the rules it stops, where, and why (reason without the profile prefix).
function profileEntries(list, expiry) {
 const ul = el('ul');
 for (const g of byEntry(list)) {
  const why = String(g.ex.reason || '').replace(/^.+? v\d+: /, '');
  const head = el('strong', g.ex.all_rules ? `Field ${g.ex.argument} is not inspected` : `${ruleText(g.rules)} stop checking ${g.ex.argument ? 'field ' + g.ex.argument : 'this request'}`);
  const until = !expiry ? null : muted(g.ex.no_expiry ? 'never expires' : `expires ${new Date(g.ex.expires_at).toLocaleDateString(LOCALE, DATE)}`);
  const li = el('li'); li.append(stack(head, el('div', `${g.ex.method} ${g.ex.path}`), muted(why), until, allRules(g.rules)));
  ul.append(li);
 }
 return ul;
}
function profileReviewCard(entry) {
 const pr = entry.preview, p = pr.profile, key = profileKey(pr.host, p.id), box = el('div', '', 'profile-review');
 box.dataset.profile = p.id; box.dataset.host = pr.host;
 box.append(el('h3', `${p.name} profile v${p.version} · ${pr.host}`));
 if (pr.open && !pr.unchanged) box.append(el('p', pr.covers === pr.open ? `Resolves all ${pr.open} open finding${pr.open === 1 ? '' : 's'} on this host.` : `Resolves ${pr.covers} of ${pr.open} open findings on this host; the others need their own decision.`, pr.covers === pr.open ? '' : 'warn-text'));
 const short = c => String(c || '').slice(0, 7);
 if (p.crs_plugin) {
  box.append(el('p', `Official CRS package ${p.crs_plugin}, for this host only.`));
  if (pr.plugin_before && pr.plugin_before !== pr.plugin_after) {
   box.append(el('p', `Package update ${short(pr.plugin_before)} → ${short(pr.plugin_after)}`));
   box.append(button('View rule diff', () => openOutside('https://github.com/coreruleset/' + p.crs_plugin + '-plugin/compare/' + pr.plugin_before + '...' + pr.plugin_after)));
  }
 }
 if (pr.removed.length) { box.append(el('h4', 'Remove these exceptions — resume checking')); box.append(profileEntries(pr.removed)); }
 if (pr.added.length) {
  // Lines this host already has keep the expiry set for them; then every line names its own.
  const kept = pr.added.some(ex => ex.no_expiry || Math.abs(Date.parse(ex.expires_at) - Date.now() - 365 * DAY_MS) > DAY_MS);
  box.append(el('h4', kept ? 'Exceptions after Apply · existing ones keep their expiry, new ones expire in 1 year' : 'Exceptions after Apply · expire in 1 year')); box.append(profileEntries(pr.added, kept));
 }
 if (!pr.added.length && !p.crs_plugin && !pr.unchanged) box.append(muted('No rule exceptions.'));
 let consent = null;
 const extra = pr.methods_after.filter(m => !pr.methods_before.includes(m));
 if (extra.length && !pr.unchanged) { const l = el('label', '', 'profile-consent'); consent = document.createElement('input'); consent.type = 'checkbox'; consent.checked = !!entry.confirmMethods; l.append(consent, ` Also allow ${extra.join(', ')} on this host (needed to apply the profile)`); box.append(l); }
 const apply = button(pr.unchanged ? 'Applied' : 'Apply profile', async () => {
  if (busy) return; busy = true; apply.disabled = true;
  let saved = false;
  try {
   const result = await api('api/profiles/change', {method:'POST', body:JSON.stringify({host:pr.host, id:p.id, action:'apply', confirm_methods:!!consent?.checked, revision:pr.revision, source:pr.source || '', catalogue_token:pr.catalogue_token || ''})});
   saved = true; config = result.config;
   await refreshHosts();
   const host = hostsData.hosts.find(h => h.host === pr.host);
   const resolved = (host?.findings || []).filter(f => f.status === 'resolved' && result.resolved_keys.includes(f.key)).length;
   profileMessages.set(key, {text:`${p.name} v${p.version} applied. ${resolved} finding${resolved === 1 ? '' : 's'} resolved.`, error:false});
   entry.preview = {...pr, unchanged:true}; renderPolicies(); await refreshChanges();
   syncHostEditor(pr.host);
  } catch (e) {
   profileMessages.set(key, {text:saved ? 'Profile saved. Refresh failed; reload to see the findings.' : e.message, error:true});
   if (saved) entry.preview = {...pr, unchanged:true};
  } finally { busy = false; renderLearning(); renderManualProfile(); renderCommunityReview(); }
 }, pr.unchanged || (!!consent && !consent.checked), 'primary');
 if (consent) consent.addEventListener('change', () => { entry.confirmMethods = consent.checked; apply.disabled = !consent.checked || busy; });
 box.append(apply);
 const msg = profileMessages.get(key); if (msg) { const n = el('div', msg.text, 'inline-notice ui message ' + (msg.error ? 'negative' : 'positive')); n.setAttribute('role', msg.error ? 'alert' : 'status'); box.append(n); }
 box.append(button(pr.source === 'community' ? 'Keep current policy' : 'Close review', () => { profileReviews.delete(key); profileMessages.delete(key); renderLearning(); renderManualProfile(); renderCommunityReview(); }));
 return box;
}
function renderProfileSuggestions() {
 const wrap = $('profile-suggest'); wrap.replaceChildren(); const shown = new Set();
 for (const r of hostsData.hosts) {
  if (findingsHost && findingsHost !== r.host) continue;
  for (const p of r.suggested_profiles || []) {
   const key = profileKey(r.host,p.id), line = el('div', '', 'profile-suggestion card'); line.dataset.profile = p.id; line.dataset.host = r.host;
   line.append(el('p', `${r.host} · Looks like ${p.name} (${p.evidence}).`), button('Review profile', () => openProfile(r.host,p.id), false, 'primary'), button('Not ' + p.name, async () => {
    const result = await api('api/profiles/change', {method:'POST',body:JSON.stringify({host:r.host,id:p.id,action:'dismiss',confirm_methods:false,revision:config.revision})});config=result.config;profileReviews.delete(key);await refreshHosts();renderPolicies();await refreshChanges();notice(`${p.name} suggestion dismissed for ${r.host}.`,false,null,$('learn-intro'));
   }));
   const entry = profileReviews.get(key); if (entry?.target === 'profile-suggest') { line.append(profileReviewCard(entry)); shown.add(key); } wrap.append(line);
  }
 }
 for (const [key, entry] of profileReviews) if (entry.target === 'profile-suggest' && !shown.has(key) && (!findingsHost || findingsHost === entry.preview.host)) wrap.append(profileReviewCard(entry));
}
function renderManualProfile() {
 const wrap = $('host-profile-review'); wrap.replaceChildren();
 for (const entry of profileReviews.values()) if (entry.target === 'host-profile-review' && entry.preview.host === val('host-key').trim().toLowerCase()) wrap.append(profileReviewCard(entry));
}
// A profile applied while the host editor is open changed the host's methods:
// the open form shows them, so a later "Save host" keeps them.
function syncHostEditor(host) {
 if ($('host-editor').hidden || val('host-key').trim().toLowerCase() !== host) return;
 const m = config.hosts[host]?.methods || [];
 $('host-methods').value = !m.length ? 'website' : same(m, hostsData.app_methods) ? 'app' : 'custom'; $('host-methods-custom').value = m.join(' '); $('host-methods-custom-field').hidden = val('host-methods') !== 'custom';
 const applied = (hostsData.hosts.find(r => r.host === host)?.applied_profiles || []).map(p => `${p.name} v${p.version}`);
 $('host-profile-applied').textContent = applied.length ? `Applied: ${applied.join(', ')}` : 'No profile applied.';
}
function fillProfileSelect() {
 const select = $('host-profile'), keep = select.value; select.replaceChildren(new Option('Choose a profile…', ''));
 for (const p of profileCatalogue) select.add(new Option(`${p.name} v${p.version}${p.crs_plugin ? ' · Coraza' : ''}`,p.id)); select.value = keep;
}
function appliedProfilesCell(r) {
 return stack(...(r.applied_profiles || []).map(p => stack(el('span', `${p.name} v${p.version}${p.modified ? ' · modified' : ''}${p.inactive ? ' · inactive' : ''}`, 'profile-label'),
  p.update_available ? button('Update available · review', () => { findingsHost = r.host; tab('learning'); return openProfile(r.host,p.id); }) : p.modified ? button('Restore profile · review', () => { findingsHost = r.host; tab('learning'); return openProfile(r.host,p.id); }) : null,
  button('Remove profile', async () => {
   const count = config.exceptions.filter(ex => ex.host === r.host && ex.source?.startsWith('profile:' + p.id + '@')).length;
   if (!await ask(`Remove ${p.name} from ${r.host}? Its ${count} profile exceptions are removed. Method changes stay.`, 'Remove profile', true)) return;
   const result = await api('api/profiles/change', {method:'POST',body:JSON.stringify({host:r.host,id:p.id,action:'remove',confirm_methods:false,revision:config.revision})});config=result.config;profileReviews.delete(profileKey(r.host,p.id));await refreshHosts();renderPolicies();await refreshChanges();notice(`${p.name} removed from ${r.host}. Method changes kept.`,false,null,$('routes-note'));
  },false,'basic')
 )));
}
$('host-profile-review-button').addEventListener('click', () => {
 if (!val('host-key').trim() || !val('host-profile')) { notice(!val('host-key').trim() ? 'Enter the host first.' : 'Choose a profile first.', true, null, $('host-profile-review')); return; }
 openProfile(val('host-key').trim().toLowerCase(), val('host-profile'), 'host-profile-review').catch(e => notice(e.message,true));
});

const communityUI = initCommunity({api, getConfig: () => config, getSuggestions: host => hostsData?.hosts?.find(h=>h.host===host)?.suggested_profiles || [], reviewProfile: (host, id, token) => openProfile(host, id, 'community-profile-review', token), invalidateReviews: token => {
 for (const [key, entry] of profileReviews) if (entry.target === 'community-profile-review' && entry.preview.catalogue_token !== token) { profileReviews.delete(key); profileMessages.delete(key); }
 renderCommunityReview();
}});
const fieldBudgetUI = initFieldBudget({api,getConfig:()=>config,save,ask,notice,refresh:async()=>{await refreshHosts();await refreshEvents();}});
const occurrenceBudget = ev => ev.field_budget || (hostsData?.field_budgets || []).find(v=>v.host===ev.host&&v.method===ev.method&&v.path===ev.path);
const limitUI = initLimitPolicy({api, getConfig: () => config, getHosts: () => hostsData, save, ask, notice, onForm});
load().catch(e=>notice(e.message,true));
