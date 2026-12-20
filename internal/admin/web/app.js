'use strict';
import {hostReview} from './host-decisions.js';
import {hostState,hostCounts,openCount,countLine} from './host-states.js';
import {exceptionList} from './exception-list.js';
import {inventory,expiredRule} from './exception-inventory.js';
import {reviewGap,gapNeeded,strictDraft,limitImpact,addAddressPart,addressReview} from './large-request-decisions.js';
import {renderProfilePicker} from './profile-picker.js';
import {PROTOCOL_WORDS} from './learning-scope.js';
let strictLimits;
import {allowRequest,sourceLabel,requests,familyName} from './allow-request.js';
import {initQoS} from './qos.js';
const qosUI = initQoS();
import {bars, donut, ranking, fmt} from './charts.js';
import {DEFAULT_FIELD_LIMIT, FIELD_POLICY_LABEL, effectiveFields, fieldImpact, partialDescription} from './field-policy.js';
import {initCommunity} from './community.js';
import {assessFinding, findingHelp, resolveFinding, selfTestAction, exceptionActionLabel} from './rule-help.js';
import {pageBack} from './page-back.js';
import {replaceStable} from './stable.js';
let ruleFacts = null;
function findingInput(f,host) {const target=host||f.host;return {...f,local:f.verified_local||0,host:target,mode:hostsData?.hosts?.find(h=>h.host===target)?.mode??f.mode,blocking_threshold:f.blocking_threshold??config?.coraza?.anomaly_threshold};}
function helpForFinding(f,host,decisionActions,exceptionRules) {const input=findingInput(f,host);return findingHelp(input,ruleFacts,{el,openOutside,decisionActions,exceptionRules,showEvents:input.host&&input.method&&input.path?()=>showFindingEvents(input):null,reviewCommunity:async c=>{tab('learning');try{await openProfile(input.host,c.service,'profile-suggest',c.token)}catch(e){notice(e.message,true)}}});}
function showFindingEvents(f){clearFilters();$('filter-host').value=f.host;const evidence=f.evidence&&(!f.limit_kind||f.evidence.samples>0);const rules=(f.rules||[]).map(x=>x.id);findingFilter={inputs:filterValues(),method:f.method,path:f.path,limit_kind:f.limit_kind,rules,last_seen:f.last_seen};if(evidence)Object.assign(findingFilter,{first_seen:f.evidence.since||f.first_seen,last_seen:f.evidence.until||f.last_seen,stored_count:f.evidence.samples||0});$('events-scope').textContent=`${f.host} · ${f.method} ${f.path} · ${evidence?'stored evidence window':f.limit_kind?f.limit_kind+' limit':(rules.length===1?'rule ':'rules ')+rules.join(', ')}`;tab('events');refreshEvents(true).catch(e=>notice(e.message,true));}
import {initFieldBudget, addressID} from './field-budget.js';
import {initLimitPolicy, isLimitFinding} from './limit-policy.js';
import {deviceMeasurement} from './device-measurement.js';
import {attachFieldInfo} from './field-info.js';
import {initLimitAlerts} from './limit-alerts.js';
const limitAlertsUI = initLimitAlerts();
attachFieldInfo(['max-fields','field-overflow','url-field-overflow','host-max-fields','host-field-overflow','host-url-field-overflow']);
// Path controls are created synchronously by initLimitPolicy during startup.
queueMicrotask(() => {
 attachFieldInfo(['address-fields','budget-url-policy','budget-field-policy']);
 // Both labels target the same control. Only the final word and its separate help button must stay together.
 for(const heading of document.querySelectorAll('.setting-heading,.field-info-heading')){
  const label=heading.querySelector('label'),info=heading.querySelector('button');if(!label||!info)continue;
  const words=label.textContent.trim().split(/\s+/),last=words.pop(),tail=document.createElement('span');tail.className='help-tail';
  if(words.length){const suffix=document.createElement('label');suffix.htmlFor=label.htmlFor;suffix.textContent=last;label.dataset.caption=label.textContent;label.textContent=words.join(' ');heading.append(' ',tail);tail.append(suffix,info);}
  else{heading.append(tail);tail.append(label,info);}
 }
});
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
 if (act) { n.classList.add('has-action'); n.append(' '); const b = el('button', act.label, act.label==='Undo'?'ui button':'linkish'); b.type = 'button'; b.addEventListener('click', () => { n.remove(); Promise.resolve().then(act.fn).catch(e => notice(e.message, true)); }); n.append(b); }
 if (anchor && anchor.isConnected && anchor.offsetParent !== null) { anchor.after(n); n.scrollIntoView({block: 'nearest'}); if (!error && !act) noticeTimer = setTimeout(() => n.remove(), 8000); return; }
 const shown = e => e && e.isConnected && e.offsetParent !== null;
 let section = ctx && ctx.section; while (section && !shown(section)) section = section.parentElement && section.parentElement.closest('section');
 if (ctx && shown(ctx.form)) ctx.form.append(n);
 else if (section) { const h = section.querySelector(':scope > h2'); if (h) h.after(n); else section.prepend(n); }
 else { const top = $('notice'); top.hidden = false; top.textContent = message; top.className = 'ui ' + (error ? 'negative' : 'positive') + ' message'; top.setAttribute('role', error ? 'alert' : 'status'); if (!error) noticeTimer = setTimeout(() => { top.hidden = true; }, 6000); return; }
 n.scrollIntoView({block: 'nearest'});
 if (!error && !act) noticeTimer = setTimeout(() => n.remove(), 6000);
}
async function api(path, options = {}, onResponse) {
 const response = await fetch(path, {credentials: 'same-origin', ...options, headers: {'Content-Type':'application/json','X-CSRF-Token':csrf,'X-WAF-CSRF':csrf, ...options.headers}});
 // A Zoraxy restart or logout invalidates the session of an open page: say so instead of a raw error.
 const stale = 'Your Zoraxy session has changed (Zoraxy restarted or you were logged out). Reload the page and try again.';
 if (response.redirected && /login/.test(response.url) || response.ok && !/json/.test(response.headers.get('Content-Type') || '')) { const e = new Error(stale); e.status = 401; throw e; }
 if (!response.ok) { const text = (await response.text()).trim(); const e = new Error(response.status === 403 && /csrf/i.test(text) ? stale : text || `HTTP ${response.status}`); e.status = response.status; throw e; }
 onResponse?.(response);return response.json();
}
const tabNav = document.querySelector('nav[role="tablist"]');
const tabButtons = [...tabNav.querySelectorAll('[data-tab]')];
document.querySelectorAll('section [data-tab]').forEach(b=>b.addEventListener('click',()=>{
 const id=b.dataset.tab;tab(id);const heading=$(id).querySelector('h2');heading.tabIndex=-1;heading.focus();
}));
function tabFade() { tabNav.parentElement.classList.toggle('has-more-tabs', tabNav.scrollLeft + tabNav.clientWidth < tabNav.scrollWidth - 2); tabNav.parentElement.classList.toggle('has-previous-tabs', tabNav.scrollLeft > 2); }
function revealActiveTab() {
 const b = tabNav.querySelector('.active'); if (!b) return;
 const r = b.getBoundingClientRect(), n = tabNav.getBoundingClientRect();
 if (r.left < n.left) tabNav.scrollLeft += r.left - n.left;
 else if (r.right > n.right - 20) tabNav.scrollLeft += r.right - n.right + 20;
 tabFade();
}
let tabVisit=0,largeParent='overview';
function tab(id) {
 if($('large-requests').getAttribute('aria-busy')==='true'&&!$('large-requests').hidden)return;
 tabVisit++;
 document.querySelectorAll('.inline-notice.has-action').forEach(n => n.remove());
 document.querySelectorAll('.tab').forEach(s => s.hidden = s.id !== id);
 const parent={'large-requests':largeParent,'profile-page':'overview','host-page':'hosts',learning:'hosts','host-review':'hosts',alerts:'settings',community:'settings'}[id]||id;
 tabButtons.forEach(b => { const selected = b.dataset.tab === parent; b.classList.toggle('active', selected); b.setAttribute('aria-selected', String(selected)); b.tabIndex = selected ? 0 : -1; });
 revealActiveTab();
}
tabButtons.forEach((b, i) => {
 b.id = 'tab-' + b.dataset.tab; b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', b.dataset.tab);
 const panel = $(b.dataset.tab); panel.setAttribute('role', 'tabpanel'); panel.setAttribute('aria-labelledby', b.id);
 b.addEventListener('click', async () => {if(!await leaveHostPage())return;tab(b.dataset.tab);if(b.dataset.tab==='settings')openSettings('');if(b.dataset.tab==='exceptions'&&config)listUI.view('');});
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
 $('device-measurement').hidden=selected!=='coraza'||config.engine!=='coraza';
 $('field-policy-settings').hidden = selected !== 'coraza'; $('host-field-policy').hidden = config.engine !== 'coraza'; $('limits-card').hidden = config.engine !== 'coraza'||!$('host-key').readOnly||/[/*]/.test(val('host-key'));
 $('max-fields').disabled = $('field-overflow').disabled = selected !== 'coraza';
 // Host/exception forms edit the active engine, not the unsaved selector.
 $('host-structured-oversize').closest('.two.fields').hidden=config.engine!=='coraza';
 $('host-pl-field').hidden = !capabilities.paranoia_levels;
 $('manual-exception-box').hidden = $('exception-add').hidden = !capabilities.rule_exclusions; if (!capabilities.rule_exclusions) $('exception-editor').hidden = true;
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
 $('alerts-enabled').checked = a.enabled; $('alerts-engine').checked = a.engine_health; $('alerts-false-blocks').checked = a.false_blocks !== false;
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
$('alerts-form').addEventListener('input', e => { if (['sink-name', 'sink-url', 'sink-to', 'sink-token', 'sink-format', 'sink-mention'].includes(e.target.id)) renderAlertTest(); else if (e.target.id !== 'alert-link-base') setAlertsDirty(true); });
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
 const alerts = {...limitAlertsUI.read(), enabled: $('alerts-enabled').checked, engine_health: $('alerts-engine').checked, false_blocks: $('alerts-false-blocks').checked, burst_count: num('alerts-burst'), burst_window_min: num('alerts-window'), burst_factor: num('alerts-factor'), exception_expiry_days: num('alerts-expiry'), cooldown_min: num('alerts-cooldown'), sinks: sinks.map(k => k.format === 'email' ? {id: k.id, name: k.name, format: k.format, url: '', to: k.to} : {id: k.id, name: k.name, format: k.format, url: k.url, token: k.token || '', mention: k.mention || ''}),
  report: {weekly: $('report-weekly').checked, monthly: $('report-monthly').checked, short_ips: $('report-short-ips').checked}};
 const smtp = smtpSettings(); if (smtp) alerts.smtp = smtp;
 if (alerts.enabled && !alerts.sinks.length) throw new Error('Add at least one receiver before enabling alerts.');
 if ((alerts.report.weekly || alerts.report.monthly) && !alerts.sinks.length) throw new Error('Add at least one receiver before turning on reports.');
 await save(c => { c.alerts = structuredClone(alerts); }, alerts.enabled ? 'Alerts saved. Send a test to check the receivers.' : 'Saved. Alerts are off.'); fillAlerts(); renderFieldsImpact();
});
$('alerts-test').addEventListener('click', async () => { try { const st = await api('api/alerts/test', {method: 'POST', body: '{}'}); renderAlertStats(st); notice(`Test alert sent to ${config.alerts.sinks.length} receiver${config.alerts.sinks.length === 1 ? '' : 's'}.`); } catch (e) { notice(e.message, true); } });
$('report-send').addEventListener('click', async () => { try { const r = await api('api/report/send', {method: 'POST', body: JSON.stringify({period: '7d'})}); renderAlertStats(r.stats); notice(!r.error && r.sent === r.total ? `Report of the last 7 days accepted by ${r.total === 1 ? 'the e-mail address or webhook' : `all ${r.total} e-mail addresses or webhooks`}.` : `Report delivery incomplete: ${r.sent} of ${r.total} e-mail addresses or webhooks accepted the report. ${r.error || ''}`, !!r.error || r.sent !== r.total); } catch (e) { notice(e.message, true); } });
function fillAll() { fillSettings(); fillAlerts(); fillFailure(); markSettingsClean(); renderSettingsMenu(); }
// The Settings form as loaded: leaving a page asks only about a real change.
let settingsBaseline = '';
const settingsSnapshot = () => JSON.stringify([...$('settings-form').elements].map(e => e.type === 'checkbox' || e.type === 'radio' ? e.checked : e.value));
function markSettingsClean() { settingsBaseline = settingsSnapshot(); }
// Settings: one list of equal cards (title, current state, ›); each opens a page of its own with one Save.
const SETTINGS_PAGES = {protection: 'Protection', expiry: 'Exceptions after the review date', advanced: 'Advanced', history: 'Change history'};
function openSettings(page = '') {
 if (!SETTINGS_PAGES[page]) page = '';
 $('settings-menu').hidden = !!page; $('settings-back').hidden = !page; $('settings-title').textContent = SETTINGS_PAGES[page] || 'Settings';
 $('settings-form').hidden = page !== 'protection' && page !== 'advanced';
 $('settings-protection').hidden = page !== 'protection'; $('advanced-settings').hidden = page !== 'advanced';
 $('expiry-policy-details').hidden = page !== 'expiry'; $('settings-history').hidden = page !== 'history';
 if (!page) renderSettingsMenu();
}
function settingsStatus(key, text) { const n = document.querySelector(`#settings-menu [data-status="${key}"]`); if (n) n.textContent = text; }
function renderSettingsMenu() {
 if (!config) return;
 settingsStatus('protection', `${MODE_LABEL[config.mode] || config.mode} · learning period ${config.learning.days} days`);
 const a = config.alerts || {}, n = (a.sinks || []).length, r = a.report || {};
 settingsStatus('alerts', [n ? `${n} receiver${n === 1 ? '' : 's'}` : 'No receiver', n && !a.enabled ? 'alerts off' : '', r.weekly ? 'weekly report' : '', r.monthly ? 'monthly report' : ''].filter(Boolean).join(' · '));
 settingsStatus('expiry', $('expired-exceptions').querySelector(`option[value="${config.expired_exceptions}"]`)?.textContent || '');
 settingsStatus('advanced', `${config.engine === 'crowdsec' ? 'CrowdSec AppSec' : 'Coraza'} · limits, speed, event storage`);
}
document.querySelectorAll('#settings-menu [data-settings]').forEach(b => b.addEventListener('click', () => { openSettings(b.dataset.settings); $('settings-title').tabIndex = -1; $('settings-title').focus(); }));
// Back to the list: unsaved edits are asked about, like Discard changes.
$('settings-back').addEventListener('click', async e => { e.preventDefault(); if (dirty && !$('settings-form').hidden && settingsSnapshot() !== settingsBaseline) { if (!await ask('Discard your unsaved changes in Settings?', 'Discard')) return; fillSettings(); fillFailure(); renderModeImpact(); markSettingsClean(); } openSettings(''); });
document.querySelectorAll('.tab:not(#settings) > .settings-back').forEach(a => a.addEventListener('click', e => { e.preventDefault(); tab('settings'); openSettings(''); }));
const removedFailures=new Set();let rootEdit=null;
function failureDraft(stored){const list=stored.filter(h=>!removedFailures.has(h)&&(h!=='/'||rootEdit!==false));if(rootEdit===true&&!list.includes('/'))list.push('/');return list;}
$('failure-root').addEventListener('input',()=>{rootEdit=$('failure-root').checked!==(val('fail-closed')==='closed');});
function failureChoices(){const list=failureDraft(config.invert_failure_hosts);$('failure-root').checked=list.includes('/')!==(val('fail-closed')==='closed');$('failure-host-list').replaceChildren(...list.filter(h=>h!=='/').map(h=>stack(h,actions(button('Open host',async()=>{if(await fillHostForm(h,config.hosts[h])){$('host-search').value='';$('host-filter').value='';renderHosts();}}),button('Remove',()=>{removedFailures.add(h);dirty=true;failureChoices();})))));}
function fillFailure() { $('fail-closed').value = config.fail_closed ? 'closed' : 'open'; renderFailureLabel();removedFailures.clear();rootEdit=null;failureChoices(); }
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
let deviceState={};
function renderHealth(state) {
 strictLimits=state.strict_limits;deviceState={health:state.health,field_cost:state.field_cost};limitUI.renderEstimates();
 const clientLeft = state.stats?.ClientLeft || 0;
 $('client-left').hidden = clientLeft <= 0;
 $('client-left').textContent = clientLeft > 0 ? `${fmt(clientLeft)} ${clientLeft === 1 ? 'request was' : 'requests were'} ended by the client before the check finished; ${clientLeft === 1 ? 'it did not reach' : 'none of them reached'} the app.` : '';
const configError=$('system-config-error');configError.textContent=[state.load_error,state.learning_error].filter(Boolean).join(' ');configError.hidden=!configError.textContent;
 if (state.load_error) notice(state.load_error,true);
 renderSpeed(state);
 renderAlertStats(state.alert_stats);
 const e=state.event_stats;$('feed-line').textContent=`Event log: ${fmt(e.written)} written · ${fmt(e.dropped)} dropped · ${fmt(e.write_errors)} write errors`;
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
let decisionActivity=null, possibleOnly=false;
function renderStatus(sum){
 const hero=$('hero');
 // Headline and colour follow what the inspected hosts really do, not the default mode alone.
 const c=hostCounts(hostsData.hosts),L={...sum.learning,blocking:c.block,learning:c.learn,held:c.waiting,report:c.report,off:c.off,open:c.open}, n = c.block+c.waiting+c.restart+c.learn+c.report+c.off, hs = k => `${k} host${k === 1 ? '' : 's'}`;
 const byMode = !n ? (sum.mode === 'block' ? 'block' : sum.mode === 'learn' ? 'learn' : sum.mode === 'report' ? 'report' : 'off') : '';
 const noHost = !n && (byMode === 'block' || byMode === 'learn'); // switched on, but no route sends requests to the WAF
 const state = !sum.health.Engine.ok ? 'bad' : n ? (L.blocking === n ? 'ok' : c.restart || L.open || L.report || L.off ? 'warn' : L.learning ? 'learn' : 'off') : noHost ? 'warn' : {report: 'warn', off: 'off'}[byMode];
 hero.dataset.hostState=state;hero.dataset.noHost=String(noHost);
 // A blocking host count alone cannot establish that the review queue is clear.
 // The status is always quiet information below the To do box; what the admin must do is a task card.
 hero.className = 'hero state-' + (state==='ok'?'warn':state)+(hero.classList.contains('hero-quiet')?' hero-quiet':'');
 $('hero-headline').textContent = state === 'bad' ? 'Engine problem'
  : n && L.blocking === n ? (sum.uncovered?.length ? `Blocking attacks on ${n === 1 ? 'the inspected host' : `all ${n} inspected hosts`}` : `Blocking attacks on ${n === 1 ? 'the' : 'all ' + n} host${n === 1 ? '' : 's'}`)
  : n && L.blocking ? `${L.blocking} of ${n}${c.uninspected ? ' inspected' : ''} host${n === 1 ? '' : 's'} block${L.blocking === 1 ? 's' : ''} attacks`
  : n && c.waiting ? 'Not blocking yet: decisions open' : n && c.restart ? 'Not blocking yet · learning must restart' : n && L.learning ? 'Learning: nothing is blocked yet'
  : n && L.report ? 'Report only: nothing is blocked'
  : n ? 'Inspection is off'
  : noHost ? 'No host is inspected yet'
  : {report: 'Report only: nothing is blocked', off: 'Inspection is off'}[byMode];
 const parts = [];

 // The hint about the next host comes from the summary; show it only while that host still learns now.
 const next=L.next_host&&hostsData.hosts.find(r=>r.host===L.next_host),nextLearns=next&&['learn','waiting'].includes(hostState(next));
 if (nextLearns) parts.push(Date.parse(L.next_at) <= Date.now() ? `${L.next_host} has learned long enough and blocks once its open decisions are made`
  : `${L.next_host} can block from ${when(L.next_at)} (in ${left(Date.parse(L.next_at) - Date.now())})${openCount(next) ? ', once its open decisions are made' : ''}`);
 $('hero-sub').textContent = parts.join(' · ');
}
let lastSummary=null,renderingOverview=false,tasksShown={}; // set by renderOverview and renderTasks
function openSystemStatus(){const s=$('protection-card');s.open=true;s.scrollIntoView({block:'start'});}
// Each task is one card of the same make: number, title, detail line, one button:
// every counted task gets its own clean sub-area with the same relations. Tasks that keep protection
// from blocking carry the colour that the status block used to carry and come first.
const capital=t=>t?t[0].toUpperCase()+t.slice(1):t,hostList=(rows,f)=>rows.length>3?`${rows.length} hosts`:rows.map(f).join(', ');
function taskCard([title,detail,go,fn,kind]){
 const card=el('div','','task'+(kind?' task-'+kind:'')),no=el('span','','task-no'),main=el('div','','task-main'),b=el('button',go+' ›','ui button task-go');
 no.setAttribute('aria-hidden','true');main.append(el('strong',title,'task-title'),el('span',detail,'task-detail'));
 b.type='button';b.onclick=()=>Promise.resolve().then(fn).catch(e=>notice(e.message,true));card.append(no,main,b);return card;
}
function renderTasks(){
 if(!hostsData||!decisionActivity)return;
 // Host counts change between summaries (a decision on another tab): redraw the status from them at once.
 if(lastSummary&&!renderingOverview&&!setupRequired)renderStatus(lastSummary);
 const rows=hostsData.hosts,c=hostCounts(rows),hero=$('hero');
 $('protection-count').textContent=countLine(c);
 const holds=[],profileRows=[],taskRows=[];
 if(c.open)holds.push([`${c.open} decision${c.open===1?'':'s'} open`,(c.waiting?'Blocking waits for you on ':'On ')+hostList(rows.filter(r=>openCount(r)),r=>`${r.host} (${openCount(r)})`),'Make decisions',()=>{$('host-search').value='';$('host-filter').value='decisions';tab('hosts');renderHosts();},c.waiting?'hold':'']);
 if(c.restart)holds.push([`Learning must restart on ${c.restart} host${c.restart===1?'':'s'}`,`${hostList(rows.filter(r=>hostState(r)==='restart'),r=>r.host)}: blocking waits until learning has started again`,c.restart===1?'Open host':'Open first host',()=>{const r=hostsData.hosts.find(r=>hostState(r)==='restart');if(r)reviewUI.open(r.host);},'hold']);
 if(hero.dataset.noHost==='true')holds.push(['No host is inspected yet','Add the WAF tag to a route in Zoraxy (HTTP Proxy); hosts appear with their first request','Open HTTP Proxy in Zoraxy',()=>zoraxyTab('httprp'),'hold']);
 // A withdrawn profile line stays until the admin removes it (Community Shield tab, one click).
 const withdrawn=rows.flatMap(r=>(r.withdrawn||[]).map(w=>({host:r.host,line:w.line})));
 if(withdrawn.length){const w=withdrawn[0];profileRows.push([withdrawn.length===1?`Withdrawn profile line on ${w.host}`:`${withdrawn.length} withdrawn profile lines`,withdrawn.length===1?w.line.reason:hostList(withdrawn,x=>`${x.line.service} on ${x.host}`),'Review',async()=>{document.querySelector('[data-tab="community"]').click();await communityUI.refresh(true);$('community-withdrawn').scrollIntoView({block:'start'});},undefined,withdrawn.map(x=>x.host+' '+x.line.path+' '+x.line.rules).join()]);}
 // A newer version of an applied profile is never applied on its own: only the admin can review and apply it.
 const updates=rows.flatMap(r=>(r.applied_profiles||[]).filter(p=>p.update_available).map(p=>({host:r.host,id:p.id,name:p.name,token:p.update_source==='community'?p.update_token:''})));
 if(updates.length){const u=updates[0];profileRows.push([updates.length===1?`Profile update for ${u.host}`:`${updates.length} profile updates`,updates.length===1?`${u.name}${u.token?' · community update':''}: review the changes and apply them`:hostList(updates,x=>`${x.name} on ${x.host}`),'Review update',async()=>{for(const [k,e] of profileReviews)if(e.target==='profile-page')profileReviews.delete(k);profilePageMode='update';await openProfile(u.host,u.id,'profile-page',u.token);tab('profile-page');},undefined,updates.map(x=>x.host+' '+x.id+' '+x.token).join()]);} // a new catalogue token redraws the button
 const profiles=rows.filter(r=>r.suggested_profiles?.length);
 if(profiles.length)profileRows.push([`App profiles ready for ${profiles.length} host${profiles.length===1?'':'s'}`,hostList(profiles,r=>r.host),'Review profiles',()=>{profilePageMode='suggestions';tab('profile-page');renderProfilePage();}]);
 const flagged=decisionActivity.possible;
 if(flagged){const from=flagged===decisionActivity.local?'from your network':'from your network or recurring across clients',line=`${flagged} flagged request${flagged===1?'':'s'} ${from}`;taskRows.push([`${flagged} flagged request${flagged===1?'':'s'}`,capital(from),'Show requests',async()=>{clearFilters();possibleOnly=true;resultFilter='blocked';$('group-similar').checked=true;$('events-scope').textContent=line+'.';tab('events');await refreshEvents(true);}]);}
 const reviews=inventory(config,decisionActivity), due=reviews.filter(r=>r.due).length, soon=reviews.filter(r=>r.soon&&!r.due).length;
 if(due||soon){
  const upcoming=soon?`${soon} ${soon===1?'expires':'expire'} within 30 days`:'',open=()=>{tab('exceptions');listUI.view(due?'due':'soon');};
  taskRows.push(due?[`${due} exception${due===1?'':'s'} past review date`,capital(joined(expiredRule(config),upcoming)),'Review exceptions',open]
   :[`${soon} exception${soon===1?'':'s'} ${soon===1?'expires':'expire'} within 30 days`,'Extend or remove them before they lapse','Review exceptions',open]);
 }
 // Rebuild only the container whose tasks changed: the live refresh must not take the keyboard focus away.
 for(const [id,list] of [['hold-tasks',holds],['profile-task',profileRows],['review-tasks',taskRows]]){
  const shownNow=JSON.stringify(list.map(([t,d,g,,k,key])=>[t,d,g,k,key]));if(tasksShown[id]===shownNow)continue;
  tasksShown[id]=shownNow;$(id).replaceChildren(...list.map(taskCard));
 }
 updateTodo();
}
// The To do box is coloured by whether the admin has to act: red for a system fault,
// amber for open tasks, green when nothing is to do. Plain information stays below it.
function updateTodo(){
 // Only hidden flags inside the box count: the Overview tab itself may be hidden while tasks change.
 const box=$('todo'),shown=n=>{const h=n.closest('[hidden]');return !h||!box.contains(h);};
 const cards=[...box.querySelectorAll('#todo-list .task')].filter(shown),n=cards.length;
 cards.forEach((card,i)=>{const no=card.querySelector('.task-no');if(no.textContent!==String(i+1))no.textContent=String(i+1);});
 // Until the hosts are loaded nothing is known: no colour, no tick and no "Nothing to do".
 box.dataset.state=!hostsData||!lastSummary?'loading':$('protection-card').dataset.problem==='true'?'fault':n?'todo':'clear';
 const count=$('todo-count');count.hidden=!n;count.textContent=`${n} task${n===1?'':'s'}`;
 const rows=hostsData?.hosts||[],c=hostCounts(rows),empty=$('todo-empty');empty.hidden=!!n||!hostsData||!lastSummary;
 empty.textContent=c.block&&c.block===rows.filter(r=>r.protected&&!r.disabled).length?'Nothing to do. All protected hosts are running normally.':'Nothing to do.';
 const hero=$('hero');
 if(hero.dataset.hostState==='ok')hero.classList.replace(n?'state-ok':'state-warn',n?'state-warn':'state-ok');
}
// Rows appear from several places (alerts, large requests, system faults): recount on every change.
new MutationObserver(updateTodo).observe($('todo-list'),{subtree:true,childList:true,attributes:true,attributeFilter:['hidden']});
$('limit-overview-warning').querySelector('.task-go').onclick=()=>tab('alerts');
$('system-task').querySelector('.task-go').onclick=()=>openSystemStatus();
function renderOverview(sum){lastSummary=sum;renderingOverview=true;try{renderOverviewNow(sum);}finally{renderingOverview=false;}}
function renderOverviewNow(sum) {
 qosUI.render(sum.stats);
 const dashboard=$('dashboard'),system=$('protection-card'),setupFault=setupRequired&&!$('system-config-error').hidden;
 dashboard.hidden=setupRequired;
 // A damaged config falls back to initial setup. Keep its fault visible without
 // showing tasks or counts from that fallback as if they were saved settings.
 if(setupFault&&system.parentNode===dashboard)dashboard.before(system);
 if(!setupFault&&system.parentNode!==dashboard)($('hero').parentNode===dashboard?$('hero'):$('info-heading')).after(system);
 if(setupRequired){communityUI.overview(false);if(setupFault){if(system.dataset.problem!=='true')system.open=true;system.dataset.problem='true';system.querySelector('summary').textContent='System status: needs attention ›';}return;}
 communityUI.overview();
 if(hostsData)renderStatus(sum); // without hosts (first fetch failed) the live refresh retries them below
 $('gap-task').hidden=!gapNeeded(config,strictLimits);if(!$('gap-task').hidden)updateLargeTask();renderTasks();
 const h = sum.history;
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
  if(['exceptions','learnhold','mode','blockstart','profiles'].includes(it.id))continue; // Shown in the host status, the decision queue or as a task.
  const li = document.createElement('li'); li.className = it.ok ? 'ok' : it.info ? 'info' : 'missing'; li.append(it.label);
  if (!it.ok && it.action) { const b = document.createElement('button'); b.type = 'button'; b.className = 'linkish'; b.textContent = it.action; b.addEventListener('click', () => { tab(it.tab); if (it.tab === 'learning' || it.tab === 'hosts') refreshHosts().then(() => { renderHosts(); renderLearning(); }).catch(e => notice(e.message, true)); }); li.append(' ', b); }
  if (!it.ok && it.hint) li.append(el('span', it.hint, 'hint'));
  list.append(li);
 }
 const status=$('protection-card'),faultIds=['engine','bodies','history','feed'],problem=!sum.health.Engine.ok||!$('system-config-error').hidden||sum.protection.items.some(it=>faultIds.includes(it.id)&&!it.ok);
 const notes=Number(!clientLeft.hidden)+sum.protection.items.filter(it=>!it.ok&&!faultIds.includes(it.id)&&!['exceptions','learnhold','mode','blockstart','profiles'].includes(it.id)).length;
 if(problem&&status.dataset.problem!=='true')status.open=true;
 status.dataset.problem=String(problem);status.querySelector('summary').textContent=problem?'System status: needs attention ›':notes?`System status: ${notes} note${notes===1?'':'s'} ›`:'System status: all OK ›';
 // A system fault is a task: one red card names it (or counts several) and opens System status.
 const faults=[...sum.protection.items.filter(it=>faultIds.includes(it.id)&&!it.ok).map(it=>[it.label,it.hint||(it.id==='engine'?sum.health.Engine.detail:'')||'Details in System status']),...($('system-config-error').hidden?[]:[['Saved data could not be loaded',$('system-config-error').textContent||'Details in System status']])],sysTask=$('system-task');
 sysTask.hidden=!faults.length;
 if(faults.length){sysTask.querySelector('.task-title').textContent=faults.length===1?faults[0][0]:`${faults.length} system problems`;sysTask.querySelector('.task-detail').textContent=faults.length===1?faults[0][1]:faults.map(f=>f[0]).join(' · ');}
 updateTodo();
 const series = [{name: 'blocked', color: '#3B6FF5'}, {name: 'not blocked', color: '#FBBF0F'}, {name: 'errors', color: '#E02424'}];
 const vals = c => [c.blocked, c.would_block, c.error]; // requests over a limit are no errors: they have their own number above
 // Every number opens the requests it counts (overviewEvents); the event list keeps only the newest ones.
 const ATTACK='blocked,would_block',BAR='blocked,would_block,error';
 // Windows from the server's own buckets (its time zone): today = the last day, 24 h = the 24 hour buckets.
 const end=(list,i)=>i+1<list.length?list[i+1].time:''; // the next bucket's start (exclusive); the running one stays open
 historyBuckets={hours:h.hours.map(p=>p.time),days:h.days.map(p=>p.time)};
 overviewLinks={today:{what:'Attacks today',action:ATTACK,period:'today',count:attacks(h.today)},blocked:{what:'Blocked in the last 24 hours',action:'blocked',period:'24h',count:h.h24.blocked},recorded:{what:'Not blocked in the last 24 hours (learning or report only)',action:'would_block',period:'24h',count:h.h24.would_block},partial:{what:'Not fully inspected in the last 24 hours',action:'error,partial',period:'24h',count:partial(h.h24)}};
 for(const [k,label] of [['today','Attacks today'],['blocked','Blocked in the last 24 hours'],['recorded','Not blocked in the last 24 hours'],['partial','Not fully inspected in the last 24 hours']])$('hm-'+k).setAttribute('aria-label',`${label}: ${$('hm-'+k).textContent}. Show the events`);
 bars($('chart-hours'), h.hours.map(p => ({label: new Date(p.time).toLocaleTimeString(LOCALE, HOUR), time: p.time, values: vals(p)})), series, {every: narrow() ? 6 : 4, label: 'Attacks per hour, last 24 hours', pick: p => showEvents({what: `Attacks and errors ${new Date(p.time).toLocaleString(LOCALE, FULL)} – ${new Date(Date.parse(p.time) + 36e5).toLocaleTimeString(LOCALE, HOUR)}`, action: BAR, period: 'custom', since: p.time, until: end(h.hours, h.hours.findIndex(x => x.time === p.time)), count: p.values.reduce((a, b) => a + b, 0)})});
 const count = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many}`;
 $('hours-sub').textContent = `Last 24 hours · ${count(h.h24.blocked + h.h24.would_block, 'attack', 'attacks')} · ${count(h.h24.allowed, 'clean request', 'clean requests')}`;
 bars($('chart-days'), h.days.map(p => ({label: new Date(p.time).toLocaleDateString(LOCALE, DAY), time: p.time, values: vals(p)})), series, {every: narrow() ? 7 : 5, label: 'Attacks per day, last 30 days', pick: p => showEvents({what: `Attacks and errors on ${new Date(p.time).toLocaleDateString(LOCALE, DATE)}`, action: BAR, period: 'custom', since: p.time, until: end(h.days, h.days.findIndex(x => x.time === p.time)), count: p.values.reduce((a, b) => a + b, 0)})});
 $('days-sub').textContent = h.since ? `Last 30 days · ${count(h.days.reduce((a, p) => a + p.blocked + p.would_block, 0), 'attack', 'attacks')}` : 'Last 30 days';
 // Rankings cover a named period (daily counts), never "the latest N events".
 const rk = sum.ranking, total = rk.attacks, none = `No attacks ${sum.period === 'today' ? 'today' : 'in this period'}`;
 document.querySelectorAll('[data-period]').forEach(b => b.classList.toggle('active', b.dataset.period === sum.period));
 // A report covers closed periods; for today it shows the last 7 days and says so.
 $('report-open').textContent = sum.period === 'today' ? 'Printable report (last 7 days)' : 'Printable report';
 const since = rk.since && Date.parse(rk.since) > Date.parse(rk.from) ? `on record since ${new Date(rk.since).toLocaleDateString(LOCALE, DATE)}` : '';
 $('period-sub').textContent = joined(PERIOD[sum.period], total ? `${fmt(total)} attack${total === 1 ? '' : 's'} from ${rk.more_ips ? 'more than ' : ''}${ips({ips: rk.distinct_ips})}` : '', since);
 const inPeriod = (what, f, r) => showEvents({...f, what: `${what} · ${PERIOD[sum.period]}`, action: ATTACK, attacks: true, period: sum.period, count: r.count}); // as the rankings count (no capacity events); the period runs until now
 const eventsLink = (title, go) => { const a = el('a', 'Events ›', 'linkish rank-action'); a.href = '#events'; a.title = title; a.addEventListener('click', e => { e.preventDefault(); go(); }); return a; };
 categoryChoices(rk.categories.map(c => c.key));
 donut($('chart-categories'), rk.categories.map(c => ({key: c.key, label: `${c.key} · ${ips(c)}`, value: c.count})), {label: 'Attack types', empty: none, pick: it => inPeriod(it.key, {category: it.key}, {count: it.value})});
 ranking($('top-hosts'), rk.hosts, {total, note: ips, empty: none, rest: 'attacks on other hosts', action: r => eventsLink('Show the attacks on this host', () => inPeriod(`Attacks on ${r.key}`, {host: r.key}, r))});
 ranking($('top-rules'), rk.rules, {total, empty: none, rest: 'attacks from other rules', action: r => /^\d+$/.test(r.key) ? eventsLink('Show the attacks this rule caught first', () => inPeriod(`Attacks caught by rule ${r.key}`, {rule: r.key}, r)) : el('span')});
 ranking($('top-ips'), rk.ips, {total, empty: none, rest: 'attacks from other IPs',
  note: r => joined(r.name, r.country, r.hosts.join(', '), r.categories.join(', '), seen(r.first, r.last)),
  action: r => {
   const show = eventsLink('Show the attacks from this IP', () => inPeriod(`Attacks from ${r.key}`, {ip: r.key}, r));
   const block = el('button', 'Copy IP for Access Control', 'linkish rank-action'); block.type = 'button'; block.title = 'Copies the IP and opens Zoraxy Access Control, where you add it to the blacklist';
   block.addEventListener('click', () => blockInZoraxy(r.key));
   const d = el('span'); d.append(show, block); return d;
  }});
 const st = sum.stats;
 donut($('chart-decisions'), [{label: 'allowed', value: st.Allowed, color: '#21ba45'}, {label: 'blocked', value: st.Blocked, color: '#3B6FF5'}, {label: 'not blocked', value: st.WouldBlock, color: '#FBBF0F'}, {label: 'errors', value: st.Errors, color: '#E02424'}, {label: 'over a limit', value: st.Oversize, color: '#8B5CF6'}], {label: 'Decisions since start'});
 $('decisions-sub').textContent = `Since the plugin started: ${fmt(st.Inspected)} inspected · ${fmt(st.Saturated)} waited for a free slot · ${fmt(st.Skipped)} skipped`;
}
function button(label, fn, disabled = false, cls = '') {const b=document.createElement('button');b.type='button';b.className='ui small button'+(cls?' '+cls:'');b.textContent=label;b.disabled=disabled;b.addEventListener('click',()=>Promise.resolve().then(fn).catch(e=>notice(e.message,true)));return b;}
// stable: rebuild only when the rows show something new (live refresh, stable.js).
function table(id,headers,rows,empty='No entries',stable=false) {
 const t=document.createElement('table');t.className='ui compact celled table labeled';const head=t.createTHead().insertRow();headers.forEach(h=>{const th=document.createElement('th');th.textContent=h;head.append(th);});const body=t.createTBody();
 rows.forEach(row=>{const tr=body.insertRow();row.forEach((value,i)=>{const td=tr.insertCell();if(headers[i])td.dataset.label=headers[i];if(value instanceof Node) td.append(value);else td.textContent=String(value??'');});});
 if (!rows.length){const td=body.insertRow().insertCell();td.colSpan=headers.length;td.textContent=empty;}if(stable)replaceStable($(id),[t],{swapHandlers:true});else $(id).replaceChildren(t);
}
function actions(...nodes) {const d=document.createElement('div');d.className='row-actions';d.append(...nodes);return d;}
function renderPolicies() {
 renderHosts(); renderLearning();
 listUI.render();
}
function ruleEditors(row){
  const links=(...nodes)=>{const box=el('div','','exception-editor-links');box.append(...nodes);return box;};
  if(row.address||row.method||row.profile){const open=async focus=>{if(!await fillHostForm(row.host,config.hosts[row.host]))return;if(row.profile)return openProfile(row.host,row.profile,'host-profile-review');$('host-advanced').open=true;if(row.address){limitUI.openDraft(row.items[0]);if(focus)$('budget-expiry').focus();}else $('host-methods').focus();};const edit=hostLink('Edit exception ›','#host-page',()=>open(false));return links(...(row.address?[hostLink('Change review date ›','#budget-expiry',()=>open(true))]:[]),edit);}
  const ex=row.items[0],g={ex,items:row.items,rules:row.items.map(x=>x.rule_id)},n=g.items.length;
  const what = ex.all_rules ? `field ${ex.argument}` : n === 1 ? `rule ${ex.rule_id}` : `${n} rules`;

  // One rule: edit everything. A group (profile line, several rules, a field): set its expiry as a whole.
  // A single rule that is due gets the short way to a new date as well.
  const group = ex.all_rules || n > 1, state = expiryState(g.items);
  const dateLabel=ex.no_expiry?'Set review date ›':'Change review date ›';
  const expiry=()=>capabilities.rule_exclusions?hostLink(dateLabel,'#expiry-editor',()=>openExpiry(g,n>1&&!ex.all_rules?`the exceptions for ${n} rules`:`the exception for ${what}`)):el('span','Review date cannot be changed with this engine.');
  const edits=capabilities.rule_exclusions?row.items.map(i=>hostLink(group?`Edit exception for rule ${i.rule_id} ›`:'Edit exception ›','#exception-editor',()=>draft(i,i.id))):[el('span','Exception cannot be changed with this engine.')];
  return links(expiry(),...edits);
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
// The counts follow the page: all hosts on the overview, one host on its page.
function renderExceptionPolicy(host = '') {
 const rows = inventory(config,decisionActivity||{}).filter(r=>!host||r.host===host), expired = rows.filter(r=>r.due).length, soon = rows.filter(r=>r.soon&&!r.due).length, keep = config.expired_exceptions === 'keep';
 const due = [expired ? `${expired} expired` : '', soon ? `${soon} ${soon === 1 ? 'expires' : 'expire'} within 30 days` : ''].filter(Boolean).join(', ');
 const out = $('exception-policy'), link=el('a','Change this behaviour in Settings ›');link.href='#expiry-policy-details';
 link.onclick=e=>{e.preventDefault();tab('settings');openSettings('expiry');$('expired-exceptions').focus();};
 out.replaceChildren(...(due ? [el('span', due+'.', expired && !keep ? 'due-text' : 'warn-text'), ' '] : []), `Past review date: ${expiredRule(config)}. `,link);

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
 const pick = val('expired-exceptions'), n = config && pick !== config.expired_exceptions ? config.exceptions.concat(config.path_budgets||[]).filter(e=>Date.parse(e.expires_at)<=Date.now()).length : 0;
 const note = $('expired-exceptions-note'); note.classList.toggle('warn-text', !!n); note.classList.toggle('muted', !n);
 note.textContent = pick === 'keep'
  ? (n ? `Saving lets ${n} expired exception${n === 1 ? '' : 's'} apply again at once. Later ones keep applying past their expiry date and are marked for review.`
   : 'Nothing changes on the date itself. The Overview, and the alerts while they are on, remind you until you extend the exception, let it never expire, or remove it.')
  : (n ? `Saving stops ${n} expired exception${n === 1 ? '' : 's'} from applying at once: on a blocking host, requests ${n === 1 ? 'it' : 'they'} covered are blocked. Check the Exceptions tab first. Later ones stop on their expiry date; the Overview warns beforehand, and so do the alerts while they are on.`
   : 'From that date its rule checks again: on a blocking host, requests the exception covered are blocked. The Overview warns beforehand, and so do the alerts while they are on.');
}
$('expired-exceptions').addEventListener('change', renderExpiredNote);
$('save-expiry-policy').onclick=async()=>{const v=val('expired-exceptions'),rev=config.revision;if(v===config.expired_exceptions)return;try{if(v==='keep'&&!await ask($('expired-exceptions-note').textContent,'Keep applying'))return;await saveDecision(rev,c=>{c.expired_exceptions=v;},'Expiry rule saved.',$('expiry-policy-details'));}catch(e){notice(e.message,true);}};
async function load() {const state=await api('api/state');config=state.config;capabilities=state.capabilities;setupRequired=state.setup_required;renderSetup();fillAll();renderModeImpact();renderHealth(state);await refreshHosts();renderOverview(await api(summaryURL()));renderPolicies();await refreshChanges();await refreshEvents();$('notice').hidden=true;if(state.load_error||state.learning_error)notice(state.load_error||state.learning_error,true);}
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
function aliasRoute(host){return host&&!config.hosts[host]&&hostsData?.hosts.find(r=>r.host===host)?.route||'';}
function confirmCopy(host,route=aliasRoute(host)){return !route||ask(`Copy settings for ${host}?\n${host} gets its own copy of the settings of ${route}. Later changes to ${route} no longer apply to ${host}.`,'Save own copy');}
async function save(mutate, message, strictRevision = false, writingHost = '', result = {}) {
 // A second action while the page still refreshes after a save waits for it instead of being lost.
 for(const end=Date.now()+30000;busy;){if(Date.now()>end)throw new Error('A save is already running.');await new Promise(r=>setTimeout(r,50));}
 busy=true;
 document.querySelectorAll('button[type="submit"]').forEach(b=>b.disabled=true);
 const base=clone(), mine=clone();let undo=null;
 const put=async c=>{const retention=JSON.stringify(config.events)!==JSON.stringify(c.events),revision=c.revision;config=await api('api/config',{method:'PUT',body:JSON.stringify(c)},r=>{result.restorable=r.headers.get('X-WAF-Undo-Available')==='true';});const saved=result.revision=config.revision;
  if(!result.cardReceipt&&result.restorable&&saved===revision+1)undo={label:'Undo',fn:async()=>{await api('api/changes/revert',{method:'POST',body:JSON.stringify({revision,undo_revision:saved})});closeHostEditor();await load();notice('Settings restored.');}};
  return retention;};
 try {
  const route=aliasRoute(writingHost);
  if(route){if(!await confirmCopy(writingHost,route))return false;const {profiles,dismissed_profiles,...settings}=mine.hosts[route]||{};mine.hosts[writingHost]={mode:'inherit',...settings};strictRevision=true;}
  await mutate(mine);let retention;try{retention=await put(mine);}catch(e){if(strictRevision||e.status!==409||!/configuration changed/.test(e.message))throw e;await refreshConfig();const r=rebase(base,mine,config);if(r.conflict){await refreshHosts().catch(()=>{});throw new Error(`Not saved: ${r.conflict} was changed meanwhile (an automatic switch or another tab). Your input is still here; saving again applies it over that change.`);}retention=await put(r.config);}
  result.onSaved?.(); // the server holds the change now, before the page refresh below
  limitUI.renderList(); // address rows carry the new revision before anyone can click them again
  const done=(result.restorable?(message||`Saved (revision ${config.revision}).`):'Saved. Undo is not available because the change history could not be written.')+(retention?' Event storage changes apply after a plugin restart.':'');
  try{const state=await api('api/state');capabilities=state.capabilities;setupRequired=state.setup_required;renderSetup();setCapabilities(val('engine'));await refreshHosts();renderPolicies();renderHealth(state);renderModeImpact();renderOverview(await api(summaryURL()));await refreshChanges();}
  catch(e){notice(done+' The page could not refresh: reload it to see the current state.',true,undo);return false;}
  if(!result.cardReceipt)notice(done,false,undo);else{actionCtx=null;$('host-review').querySelector('.inline-notice')?.remove();}limitUI.renderList();limitUI.renderEstimates();return true;}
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
   const bad = Array.from(form.elements).find(n=>n.matches(':invalid:not(fieldset)')); for (let d = bad && bad.closest('details'); d; d = d.parentElement.closest('details')) d.open = true;
   form.reportValidity(); return;
  }
  Promise.resolve().then(fn).catch(err => notice(err.message, true));
 };
 form.addEventListener('click', e => { const b = e.target.closest('button[type="submit"]'); if (!b || !form.contains(b)) return; e.preventDefault(); if (!b.disabled) run(b); });
 form.addEventListener('keydown', e => { const t = e.target; if (e.key !== 'Enter' || e.isComposing || !(t instanceof HTMLInputElement) || ['checkbox', 'radio', 'button', 'submit', 'reset', 'file'].includes(t.type)) return; e.preventDefault(); const b = form.querySelector('button[type="submit"]'); if (b && !b.disabled) run(b); });
 form.addEventListener('submit', e => e.preventDefault());
}
// confirm() returns false at once in that sandbox (no allow-modals): ask in the page instead.
function ask(text, ok = 'Confirm', danger = false, single = false) {
 return new Promise(resolve => {
  const d = $('ask'), yes = $('ask-ok'), no = $('ask-cancel'), ctx = actionCtx;
  const [first,...lines]=text.split('\n'),question=first.indexOf('? '),title=question<0?first:first.slice(0,question+1),body=$('ask-text');if(question>=0)lines.unshift(first.slice(question+2),'');body.replaceChildren(el('h3',title));body.firstChild.id='ask-title';
  for(const group of lines.join('\n').trim().split(/\n\s*\n/).filter(Boolean)){const items=group.split('\n');if(items.length===1&&!group.startsWith('• ')){body.append(el('p',group));continue;}const ul=el('ul');for(const line of items)ul.append(el('li',line.replace(/^• /,'')));body.append(ul);}
  no.hidden=single;yes.textContent = ok; yes.className = 'ui button ' + (danger ? 'red' : 'primary');
  const done = v => { yes.onclick = no.onclick = d.oncancel = null; if (d.open) d.close(); actionCtx = ctx; resolve(v); };
  yes.onclick = () => done(true); no.onclick = () => done(false); d.oncancel = e => { e.preventDefault(); done(false); };
  d.showModal(); (single?yes:no).focus();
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
 learn: 'Each host learns for the learning period, then blocks on its own once its open decisions are made. New hosts learn first, too.',
 report: 'Hosts with the default mode record attacks but never block.',
 block: 'Hosts with the default mode block attacks right away (403), new hosts too, without learning.'};
const RANK = {off: 0, report: 1, learn: 2, block: 3};
function defaultReach() {
 if (!hostsData) throw Error('Wait for the host list before changing default protection.');
 const count = hostsData.hosts.filter(({host,route})=>{
  const mode = (config.hosts[host] || config.hosts[route])?.mode;
  return !mode || mode === 'inherit';
 }).length;
 return `Applies to ${count} ${count===1?'host':'hosts'} without their own setting, and to new hosts.`;
}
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
 if(f==='path_budgets'){
  const entries=v=>new Map((!v||v==='[]'?[]:JSON.parse('['+v+']')).map(p=>[p.id,p]));
  try{const a=entries(from),b=entries(to),lines=[];for(const id of new Set([...a.keys(),...b.keys()])){const old=a.get(id),next=b.get(id);if(JSON.stringify(old)===JSON.stringify(next))continue;const p=next||old,effects=[];
   for(const [key,name] of [['upload_oversize','large uploads'],['structured_oversize','large form and app data']])if(p[key])effects.push(name+(p[key]==='prefix'?' let through':' rejected'));
   if(p.body_max_fields||p.url_max_fields)effects.push(`field limit ${p.body_max_fields||p.url_max_fields}`);if(p.url_field_overflow)effects.push(`extra URL fields: ${p.url_field_overflow==='block'?'reject':'check the first fields'}`);if(p.field_overflow)effects.push(`extra form and app fields: ${p.field_overflow==='block_notify'?'reject and report':'check first fields, report'}`);
   lines.push(`Address setting ${!old?'added':!next?'removed':'changed'} on ${p.host}: ${p.method} ${p.path.replaceAll('{id}','<any ID>')}${effects.length?' — '+effects.join(', '):''}`);
  }return lines.join('\n');}catch{return 'Address settings changed.';}
 }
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
 if (f === 'alerts.false_blocks') return to === 'true' ? 'False-block alerts turned on' : 'False-block alerts turned off';
 if (f.startsWith('alerts.')) return 'Alert thresholds changed';
 if (f.startsWith('exceptions')) return 'Exceptions changed';
 if ((m = /^hosts\.(.+)\.([^.]+)$/.exec(f))) {
  const key=m[2],id=Object.keys(hostFields).find(k=>hostFields[k]===key),caption=document.querySelector(`label[for="${id}"]`),label=key==='methods'?'Extra methods':caption?.dataset.caption||caption?.textContent||key;
  const show=v=>{if(unset(v)||v==='inherit')return 'Default';if(key==='mode')return modeName(v);if(key==='methods')return String(v).replace(/[\[\]"]/g,'').replaceAll(',',' ')||'Default';if(key==='max_body_kb')return v+' KiB';if(key==='body_timeout_ms')return v+' ms';if(key==='profiles'||key==='dismissed_profiles')return 'recorded';if(key.endsWith('_oversize')&&String(v).replaceAll('"','')==='legacy')return config.reject_oversize?'Reject (old setting)':'Let through, check start (old)';return $(id)?.querySelector('option[value="'+CSS.escape(v)+'"]')?.textContent||v;};return `${m[1]}: ${label} ${show(from)} → ${show(to)}`;
 }
 return `${f}: ${unset(from) ? 'not set' : from} → ${unset(to) ? 'not set' : to}`.slice(0, 120);
}
async function refreshChanges() {
 const list = await api('api/changes');
 const last = list.reduce((a, b) => !a || b.revision > a.revision ? b : a, null);
 settingsStatus('history', last ? `Last change ${new Date(last.time).toLocaleString(LOCALE, FULL)}` : 'No changes saved yet');
 if (!list.length) { $('changes').textContent = 'No changes saved yet.'; return; }
 const rows = list.map(e => {
  const changes = document.createElement('ul'); changes.className = 'changes';
  if (e.note) changes.append(el('li', e.note, 'note'));
  for (const c of e.changes || []) for(const t of describe(c).split('\n')){if(!t||[...changes.children].some(li=>li.textContent===t))continue;changes.append(el('li',t));}
  if (!changes.children.length) changes.append(el('li', 'no visible change', 'muted'));
  const act = e.revision === config.revision ? 'current' : button('Restore', async () => {
   // Restoring undoes every revision after this one: list those changes.
   const undo = []; for (const x of list) if (x.revision > e.revision) for (const c of x.changes || []) { const t = describe(c); if (t && !undo.includes(t)) undo.push(t); }
   const lines = undo.slice(0, 10).map(t => '• ' + t).join('\n') + (undo.length > 10 ? `\n• and ${undo.length - 10} more` : '');
   if (!await ask(`Go back to revision ${e.revision}? This undoes the later changes:\n${lines || '• no visible change'}\n\nUnsaved edits on this page are lost. The current state stays in the history.`, 'Restore')) return;
   await api('api/changes/revert', {method: 'POST', body: JSON.stringify({revision: e.revision})}); await load();
   notice(`Settings from revision ${e.revision} restored (now revision ${config.revision}).`, false, null, $('settings-title'));
  });
  return [new Date(e.time).toLocaleString(LOCALE, FULL), String(e.revision), changes, act];
 });
 table('changes', ['When', 'Revision', 'Change', ''], rows);
}

function stricterChanges(old,c){
 const reasons=[];
 for(const [key,name,reject] of [['structured_oversize','large form and app data','reject'],['upload_oversize','large uploads','reject'],['field_overflow','extra form and app fields','block_notify'],['url_field_overflow','extra URL fields','block']]){
  if(c[key]!==old[key]&&(c[key]===reject||c[key]==='legacy'&&c.reject_oversize))reasons.push(`Reject ${name} (${key})`);
 }
 if(!old.reject_oversize&&c.reject_oversize&&[c,...Object.values(c.hosts||{})].some(h=>h.upload_oversize==='legacy'||h.structured_oversize==='legacy'))reasons.push('Reject large requests (reject_oversize)');
 if(c.max_body_kb<old.max_body_kb)reasons.push('Lower the check limit (max_body_kb)');
 if(c.max_fields<old.max_fields)reasons.push('Lower the field limit (max_fields)');
 if(c.mode==='block'&&old.mode!==c.mode)reasons.push('Block attacks (mode)');
 return reasons;
}
async function reloadConflict(){if(await ask('Settings changed in another tab or by learning. Reload the page, then save again.','Reload',false,true))location.reload();return false;}
let largeSnapshot;
function overviewImpact(){
 if(!largeSnapshot||largeSnapshot.rev!==config.revision||Date.now()-largeSnapshot.at>30000){
  const snap={rev:config.revision,at:Date.now(),data:limitImpact(api,strictDraft(config,strictLimits))};largeSnapshot=snap;
  snap.data.catch(()=>{if(largeSnapshot===snap)largeSnapshot=null;});
 }
 return largeSnapshot.data;
}
async function updateLargeTask(){
 const rev=config.revision,detail=$('gap-detail'),size=gapNeeded(config,{upload_oversize:strictLimits.upload_oversize,structured_oversize:strictLimits.structured_oversize});
 $('gap-title').textContent=size?'Large requests pass partly unchecked':'Extra fields pass partly unchecked';if(!detail.textContent)detail.textContent='Counting the addresses';
 try{const data=await overviewImpact();if(config.revision!==rev||data.revision!==rev)return;const n=data.addresses.length;detail.textContent=`${n} ${n===1?'address':'addresses'} affected`;}catch{if(config.revision===rev)detail.textContent='Address count unavailable';}
}
async function openGap(draft,anchor){
 const before=config,visit=tabVisit,settings=anchor===$('settings-form'),page=$('large-requests');
 page.dataset.parent=settings?'settings':'overview';
 const back=()=>{page.removeAttribute('aria-busy');tab(settings?'settings':'overview');};
 try {await reviewGap({before,draft,defaults:strictLimits,api,el,button,dataPromise:settings?null:overviewImpact(),show:()=>{if(tabVisit!==visit)return null;largeParent=settings?'settings':'overview';tab('large-requests');return page;},cancel:back,commit:async next=>{await saveDecision(before.revision,c=>Object.assign(c,next),'Oversized requests are now blocked',anchor,back);if(settings){dirty=false;fillSettings();fillFailure();}}});}
 catch(e){if(e.status===409&&e.message.startsWith('Settings changed'))return reloadConflict();throw e;}
}
$('close-gap').addEventListener('click',e=>{e.preventDefault();openGap(clone(),$('todo')).catch(e=>notice(e.message,true,null,$('todo')));});
let reviewingSettings=false;
onForm('settings-form',async()=>{
 if(reviewingSettings)return;
 const c=clone();c.engine=val('engine');c.mode=val('mode');c.fail_closed=val('fail-closed')==='closed';if(rootEdit!==null||removedFailures.size)c.invert_failure_hosts=failureDraft(c.invert_failure_hosts);c.max_body_kb=num('max-body');c.body_timeout_ms=num('body-timeout');c.max_concurrent=num('max-concurrent');c.reject_oversize=$('reject-oversize').checked;
 if(c.engine==='coraza') { c.coraza={paranoia_level:num('paranoia'),anomaly_threshold:num('threshold')};c.max_fields=num('max-fields');c.field_overflow=val('field-overflow');c.url_field_overflow=val('url-field-overflow');c.structured_oversize=val('structured-oversize');c.upload_oversize=val('upload-oversize'); }
 if(c.engine==='crowdsec') c.crowdsec={url:val('appsec-url'),api_key:val('appsec-key'),timeout_ms:num('appsec-timeout')};
 c.events={ring_size:num('ring-size'),max_file_kb:num('max-file'),max_files:num('max-files')};c.learning={...c.learning,days:num('learn-days')};c.gc_target=Number((document.querySelector('input[name="gc-target"]:checked')||{value:config.gc_target}).value);
 const lower=RANK[c.mode]<RANK[config.mode];
 const reasons=stricterChanges(config,c);
 const gap=c.engine==='coraza'&&reasons.some(r=>!r.endsWith('(mode)'));
 if(lower && gap)throw Error('Save stricter inspection limits separately from lowering default protection.');
 if(lower && !await ask(`Lower default protection to ${MODE_LABEL[c.mode]}?\n${defaultReach()}\n${MODE_IMPACT[c.mode]}`,'Lower protection',true))return;
 if(gap){const submit=$('settings-form').querySelector('button[type="submit"]');reviewingSettings=submit.disabled=true;try{await openGap(c,$('settings-form'));return;}finally{reviewingSettings=submit.disabled=false;}}
 if(config.revision!==c.revision)return reloadConflict();
 const saved=await save(next=>Object.assign(next,c),undefined,lower||!!reasons.length);if(saved){$('appsec-key').value='';dirty=false;fillFailure();renderExpiredNote();}
});
$('reload').addEventListener('click',async()=>{if(dirty&&!await ask('Discard your unsaved changes in Settings?','Discard'))return;fillSettings();fillFailure();renderModeImpact();markSettingsClean();});
function renderFailureLabel() { $('failure-hosts-label').textContent = (val('fail-closed') === 'closed' ? 'Let the request through instead for these hosts' : 'Reject instead for these hosts')+' (invert_failure_hosts)'; }
// The list names the exceptions to the default; flipping the default would
// silently flip every listed host, so the list is cleared on request only.
$('fail-closed').addEventListener('change', async () => {
 const list=failureDraft(config.invert_failure_hosts),listed=list.length;
 if (listed && !await ask(`The ${listed} host${listed === 1 ? '' : 's'} in the list would then do the opposite of now. Clear the list?`, 'Clear list')) {
  $('fail-closed').value = $('fail-closed').value === 'closed' ? 'open' : 'closed'; return;
 }
 if(listed){list.filter(h=>h!=='/').forEach(h=>removedFailures.add(h));rootEdit=false;}failureChoices();
 renderFailureLabel();
});

// ---- host editor ----
const HOST_IMPACT = {inherit: () => `Follows the default mode (${MODE_LABEL[config.mode] || config.mode}).`, off: h => `Requests to ${h} are not inspected.`, learn: h => `${h} learns first and blocks on its own once its open decisions are made.`, report: h => `${h} records attacks but never blocks.`, block: h => `${h} blocks attacks right away. A rule can also block a normal request by mistake; it then shows up under Events.`};
function parentSettings(h){return config.hosts[aliasRoute(h)]||{};}
function defaultMode(h){const m=parentSettings(h).mode;return m&&m!=='inherit'?m:config.mode;}
function renderHostImpact() { const h = val('host-key').trim() || 'This host'; $('host-impact').textContent = val('host-mode')==='inherit'?`Follows the default mode (${MODE_LABEL[defaultMode(h)]}).`:(HOST_IMPACT[val('host-mode')] || (() => ''))(h); renderFieldsImpact(); }
function renderFieldsImpact() {
 if (!config) return; const ready = !!(config.alerts?.enabled && config.alerts?.sinks?.length);
 $('fields-impact').textContent = fieldImpact(num('max-fields') || DEFAULT_FIELD_LIMIT, val('field-overflow'), val('mode'), ready);
 const h=val('host-key'),parent=parentSettings(h),mode=val('host-mode')==='inherit'?defaultMode(h):val('host-mode');
 $('host-fields-impact').textContent = fieldImpact(num('host-max-fields') || parent.max_fields || config.max_fields || DEFAULT_FIELD_LIMIT, val('host-field-overflow') || parent.field_overflow || config.field_overflow || 'prefix_notify', mode, ready);
}
for (const id of ['max-fields','field-overflow','host-max-fields','host-field-overflow','mode']) $(id).addEventListener('input', renderFieldsImpact);
$('host-mode').addEventListener('input', renderHostImpact); $('host-key').addEventListener('input', renderHostImpact);
for(const [id,key] of Object.entries({'max-concurrent':'max_concurrent',paranoia:'coraza.paranoia_level',threshold:'coraza.anomaly_threshold','appsec-url':'crowdsec.url','appsec-key':'crowdsec.api_key','appsec-timeout':'crowdsec.timeout_ms','ring-size':'events.ring_size','max-file':'events.max_file_kb','max-files':'events.max_files'}))document.querySelector(`label[for="${id}"]`).append(` (${key})`);
function hostActions(){
 const host=val('host-key'),r=hostsData?.hosts.find(h=>h.host===host),own=$('host-key').readOnly;
 const n=openCount(r);
 $('host-status').hidden=!r;if(r)$('host-status').textContent=hostStatus(r);
 $('host-decisions').hidden=!r; $('host-decisions').textContent=`Decisions (${n} open) ›`;

 $('host-exceptions').hidden=!own;$('host-add-exception').hidden=!own||!capabilities.rule_exclusions;
 if(own)$('host-exceptions').textContent=`Exceptions for this host (${inventory(config,decisionActivity||{}).filter(x=>x.host===host).length}) ›`;
 updateHostSave();
}
function updateHostSave(){const advanced=$('host-advanced').open,b=$('host-form').querySelector('[type=submit]'),changed=Object.keys(changedHostValues(hostValues())).length>0;b.hidden=!advanced&&!changed;b.textContent=advanced?'Save host':'Save';}
// Advanced host controls belong to the same host save, never to the independent address form.
for(const n of document.querySelectorAll('#host-advanced input[id^=host-],#host-advanced select[id^=host-]'))n.setAttribute('form','host-form');
$('host-advanced').addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.isComposing&&e.target instanceof HTMLInputElement&&e.target.form===$('host-form')){e.preventDefault();$('host-form').querySelector('[type=submit]').click();}});
$('host-editor').addEventListener('input',updateHostSave);$('host-advanced').addEventListener('toggle',updateHostSave);
async function leaveHostPage(){
 if($('host-page').hidden||$('host-editor').hidden)return true;
 if(!Object.keys(changedHostValues(hostValues())).length&&!limitUI.hasDraft?.())return true;
 if(!await ask('Discard the changes on the open host page?','Discard changes',true))return false;
 closeHostEditor();return true;
}
$('host-decisions').onclick=async e=>{e.preventDefault();if(await leaveHostPage())openFindings(val('host-key'),true);};
$('host-exceptions').onclick=async e=>{e.preventDefault();if(await leaveHostPage()){tab('exceptions');listUI.view('',val('host-key'));}};
// The list under the editor shows only this host's exceptions, like "Exceptions for this host".
$('host-add-exception').onclick=async e=>{e.preventDefault();const host=val('host-key').trim().toLowerCase();if(await leaveHostPage()){draft({host});listUI.view('',host);}};
function closeHostEditor() { $('host-advanced').open=false; $('host-editor').hidden = true; $('host-add').hidden = !!hostsData?.routes.loaded; $('host-key').readOnly = false; if(!$('host-page').hidden)tab('hosts'); }
$('host-cancel').onclick=async e=>{e.preventDefault();if((Object.keys(changedHostValues(hostValues())).length||limitUI.hasDraft?.())&&!await ask('Discard the changes on the open host page?','Discard changes',true))return;closeHostEditor();};
$('host-add').addEventListener('click', () => fillHostForm('', null));
let hostBaseline = {};
function hostValues() {
 return {failure:val('host-failure')==='invert'?'invert':'',mode:val('host-mode'),max_body_kb:num('host-body'),body_timeout_ms:num('host-timeout'),paranoia_level:num('host-pl'),max_fields:num('host-max-fields'),field_overflow:val('host-field-overflow'),url_field_overflow:val('host-url-field-overflow'),structured_oversize:val('host-structured-oversize'),upload_oversize:val('host-upload-oversize'),methods:formMethods()};
}
function changedHostValues(values) {return Object.fromEntries(Object.entries(values).filter(([k,v])=>JSON.stringify(v)!==JSON.stringify(hostBaseline[k])));}
onForm('host-form',async()=>{const key=val('host-key').trim().toLowerCase(), h=hostValues(), changes=changedHostValues(h);
 if(!Object.keys(changes).length){notice('No settings changed.');return;}
 return save(c=>{
  const {failure,...fields}=changes;
  if(failure!==undefined){c.invert_failure_hosts=c.invert_failure_hosts.filter(x=>x!==key);if(failure==='invert')c.invert_failure_hosts.push(key);}
  if(Object.keys(fields).length){const next={mode:'inherit',...c.hosts[key],...fields};if(Object.entries(next).some(([k,v])=>k==='mode'?v&&v!=='inherit':Array.isArray(v)?v.length:!!v))c.hosts[key]=next;else delete c.hosts[key];}
 },aliasRoute(key)?`Saved settings for ${key}.`:`Saved ${key}: ${h.mode==='inherit'?'default mode':MODE_LABEL[h.mode]}, ${methodsLabel(h.methods)}.`,false,Object.keys(changes).some(k=>k!=='failure')?key:'',{onSaved:()=>{hostBaseline={...hostBaseline,...h};}}).then(async fresh=>{if(!fresh)return;await refreshHostFields(key);$('host-form-title').textContent=key;$('host-key').readOnly=true;fillProfileSelect();});});
$('host-methods').addEventListener('change',()=>{$('host-methods-custom-field').hidden=val('host-methods')!=='custom';});
// ---- exception editor ----
let draftFinding = null, draftRules = [], draftFrom = ''; // finding {host, key}; rules when several flag the request; tab the draft came from
function draft(ex, id = '', rules = [], evidence = '', finding = null) {
 const from = document.querySelector('.tab:not([hidden])')?.id || '';
 closeExpiry(); exceptionID = id; draftFinding = finding; draftRules = rules.length >= 2 ? rules : []; draftFrom = from === 'exceptions' ? '' : from; tab('exceptions');
 $('exception-editor').hidden = false; $('exception-add').hidden = true;
 $('exception-community').replaceChildren(...(id?[communityUI.badge([id])]:[]));
 $('exception-cancel').textContent = finding ? 'Cancel, back to the decision' : draftFrom === 'events' ? 'Cancel, back to the events' : 'Cancel';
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
  if (kept.length) groups.push(`still checked: ${kept.join(', ')}${draftFinding ? ' (the decision stays open)' : ''}`);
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
 const savedScope=config.exceptions.find(e=>e.id===exceptionID);
 if(savedScope?.exact_host)out.textContent+=' This exception applies only to the named host.';
 else if (!savedScope?.source) out.textContent += ' Manual scope also matches the Zoraxy route ID and its aliases; profile exceptions stay exact-host.';
}
$('exception-form').addEventListener('input', renderExceptionScope); $('exception-form').addEventListener('change', renderExceptionScope);
function closeExceptionEditor() { exceptionID = ''; draftFinding = null; draftRules = []; draftFrom = ''; $('exception-form').reset(); $('exception-editor').hidden = true; $('exception-add').hidden = !capabilities.rule_exclusions; }
// Cancel goes back to where the draft was opened (a finding, the events).
$('exception-cancel').addEventListener('click', () => {
 const f = draftFinding, from = draftFrom; closeExceptionEditor();
 if (f) { findingsHost = f.host; tab('learning'); renderLearning(); } else if (from === 'events') tab('events');
});
$('exception-add').addEventListener('click',e=>{e.preventDefault();draft({});});
$('manual-exception').addEventListener('click',()=>draft({}));

const newID = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
onForm('exception-form',async()=>{
 const previous=config.exceptions.find(e=>e.id===exceptionID);const now=new Date();
 if(!$('exception-never').checked&&isNaN(new Date(val('exception-expiry'))))throw new Error('Choose an expiry date, or tick "Never expires".');
 const base={...(previous?.exact_host ? {exact_host:true,path_syntax:2} : {}),...(previous?.protocol ? {protocol:previous.protocol} : {}),...(previous?.source ? {source:previous.source} : {}),host:val('exception-host').trim(),method:val('exception-method'),path:val('exception-path'),reason:val('exception-reason'),created_at:previous?.created_at||now.toISOString(),...($('exception-never').checked?{no_expiry:true}:{expires_at:new Date(val('exception-expiry')).toISOString()})};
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
 closeExceptionEditor(); if (!finding) listUI.reveal(base.host);
 // Saved, but the page could not reload: say so where it stays visible, and claim nothing about the finding.
 if (!fresh) { notice(`${done} The page could not refresh: reload it to see the current state${finding ? ' of the decision' : ''}.`, true, null, document.querySelector('#exceptions > h2')); return; }
 const sharing = await communityUI.saved(list.map(e => e.id));
 const viewSharing = {label:'View', fn:async () => { tab('community'); await communityUI.refresh(); }};
 if (!finding) { notice(done + ' ' + sharing, false, viewSharing, document.querySelector('#exceptions > h2')); return; }
 // State of the finding as the plugin reports it now, not as the tick boxes suggest.
 const f = ((hostsData.hosts.find(r => r.host === finding.host) || {findings: []}).findings).find(x => x.key === finding.key);
 const still = f ? [...new Set(f.rules.filter((x, i) => !f.rule_resolved[i]).map(x => x.id))] : [];
 findingsHost = finding.host; tab('learning'); renderLearning(); // the filter stays as the admin set it
 notice((!f || f.status === 'resolved' || !still.length ? `${done} The decision on ${finding.host} is complete.` : `${done} The decision stays open: ${still.join(', ')} still flag${still.length === 1 ? 's' : ''} it.`) + ' ' + sharing, false, viewSharing, $('learn-intro'));
});
// Overview → Events: the requests a number counts (result, attack type, first
// rule, host, IP, period). The counts go back further than the stored events.
let overviewLinks={};
// The filters are set in the visible controls (host, period, result chips,
// Filters panel), so the admin sees and changes them like his own.
let overviewScope=null;
function showEvents(f){
 clearFilters();
 if(f.host)selectOption('filter-host',f.host);
 if(f.ip)$('filter-ip').value=f.ip;
 if(f.rule){$('filter-rule').value=f.rule;ruleFirst=true;}
 if(f.category)selectOption('filter-category',f.category);
 setPeriod(f.period||'',f.since,f.until);
 resultFilter=f.action||'';
 overviewScope={inputs:filterValues(),scanners:$('hide-scanners').checked,what:f.what,count:f.count,action:resultFilter,attacks:!!f.attacks};
 tab('events');refreshEvents(true).catch(e=>notice(e.message,true));
}
// The overview number's scope holds while every filter is as the link set it.
const overviewHolds=()=>overviewScope&&overviewScope.inputs===filterValues()&&overviewScope.action===resultFilter&&overviewScope.scanners===$('hide-scanners').checked;
function selectOption(id,value){const s=$(id);if(![...s.options].some(o=>o.value===value))s.add(new Option(value,value));s.value=value;}
// Period: a preset, or from/until (custom). Presets follow the server's own
// hour and day buckets, as the overview counts them.
let historyBuckets={hours:[],days:[]};
const PERIODS={'':'All stored events','1h':'Last hour','24h':'Last 24 hours',today:'Today','7d':'Last 7 days','30d':'Last 30 days',custom:'Custom period'};
const localInput=t=>{const d=new Date(t);return isNaN(d)?'':new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,16);};
// A link's exact bounds stay as given (also across a clock change), each
// field on its own; typing in From or Until replaces that bound by the typed minute.
let periodExact=null;
function setPeriod(p,since,until){$('filter-period').value=p in PERIODS?p:'';periodExact=null;if(p==='custom'){$('filter-since').value=since?localInput(since):'';$('filter-until').value=until?localInput(until):'';periodExact={since:[val('filter-since'),since||''],before:[val('filter-until'),until||'']};}$('period-custom').hidden=val('filter-period')!=='custom';}
// Presets follow the server's hour and day buckets (its time zone), as the
// overview counts; when the hour or day has moved on since they were read,
// the next buckets follow on from the last one.
function periodBounds(p=val('filter-period')){
 const now=Date.now(),{hours,days}=historyBuckets;
 const serverDay=back=>{if(!days.length)return '';const last=Date.parse(days.at(-1)),k=Math.max(0,Math.floor((now-last)/864e5)),i=days.length-1-back+k;return i>=0&&i<days.length?days[i]:new Date(last+(k-back)*864e5).toISOString();};
 const midnight=back=>{const d=new Date(now);d.setHours(0,0,0,0);d.setDate(d.getDate()-back);return d.toISOString();};
 const day=back=>serverDay(back)||midnight(back);
 if(p==='1h')return {since:new Date(now-36e5).toISOString()};
 if(p==='24h'){if(hours.length){const last=Date.parse(hours.at(-1)),k=Math.max(0,Math.floor((now-last)/36e5));return {since:k<hours.length?hours[k]:new Date(last+(k-hours.length+1)*36e5).toISOString()};}const h=new Date(now);h.setMinutes(0,0,0);return {since:new Date(+h-23*36e5).toISOString()};} // the 24 hour buckets
 if(p==='today')return {since:day(0)};
 if(p==='7d')return {since:day(6)};
 if(p==='30d')return {since:day(29)};
 if(p==='custom'){
  const at=v=>{const d=v?new Date(v):null;return d&&!isNaN(d)?d.toISOString():'';};
  const bound=(id,k)=>periodExact&&periodExact[k][0]===val(id)?periodExact[k][1]:at(val(id));
  return {since:bound('filter-since','since'),before:bound('filter-until','before')}; // “until 10:00” ends before 10:00
 }
 return {};
}

for(const k of ['today','blocked','recorded','partial'])$('hm-'+k).addEventListener('click',e=>{e.preventDefault();if(overviewLinks[k])showEvents(overviewLinks[k]);});
// Apply a changed filter immediately; polls retain the applied query.
let appliedQuery = 'limit=200&action=blocked', resultFilter = 'blocked', findingFilter = null;
function query() {const q=new URLSearchParams({limit:'200'});if(resultFilter)q.set('action',resultFilter);for(const [id,key] of Object.entries({'filter-host':'host','filter-rule':ruleFirst?'first_rule':'rule_id','filter-ip':'client_ip','filter-text':'text','filter-category':'category'}))if(val(id))q.set(key,val(id).trim());const id=eventIDInput();if(id)q.set('id',id);const b=periodBounds();if(b.since)q.set('since',b.since);if(b.before)q.set('before',b.before);if($('hide-scanners').checked&&!findingFilter?.id&&!findingFilter?.window)q.set('hide_scanners','1');if(overviewScope?.attacks&&overviewHolds())q.set('attacks','1');if(findingFilter?.id){q.set('id',findingFilter.id);return q.toString();}if(findingFilter){if(findingFilter.stored_count>0){q.set('limit',String(Math.min(10000,findingFilter.stored_count)));q.set('since',findingFilter.first_seen);q.set('until',findingFilter.last_seen);}else if(findingFilter.window){if(findingFilter.first_seen)q.set('since',findingFilter.first_seen);if(findingFilter.last_seen)q.set('until',findingFilter.last_seen);}if(findingFilter.method)q.set('method',findingFilter.method);if(findingFilter.path)q.set('path_pattern',findingFilter.path);if(findingFilter.attacks)q.set('attacks','1');if(findingFilter.category)q.set('category',findingFilter.category);if(findingFilter.first_rule)q.set('first_rule',findingFilter.first_rule);if(findingFilter.limit_kind)q.set('limit_kind',findingFilter.limit_kind);else if(findingFilter.rules?.length||!findingFilter.window)q.set('rule_ids',(findingFilter.rules||[]).join(','));}return q.toString();}
// The Rule field: from a ranking link it holds the first detection rule (as
// the ranking counts); typed by hand it finds the rule anywhere in a request.
let ruleFirst=false;
function clearFilters() { ruleFirst=false; possibleOnly=false; resultFilter = ''; findingFilter = null; overviewScope = null; for (const id of FILTER_INPUTS) $(id).value = ''; $('hide-scanners').checked = false; $('period-custom').hidden = true; $('events-scope').textContent = ''; scopeFor = ''; }
const FILTER_INPUTS=['filter-host','filter-period','filter-since','filter-until','filter-ip','filter-rule','filter-category','filter-text','filter-id'];
// Event ID: the full ID or the 8 characters the list shows; anything else is not sent.
function eventIDInput(){const v=val('filter-id').trim().toLowerCase();return /^[0-9a-f]{8,64}$/.test(v)?v:'';}
async function suggestions(ev,card,technical) {
 const revision=config.revision;
 const kind=addressKind(ev),n=ev.field_budget?.n;
 const address=kind?{kind,host:ev.host,method:ev.method,path:ev.path,n:kind==='fields'?n:0}:null;
 if(kind==='fields'&&(!n||ev.field_budget.observed_max_incomplete||ev.field_budget.byte_limit||n<Math.max(ev.body_fields||0,ev.url_fields||0)))throw Error('The recorded request needs more fields than can be checked safely. Ask the sender to split it.');
 const all=await api(`api/events/${encodeURIComponent(ev.id)}/suggestions`),rows=(all||[]).filter(r=>kind!=='fields'||!FIELD_LIMIT_RULES.includes(r.rule_id));
 const evidence=!address&&rows.length?await api('api/hosts'):null;
 const legitimate=!!evidence&&!ev.unconfirmed&&rows.every(r=>{const f=resolveFinding(evidence.hosts,r);return !!f?.app_context&&!f.dismissed&&f.status!=='dismissed'&&assessFinding(findingInput({...f,local:f.verified_local||0},r.host),ruleFacts).primary==='exception';});
 if(!card.isConnected)return;
 const anchor=$('events').querySelector('h2'),review=address&&addressReview(config,address);
 if(kind==='fields'&&review.row&&!review.replace)address.n=Math.max(n,review.row.body_max_fields||0,review.row.url_max_fields||0);
 if(rows.some(r=>FIELD_LIMIT_RULES.includes(r.rule_id)||r.rule_id===911100&&['TRACE','CONNECT'].includes(r.method)))throw Error('This request needs a separate address or protocol decision. No exception was saved.');
 return allowRequest({card,technical,ev,rows,address,review,revision,legitimate,api,el,button,expiryPolicy:config.expired_exceptions,commit:async(parts,a)=>{
  const count=parts.length+Number(!!a),message=`Saved ${count===1?'one exception':count+' exceptions'} for ${ev.method} ${a?.host||parts[0].host}${a?.path||parts[0].path}.`;
  await saveDecision(revision,c=>{const now=new Date();if(a)addAddressPart(c,a,a.kind,a.n,now);for(const p of parts)c.exceptions.push({...p,id:newID(),created_at:now.toISOString(),expires_at:new Date(+now+365*DAY_MS).toISOString(),reason:'Reviewed request on '+ev.method+' '+ev.path.slice(0,400)});},message,anchor);
  if(openDetailID===ev.id)toggleDetail(ev);
 }});
}
async function saveDecision(revision,mutate,message,anchor,beforeNotice){
 if(config.revision!==revision)throw Error('Settings changed. Reopen this decision before saving.');
 const result={},fresh=await save(mutate,message,true,'',result),saved=result.revision;beforeNotice?.();
 if(!result.restorable||saved!==revision+1){notice('Saved. Undo is not available because the change history could not be written.',false,null,anchor);return;}
 notice(message+(fresh?'':' Reload to refresh this page.'),false,{label:'Undo',fn:async()=>{await api('api/changes/revert',{method:'POST',body:JSON.stringify({revision,undo_revision:saved})});await load();notice('Decision undone.',false,null,anchor);}},anchor);
}
function ago(iso) { const s = Math.max(0, (Date.now() - new Date(iso)) / 1000); const t = document.createElement('time'); t.dateTime = iso; t.title = new Date(iso).toLocaleString(LOCALE, FULL); t.textContent = s < 60 ? `${Math.round(s)} s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : new Date(iso).toLocaleString(LOCALE, FULL); return t; }
function hostCell(ev) { const d = document.createElement('div'); d.append(ev.host || ev.route_id || '–'); if (ev.route_id && ev.route_id !== ev.host) { const s = document.createElement('span'); s.className = 'muted'; s.textContent = ev.route_id === '/' ? ' · default site' : ' · route ' + ev.route_id; d.append(s); } return d; }
// The plugin never edits Zoraxy's blacklist itself: it copies the IP and opens Access Control.
async function blockInZoraxy(ip) {
 const copied = await copyText(ip);
 if (await ask(`${copied ? `${ip} is copied. ` : ''}Open Zoraxy's Access Control and add ${ip} to the blacklist there?`, 'Open Access Control')) zoraxyTab('access');
}
function ipCell(ip,name) {
 const d = document.createElement('div'); d.className = 'ip-cell'; d.append(ip || '–'); if (!ip) return d; if (name) d.append(' (' + name + ')');
 const only = el('button', 'filter', 'linkish'); only.type = 'button'; only.title = 'Show only this IP'; only.addEventListener('click', () => { $('filter-ip').value = ip; refreshEvents(true).catch(e => notice(e.message, true)); });
 const whoURL = 'https://www.whois.com/whois/' + encodeURIComponent(ip), who = document.createElement('a'); who.href = whoURL; who.target = '_blank'; who.rel = 'noopener'; who.textContent = 'whois'; who.addEventListener('click', e => { e.preventDefault(); openOutside(whoURL); });
 const block = el('button', 'Copy IP for Access Control', 'linkish'); block.type = 'button'; block.title = 'Copies the IP and opens Zoraxy Access Control, where you add it to the blacklist';
 block.addEventListener('click', () => blockInZoraxy(ip));
 d.append(' ', only, ' ', who, ' ', block); return d;
}
// "SQL injection in field comment" first, method, path and rule below; never a value.
function requestCell(ev) {
 const req = `${ev.method} ${ev.path}`;
 const where = ev.category === 'Method not allowed' && ev.where === 'method' ? '' : ev.where;
 if(ev.count)return stack(el('div',familyName(ev.category)+(where?' in '+where.replace(/^Field /,'field '):'')),muted(`${req} · ${requests(ev.count)} · ${sourceLabel(ev)}`));
 if (!ev.rule) return stack(req, (ev.matches || []).length ? muted(ev.category) : null);
 return stack(el('div', where ? `${ev.category} in ${where}` : ev.category), muted(`${req} · rule ${ev.rule}`));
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
let openDetailID = '', techOpen = false, budgetOpen = false;
function toggleDetail(ev) { openDetailID = openDetailID === ev.id ? '' : ev.id; techOpen = budgetOpen = false; renderEvents(); }
function insertDetailRow(previous,changed=false) {
 if (!openDetailID) return;
 const i = eventRows.findIndex(e => e.id === openDetailID); if (i < 0) { openDetailID = ''; return; }
 const ev = eventRows[i], tr = $('event-list').querySelector('tbody').rows[i];
 if(previous&&!changed){tr.after(previous);return;}
 const row = document.createElement('tr'); row.className = 'detail-row';row.dataset.revision=config.revision; const td = row.insertCell(); td.colSpan = tr.cells.length;
 const ul = el('ul', '', 'changes'); for (const m of ev.matches || []) ul.append(el('li', `${m.rule_id} ${m.message || ''}${(m.targets || []).length ? ' · in ' + m.targets.join(', ') : ''}`));
 if (!ul.children.length && !notChecked(ev)) ul.append(el('li', 'No rule details (engine without rule names).', 'muted'));
 const tech = el('details','','decision-disclosure'); tech.open = techOpen; tech.addEventListener('toggle', () => { techOpen = tech.open; }); tech.append(el('summary', 'Technical details')); const pre = el('pre', JSON.stringify(ev, null, 2)); tech.append(pre);
 // CRS reports the score only when it reaches the blocking threshold.
 const score = ev.anomaly_score ? `Anomaly score ${ev.anomaly_score}` : (ev.matches || []).length ? 'Below the blocking score' : 'No rule matched';
 const card=el('article','','event-card');card.id='event-card';
 if (!notChecked(ev)) tech.append(el('div', `${score} · inspected in ${Number(ev.duration_ms || 0).toFixed(1)} ms${ev.coverage === 'partial' ? ' · ' + partialText(ev) : ''}`, 'muted'), ul);
 tech.append(ipCell(ev.client_ip,ev.client_name));
 if(addressKind(ev)==='fields'&&ev.field_budget){const budget=el('details');budget.open=budgetOpen;budget.ontoggle=()=>{if(budget.isConnected)budgetOpen=budget.open;};budget.append(el('summary','Field limit for this address'),fieldBudgetUI(occurrenceBudget(ev)));td.append(budget);}
 const back=pageBack(hostLink('','#event-list',()=>{toggleDetail(ev);$('event-list').querySelectorAll('tbody tr:not(.detail-row) .event-link')[i]?.focus();}),'Events');
 const content=el('div');content.append(tech);card.append(back,eventIDLine(ev),content);td.prepend(card);tr.after(row);
 if(changed)content.prepend(el('p','The request or its settings changed. Reopen this request before allowing it.'));
 else if(capabilities.rule_exclusions&&(addressKind(ev)||ev.matches?.length))suggestions(ev,content,tech).catch(e=>content.prepend(el('p',e.message)));
 else content.prepend(el('p',ev.matches?.length?'Exceptions are not available with the selected engine.':'No rule was recorded — nothing to except'));
}
function addressKind(ev){const k=ev.inspection_limit||ev.partial||(ev.action==='oversize'?'body':'');return k==='fields'&&ev.content_class==='structured'?'fields':k==='body'&&['structured','upload'].includes(ev.content_class)?ev.content_class:'';}
function eventLink(ev){const a=el('a','Request details ›','event-link');a.href='#event-card';a.setAttribute('aria-expanded',String(openDetailID===ev.id));return a;}
// Active filters of the Filters panel (and a combined result) as tags; a
// click removes one. The count on the Filters button says how many there are.
const RESULT_WORD={blocked:'Blocked',would_block:'Not blocked',too_large:'Too large',error:'Errors',partial:'Passed partly inspected',oversize:'Body too large',allowed:'Allowed'};
function filterTag(text,remove){const b=el('button','','filter-tag');b.type='button';b.append(el('span',text),el('span','×','filter-tag-x'));b.setAttribute('aria-label',`Remove filter ${text}`);b.title='Remove this filter';b.onclick=e=>{const had=document.activeElement===e.currentTarget;remove();if(had)$('filters-toggle').focus({preventScroll:true});};return b;}
function renderFilterTags(aq,acts){
 const again=()=>refreshEvents(true).catch(e=>notice(e.message,true)),tags=[],clear=id=>()=>{$(id).value='';if(id==='filter-rule')ruleFirst=false;again();};
 if(acts.some(a=>!['blocked','too_large','would_block'].includes(a)))tags.push(filterTag('Result: '+acts.map(a=>RESULT_WORD[a]||a).join(' + '),()=>{resultFilter='';refreshEvents(true).catch(e=>notice(e.message,true));}));
 if(val('filter-ip'))tags.push(filterTag('Client IP: '+val('filter-ip').trim(),clear('filter-ip')));
 if(val('filter-rule'))tags.push(filterTag('Rule '+val('filter-rule')+(ruleFirst?' (first match)':''),clear('filter-rule')));
 if(val('filter-category'))tags.push(filterTag('Attack type: '+val('filter-category'),clear('filter-category')));
 if(val('filter-text'))tags.push(filterTag('Text: '+val('filter-text').trim(),clear('filter-text')));
 if(val('filter-id'))tags.push(filterTag(eventIDInput()?'Event '+eventIDInput():'Event ID needs 8 or more of 0-9 a-f',clear('filter-id')));
 if($('hide-scanners').checked)tags.push(filterTag('Scanners hidden',()=>{$('hide-scanners').checked=false;filterGeneration++;again();}));
 const n=tags.length-(tags[0]?.textContent.startsWith('Result:')?1:0);
 $('filters-count').hidden=!n;$('filters-count').textContent=String(n);$('filters-toggle').classList.toggle('has-filters',!!n);
 if(tags.length>1)tags.push(Object.assign(el('button','Clear all','linkish filter-clear-all'),{type:'button',onclick:()=>{clearFilters();again();}}));
 replaceStable($('filter-tags'),tags,{swapHandlers:true});
 // The period the list covers, and the time span of what it lists.
 const p=val('filter-period'),since=aq.get('since'),until=aq.get('until'),before=aq.get('before'),SHORT={day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'};
 const at=t=>{const d=new Date(t);return d.toDateString()===new Date().toDateString()?d.toLocaleTimeString(LOCALE,HOUR):d.toLocaleString(LOCALE,SHORT);};
 const name=p?PERIODS[p]:since||until||before?(findingFilter?'Period of this selection':'Selected period'):PERIODS[''];
 const range=since||until||before?` (${since?at(since):'…'} – ${before?at(before):until?at(until):'now'})`:'';
 const times=eventRows.map(e=>Date.parse(e.time)).filter(Number.isFinite),n2=eventRows.length;
 const listed=!n2?'no events listed':`${n2>=200?'newest 200 events':fmt(n2)+' event'+(n2===1?'':'s')} listed${times.length?`, ${at(Math.min(...times))===at(Math.max(...times))?at(Math.min(...times)):at(Math.min(...times))+' – '+at(Math.max(...times))}`:''}`;
 // Beside an overview number's line (which counts the list) the period alone.
 $('events-period').textContent=`Period: ${name}${range}${$('events-scope').textContent?'':' · '+listed}`;
}
// Attack types to filter by: those the rankings and the listed events know.
const knownCategories=new Set();
function categoryChoices(list){for(const c of list)if(c)knownCategories.add(c);const s=$('filter-category'),cur=s.value,all=[...knownCategories].sort();if(cur&&!all.includes(cur))all.push(cur);if([...s.options].slice(1).map(o=>o.value).join('\n')===all.join('\n'))return;s.replaceChildren(new Option('All types',''),...all.map(c=>new Option(c,c)));s.value=cur;}
// The event's ID (to quote, search, or link it) with copy actions.
function eventIDLine(ev){if(!ev.id)return el('span');const p=el('p','','event-id-line');const copy=(label,text,done)=>{const b=el('button',label,'linkish');b.type='button';b.onclick=async()=>{b.textContent=await copyText(text)?done:'Copy failed';setTimeout(()=>{if(b.isConnected)b.textContent=label;},2000);};return b;};p.append('Event ID ',el('code',ev.id.slice(0,8),'event-id'),el('span',ev.id.slice(8),'event-id-rest'),' · ',copy('Copy ID',ev.id,'ID copied'),' · ',copy('Copy link',(alertLink.base||pageBase())+'#open-event='+ev.id,'Link copied'));return p;}
function whenCell(ev){const t=ago(ev.time);if(ev.count>1||!ev.id)return t;const id=el('code',ev.id.slice(0,8),'event-id');id.title='Event ID (find it under Filters → Event ID)';const a=el('div'),b=el('div');a.append(t);b.append(id);return stack(a,b);}
function clientCell(ev){if(!ev.client_ip)return '–';return ev.client_name?stack(ev.client_ip,el('div',ev.client_name,'muted client-name')):ev.client_ip;}
function renderEvents(previous,changed=false) {
 const focus=previous?.contains(document.activeElement)?document.activeElement:null;
 const aq = new URLSearchParams(appliedQuery);
 // A combined result (blocked and not blocked) presses each of its chips.
 const acts = (aq.get('action') || '').split(',').filter(Boolean);
 document.querySelectorAll('#chips [data-chip]').forEach(x => { const active = x.dataset.chip ? acts.length > 0 && acts.includes(x.dataset.chip) : !acts.length; x.classList.toggle('active', active); x.setAttribute('aria-pressed', String(active)); });
 renderFilterTags(aq, acts);
 table('event-list', ['When', 'Host', 'Client', 'Request', 'Result', ''], eventRows.map(ev => [whenCell(ev), hostCell(ev), clientCell(ev), requestCell(ev),resultCell(ev),eventLink(ev)]), findingFilter?.id && appliedQuery === scopeFor ? 'This request is no longer stored: the WAF keeps only the newest events.' : findingFilter?.window && appliedQuery === scopeFor ? 'These requests are no longer stored: the WAF keeps only the newest events.' : findingFilter && appliedQuery === scopeFor ? `No stored events for this decision: last seen ${new Date(findingFilter.last_seen).toLocaleString(LOCALE, FULL)}${oldestKept && Date.parse(findingFilter.last_seen) < Date.parse(oldestKept) ? ', before the oldest kept event' : ''}.` : 'No events match the filters.');
 $('event-list').querySelectorAll('tbody tr').forEach((row,i)=>{if(eventRows[i])row.onclick=e=>{e.preventDefault();toggleDetail(eventRows[i]);const target=$('event-card')||$('event-list').querySelectorAll('.event-link')[i];target.tabIndex=target.matches('article')?-1:0;target.focus();};});
 insertDetailRow(previous,changed);if(focus?.isConnected)focus.focus({preventScroll:true});
}
// The live refresh redraws only when something changed, so an open detail,
// the scroll position and the keyboard focus stay.
let eventsSeen = '', scopeFor = '', oldestKept = null, filterGeneration=0;
let appliedPeriod = '';
async function refreshEvents(apply = false) {
 const generation=apply?++filterGeneration:filterGeneration;
 // Every apply (inputs, chips, check boxes) reads all current controls, so a
 // later click never drops an earlier change that is still on its way.
 const dropScope = apply && findingFilter && findingFilter.inputs !== filterValues();
 const savedFinding = findingFilter;
 if (dropScope) findingFilter = null;
 let nextQuery;
 try { nextQuery = apply ? query() : appliedQuery; } finally { findingFilter = savedFinding; }
 // A relative period (last hour, today …) moves on with the live updates.
 if (!apply && appliedPeriod && appliedPeriod !== 'custom' && !findingFilter) { const q = new URLSearchParams(appliedQuery), b = periodBounds(appliedPeriod); if (b.since && q.get('since') !== b.since) { q.set('since', b.since); nextQuery = appliedQuery = q.toString(); } }
 const q=new URLSearchParams(nextQuery),grouped=$('group-similar').checked&&[...q.keys()].every(k=>['limit','action','host','hide_scanners'].includes(k))&&(dropScope||!findingFilter);
 if(possibleOnly&&grouped)q.set('possible','1');else if(possibleOnly){possibleOnly=false;$('events-scope').textContent='';}
 const rows = await api((grouped?'api/event-groups?':'api/events?') + q);
 const retention=savedFinding&&!dropScope&&!rows.length?(await api('api/events-retention')).oldest_kept:null;
 if(generation!==filterGeneration||!apply&&nextQuery!==appliedQuery)return;
 if (dropScope) dropFindingScope();
 if (apply) {
  appliedQuery = nextQuery; appliedPeriod = findingFilter ? '' : val('filter-period');
  // Commit scope and rows together, only after the new request succeeds.
  if ($('events-scope').textContent && (!scopeFor || findingFilter)) scopeFor = appliedQuery;
  else if (appliedQuery !== scopeFor && !findingFilter) { $('events-scope').textContent = ''; scopeFor = ''; }
 }
 oldestKept = retention;
 // A number from the overview: both numbers side by side (the overview
 // counts longer back than events are kept). Any change of the filters ends it.
 if(overviewScope&&(apply||$('events-scope').textContent)){if(overviewHolds()&&!findingFilter){const n=rows.length;$('events-scope').textContent=`${overviewScope.what}: ${fmt(overviewScope.count)} in the overview · ${n>=200?'the newest 200':fmt(n)} stored event${n===1?'':'s'} listed. The WAF keeps only the newest events.`;scopeFor=appliedQuery;}else{overviewScope=null;if(!findingFilter){$('events-scope').textContent='';scopeFor='';}}}
 const seen = appliedQuery + JSON.stringify(rows) + oldestKept;
 $('export').hidden=possibleOnly;
 // Grouped list: the export holds the groups shown, not the newest single events.
 $('export').href = 'api/export?' + appliedQuery + (grouped ? '&grouped=1' : '');
 $('export').textContent = grouped ? 'Export groups (JSONL)' : 'Export JSONL';
 const previous=openDetailID&&$('event-list').querySelector('.detail-row')||null;
 const revised=previous&&Number(previous.dataset.revision)!==config.revision;
 if (!apply && seen === eventsSeen&&!revised) return;
 // A host name that arrives later redraws the row, not an open request card (its selection stays).
 const facts=e=>JSON.stringify(e&&{...e,client_name:undefined});
 const changed=previous&&(revised||facts(eventRows.find(e=>e.id===openDetailID))!==facts(rows.find(e=>e.id===openDetailID)));
 eventsSeen = seen; eventRows = rows; categoryChoices(rows.filter(r=>r.action==='blocked'||r.action==='would_block').map(r=>r.category)); renderEvents(previous,changed);
}
onForm('selftest-form', async () => {
 const target = $('selftest-result'); target.textContent = 'Checking the host.';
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
function filterValues() { return JSON.stringify(FILTER_INPUTS.map(val)); }
function dropFindingScope() { findingFilter = null; $('events-scope').textContent = ''; scopeFor = ''; }
for(const id of ['group-similar','hide-scanners'])$(id).addEventListener('change',()=>refreshEvents(true).catch(e=>notice(e.message,true)));
$('filter-form').addEventListener('change',e=>{if(e.target.id==='filter-period'){$('period-custom').hidden=val('filter-period')!=='custom';}if(FILTER_INPUTS.includes(e.target.id))refreshEvents(true).catch(e=>notice(e.message,true));});
$('filter-rule').addEventListener('input',()=>{ruleFirst=false;});
$('filters-toggle').addEventListener('click',()=>{const p=$('more-filters');p.hidden=!p.hidden;$('filters-toggle').setAttribute('aria-expanded',String(!p.hidden));});
$('filter-form').addEventListener('submit',e=>e.preventDefault());
$('filter-form').addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.matches('input:not([type=checkbox])')){e.preventDefault();e.target.blur();}});
$('export').addEventListener('click', e => { e.preventDefault(); const href=$('export').getAttribute('href'); openOutside(href, /[?&]grouped=1/.test(href) ? 'waf-event-groups.jsonl' : 'waf-events.jsonl'); });
$('filter-clear').addEventListener('click', () => { $('hide-scanners').checked=false;clearFilters(); refreshEvents(true).catch(e => notice(e.message, true)); });
document.querySelectorAll('#chips [data-chip]').forEach(b => b.addEventListener('click', () => { if(possibleOnly){possibleOnly=false;$('events-scope').textContent='';}resultFilter = b.dataset.chip; refreshEvents(true).catch(e => notice(e.message, true)); }));
// Live refresh every 3 s: health and events; overview, hosts and findings
// every third time. Views redraw only when their data changed.
let refreshing = false, ticks = 0, overviewSeen = '', hostsSeen = '', liveFailed = false;
setInterval(async () => {
 if (refreshing || busy || !config) return;
 refreshing = true; ticks++;
 try {
  const live=await api('api/state');renderHealth(live);
  // The host can graduate between cards. Re-read its revision before the next preview,
  // without resetting forms or claiming the host blocks from a client-side timer.
  if(!$('host-review').hidden&&!busy&&config.revision!==live.config.revision){config=live.config;capabilities=live.capabilities;await refreshHosts();}
  if (!$('overview').hidden && ticks % 3 === 0) { const sum = await api(summaryURL()), seen = JSON.stringify(sum); if (seen !== overviewSeen) { overviewSeen = seen; renderOverview(sum); } }
  if ((!$('hosts').hidden || !$('host-page').hidden || !$('learning').hidden || !$('host-review').hidden || !$('overview').hidden) && ticks % 3 === 0) {
   await refreshHosts(); const seen = JSON.stringify(hostsData);
   if (seen !== hostsSeen) { hostsSeen = seen; if (!$('learning').hidden) renderLearning(); if (!$('hosts').hidden) renderHosts();if(!$('host-page').hidden)hostActions(); } // unchanged: open details and focus stay
  }
  if (!$('events').hidden && $('live').checked) await refreshEvents(); // the checkbox pauses the event list only
  if (liveFailed) { liveFailed = false; $('notice').hidden = true; }
 } catch (e) { liveFailed = true; $('notice').hidden = false; $('notice').className = 'ui negative message'; $('notice').textContent = 'Live refresh failed: ' + e.message; }
 finally { refreshing = false; }
}, 3000);

// ---- activation, hosts, learning ----
function renderSetup() {
 $('setup').hidden = !setupRequired; $('dashboard').hidden = setupRequired;
 if (config) $('setup-text').textContent = `Each host learns for ${config.learning.days} days from its first request. During learning, requests are checked but not blocked.`;
}
async function activate(mode) {
 const days = config.learning.days;
 if (mode === 'learn' && !(days >= 1 && days <= 90)) throw new Error('Learning period must be 1–90 days.');
 if (mode === 'block' && !await ask('Block every request the rules flag from now on, without learning? Mistakes of the rules then block real users.', 'Block now', true)) return;
 await api('api/activate', {method: 'POST', body: JSON.stringify({mode, days, accept_risk: mode === 'block' && $('setup-risk').checked})});
 await load();
 notice(mode === 'learn' ? `Learning started: each host learns ${days} days from its first request.` : 'Blocking is on for every host.');
}
onForm('setup-form', () => activate('learn'));
$('setup-risk').addEventListener('change', () => { $('setup-block').disabled = !$('setup-risk').checked; });
$('setup-block').addEventListener('click', () => activate('block').catch(e => notice(e.message, true)));
async function refreshHosts() { [hostsData, profileCatalogue,ruleFacts,decisionActivity] = await Promise.all([api('api/hosts'), api('api/profiles'),ruleFacts ? Promise.resolve(ruleFacts) : api('api/rule-facts').catch(()=>null),api('api/decision-activity')]); fillProfileSelect();renderTasks();reviewUI.render(); }
const same = (a, b) => a.length === b.length && a.every(x => b.includes(x));
function methodsLabel(m) { if (!m || !m.length) return 'Website'; if (hostsData && same(m, hostsData.app_methods)) return 'App / API'; return 'Website + ' + m.join(', '); }
function formMethods() {
 const v = val('host-methods'); if (v === 'website') return []; if (v === 'app') return [...hostsData.app_methods];
 return [...new Set(val('host-methods-custom').toUpperCase().split(/[\s,]+/).filter(Boolean))];
}
const hostFields={'host-mode':'mode','host-body':'max_body_kb','host-timeout':'body_timeout_ms','host-max-fields':'max_fields','host-pl':'paranoia_level','host-field-overflow':'field_overflow','host-url-field-overflow':'url_field_overflow','host-upload-oversize':'upload_oversize','host-structured-oversize':'structured_oversize'};
function hostInheritance(host){
 const record=hostsData.hosts.find(r=>r.host===host),route=record?.route,parent=!config.hosts[host]&&config.hosts[route];$('host-defaults').textContent=parent?`Defaults: settings of ${route} (this host is an alias)`:'Defaults: global settings';$('unknown-route').hidden=!host||!!(record?.in_zoraxy||route);
 for(const [id,key] of Object.entries(hostFields)){
  const n=$(id),v=(parent?.[key]!=='inherit'&&parent?.[key])||config[key]||(key==='paranoia_level'?config.coraza.paranoia_level:'');
  const shown=key==='mode'?MODE_LABEL[v]:key==='max_body_kb'?`${v} KiB`:v==='legacy'?(config.reject_oversize?'Reject':'Let through, check start'):n.tagName==='SELECT'?(Array.from(n.options).find(o=>o.value===v)?.text.replace(' (recommended)','')||v):v;
  const label=`Default: ${shown}${key==='body_timeout_ms'?' ms':''}`;
  if(n.tagName==='SELECT')n.options[0].text=label;else n.placeholder=label;
  let reset=$(id+'-reset');if(!reset){reset=button('Reset',()=>{n.value=key==='mode'?'inherit':'';n.dispatchEvent(new Event('input',{bubbles:true}));});reset.id=id+'-reset';(key==='mode'?$('host-impact'):n).after(reset);n.addEventListener('input',()=>reset.hidden=!n.value||n.value==='inherit');}if(key==='mode')reset.textContent=`Use default (${shown})`;reset.hidden=!n.value||n.value==='inherit';
 }
 const failure=$('host-failure'),routeInvert=route&&config.invert_failure_hosts.includes(route),closed=!!config.fail_closed!==!!routeInvert;
 failure.replaceChildren(new Option(`Default: ${closed?'Reject':'Let through'}`,''),new Option('Let through',closed?'invert':'same'),new Option('Reject',closed?'same':'invert'));failure.disabled=!!routeInvert;failure.value=!routeInvert&&config.invert_failure_hosts.includes(host)?'invert':'';
}
async function refreshHostFields(host){
 if(val('host-key')!==host||$('host-editor').hidden)return;
 const o=config.hosts[host]||{};
 for(const [id,k] of Object.entries(hostFields))$(id).value=o[k]||(k==='mode'?'inherit':'');
 limitUI.fillHost(o);syncHostEditor(host);hostInheritance(host);hostBaseline=hostValues();hostActions();renderHostImpact();limitUI.keepAddressRevision();await limitUI.loadHost(host,true);
}
async function fillHostForm(host, o) {
 if(!$('host-editor').hidden && (Object.keys(changedHostValues(hostValues())).length || limitUI.hasDraft?.()) && !await ask('Discard the changes on the open host page?','Discard changes',true)){tab('host-page');return false;}
 $('host-advanced').open=false;const route=hostsData.hosts.find(r=>r.host===host)?.route;if(route)expandedRoutes.add(route);
 o = o || {mode: 'inherit'}; const m = config.hosts[host]?.methods || parentSettings(host).methods || [];
 $('host-max-fields').value = o.max_fields || ''; $('host-max-fields').placeholder = `global: ${config.max_fields || DEFAULT_FIELD_LIMIT}`; $('host-field-overflow').value = o.field_overflow || '';
 $('host-key').value = host; $('host-key').readOnly = !!host; $('host-mode').value = o.mode || 'inherit'; $('host-body').value = o.max_body_kb || ''; $('host-timeout').value = o.body_timeout_ms || ''; $('host-pl').value = o.paranoia_level || '';
 // Empty = the global value, shown as the placeholder.
 $('host-body').placeholder = `global: ${config.max_body_kb}`; $('host-timeout').placeholder = `global: ${config.body_timeout_ms}`; $('host-pl').placeholder = `global: ${config.coraza?.paranoia_level || 1}`;
 $('host-methods').value = !m.length ? 'website' : same(m, hostsData.app_methods) ? 'app' : 'custom'; $('host-methods-custom').value = m.join(' '); $('host-methods-custom-field').hidden = val('host-methods') !== 'custom';
 $('host-profile-review').replaceChildren();fillProfileSelect();
 $('host-form-title').textContent=host||'Add host';
 document.querySelectorAll('#host-form .inline-notice').forEach(n => n.remove());
 tab('host-page'); $('host-editor').hidden = false; limitUI.fillHost(o); hostInheritance(host); hostBaseline=hostValues();hostActions(); renderHostImpact();
 renderHosts();(host ? $('host-form-title') : $('host-key')).focus(); await limitUI.loadHost(host);return true;
}
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function stack(...lines) { const d = document.createElement('div'); for (const l of lines) if (l) d.append(l instanceof Node ? l : el('div', l)); return d; }
const MODE_LABEL = {off: 'Off', learn: 'Learn, then block', report: 'Report only', block: 'Block'};
const muted = t => el('div', t, 'muted');
const when = iso => new Date(iso).toLocaleString(LOCALE, {weekday: 'short', ...FULL});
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
 const open = +bar.dataset.open, cond = open ? ` if the ${open} open decision${open === 1 ? ' is' : 's are'} made` : '';
 let t;
 if (bar.classList.contains('learning')) t = now < u ? `blocks ${when(bar.dataset.until)} · in ${left(u - now)}${cond}` : `period over, blocks at the next check${cond}`;
 else if (bar.classList.contains('held')) t = `period over since ${when(bar.dataset.until)} · blocks once the ${open} open decision${open === 1 ? ' is' : 's are'} made`;
 else t = 'blocks at the next check (within a minute)';
 label.textContent = t; bar.setAttribute('aria-valuetext', `${pct}% of the learning period · ${t}`);
}
setInterval(() => document.querySelectorAll('.learn-wrap').forEach(updateLearnBar), 5000);
function learnText(r) {
 const l = r.learning; if (!l) return stack(r.mode === 'block' ? 'blocking' : r.mode === 'off' ? 'not inspected' : r.mode === 'report' ? 'records only, never blocks' : '–');
 if (l.state === 'waiting') return stack('waiting for the first request', muted(`then ${l.days} days`));
 const open = l.open ? el('div', `${l.open} open decision${l.open === 1 ? '' : 's'}`, 'warn-text') : null;
 const lost = r.dropped_login ? el('div', `Storage limit reached: ${r.dropped_login} login-related decision${r.dropped_login===1?' was':'s were'} not kept. Restart learning after making the other decisions.`, 'warn-text') : null;
 if (l.state === 'learning') return stack(`day ${l.day} of ${l.days} · ${fmt(l.requests)} requests`, learnBar(l, 'learning' + (l.open ? ' open' : '')), open, lost);
 if (l.state === 'held') return stack(`period over · ${fmt(l.requests)} requests`, learnBar(l, 'held'), open, lost, muted('keeps learning until resolved'));
 return stack('ready', learnBar(l, 'ready'));
}
function methodsCell(m) { const label = methodsLabel(m); return stack(label.startsWith('Website +') ? 'Website + extra' : label, muted(!m || !m.length ? 'GET HEAD POST OPTIONS' : '+ ' + m.join(' '))); }
function zoraxyCell(r) {
 const tags = hostsData.routes.tags || [];
 if (r.in_zoraxy) {
  if (r.disabled) return stack('route disabled in Zoraxy');
  if (r.protected) return null;
  const go = el('button', tags.length ? `Not inspected — add the tag ${tags.join(' / ')} to this route in Zoraxy` : 'Not inspected — assign the plugin to a tag in Zoraxy', 'linkish'); go.type = 'button'; go.addEventListener('click', () => zoraxyTab(tags.length ? 'httprp' : 'plugins'));return go;
 }
 if (r.seen_only) return null;
 return stack('only configured here', muted(hostsData.routes.loaded ? 'not a Zoraxy route, no traffic' : 'Zoraxy route list unavailable'));
}
async function allowMethods(host, methods, findingKey = '') {
 const done = `${methods.join(', ')} allowed on ${host} only.`;
 const fresh = await save(c => { const h = c.hosts[host] ? {...c.hosts[host]} : {mode: 'inherit'}; h.methods = [...new Set([...(h.methods || []), ...methods])]; c.hosts[host] = h; }, done,false,host);
 if (!fresh || !findingKey) return;
 const f = (hostsData.hosts.find(r => r.host === host)?.findings || []).find(x => x.key === findingKey);
 const still = f ? [...new Set(f.rules.filter((x, i) => !f.rule_resolved[i]).map(x => x.id))] : [];
 notice(!f || f.status === 'resolved' || !still.length ? `${done} The decision is complete.` : `${done} The decision stays open: ${still.join(', ')} still flag${still.length === 1 ? 's' : ''} it.`, false, null, $('learn-intro'));
}
async function setHostMode(host, mode, question) {
 if (question && !await ask(question, MODE_LABEL[mode] || mode, mode === 'block')) return;
 await save(c => { const h = c.hosts[host] ? {...c.hosts[host]} : {}; h.mode = mode; c.hosts[host] = h; }, `${host}: ${MODE_LABEL[mode] || mode}.`,false,host);
}
// Undo only this decision's records. Reverting an old configuration revision here
// would also revert later decisions, or a host's automatic switch to blocking.
async function saveLearningDecision(revision,parts,address){
 if(config.revision!==revision)throw Error('Settings changed. Reload before saving.');
 const result={cardReceipt:true},ids=[],before=address&&(config.path_budgets||[]).find(p=>p.host===address.host&&p.method===address.method&&p.path===address.path);
 let addressID,until;await save(c=>{
  const now=new Date(),expiry=new Date(+now+365*DAY_MS).toISOString();until=expiry;
  if(address){addAddressPart(c,{...address,findingPattern:true},address.kind,address.n,now);const row=c.path_budgets.find(p=>p.host===address.host&&p.method===address.method&&p.path===address.path);addressID=row.id;if(Date.parse(row.expires_at)<Date.parse(until))until=row.expires_at;}
  for(const p of parts){const id=newID();ids.push(id);c.exceptions.push({...p,id,created_at:now.toISOString(),expires_at:expiry,reason:'Reviewed request on '+p.method+' '+p.path.slice(0,400)});}
 },'Decision saved.',true,'',result);
 const changes=[...ids.map(id=>({list:'exceptions',id})),...(address?[{list:'path_budgets',id:addressID,before}]:[])];
 const row=(c,x)=>c[x.list]?.find(p=>p.id===x.id);for(const x of changes)x.saved=structuredClone(row(config,x));
 const matches=(c=config)=>changes.every(x=>x.saved&&JSON.stringify(row(c,x))===JSON.stringify(x.saved));
 const undo=result.restorable?async()=>{
  await refreshConfig();if(!matches())throw Error('This exception has changed. Review it in Exceptions instead.');
  await save(c=>{if(!matches(c))throw Error('This exception has changed. Review it in Exceptions instead.');for(const x of changes)c[x.list]=c[x.list].flatMap(p=>p.id!==x.id?[p]:x.before?[x.before]:[]);},'Decision undone.',true,'',{cardReceipt:true});
 }:null;
 return {until,matches,undo};
}
const reviewUI=hostReview({getHosts:()=>hostsData,el,button,api,enabled:()=>capabilities.rule_exclusions,revision:()=>config.revision,expiryPolicy:()=>config.expired_exceptions,addressReview:a=>addressReview(config,a),save:saveLearningDecision,openHost:h=>fillHostForm(h,config.hosts[h]),events:showFindingEvents,notice,tab,flip:async(host,key,dismissed)=>{try{await api('api/findings/dismiss',{method:'POST',body:JSON.stringify({host,key,dismissed})});}finally{await refreshHosts();renderHosts();renderLearning();}}});
function openFindings(host, open) { if(open)return reviewUI.open(host);findingsHost = host; $('findings-all').checked = true; tab('learning'); renderLearning(); }
// Rare or risky row actions sit behind "More" so Edit and the open findings stay in front.
function more(...buttons) { const b = buttons.filter(Boolean); if (!b.length) return null; const d = el('details', '', 'more'); d.append(el('summary', 'More')); const box = el('div', '', 'more-menu'); box.append(...b); d.append(box); return d; }
// Requests of the last 24 hours that reached the host partly inspected.
function partialNote(r) {
 const p = r.partial_h24; if (!p) return null;
 const parts = [p.fields ? `${fmt(p.fields)} beyond the field limit active at the time` : '', p.body ? `${fmt(p.body)} JSON or form bod${p.body === 1 ? 'y' : 'ies'} over the size limit` : '', p.upload ? `${fmt(p.upload)} upload${p.upload === 1 ? '' : 's'} over the size limit` : ''].filter(Boolean);
 return parts.length ? stack(muted(`Passed partly inspected, 24 h: ${parts.join(', ')}`),...(p.fields ? (hostsData.field_budgets||[]).filter(v=>v.host===r.host).map(v=>stack(el('div',`${v.method} ${v.path}`),fieldBudgetUI(v))) : [])) : null;
}
function hostView(r) {
 const addresses=(config.path_budgets||[]).filter(p=>p.host===r.host), due=addresses.filter(p=>Date.parse(p.expires_at)<=Date.now()).length;
 const own=config.hosts[r.host], from=own||config.hosts[r.route], inverted=config.invert_failure_hosts.includes(r.host);
 const markers=[];
 if(!own)markers.push(from?`Uses settings from ${r.route}`:'Uses global settings');
 if(own&&r.route)markers.push(`Own settings (no longer follows ${r.route})`);
 if(own?.max_body_kb)markers.push(`Check limit ${own.max_body_kb} KiB`);
 if(inverted)markers.push('Own failure setting');if(addresses.length)markers.push(`${addresses.length} address setting${addresses.length===1?'':'s'}`);if(due)markers.push(`${due} needs review`);if(own&&!markers.length)markers.push('Own settings');
 const origin=r.route?`Alias of ${r.route}`:r.in_zoraxy?'Zoraxy route':r.seen_only?'Seen in traffic':'Configured only';
 const n=openCount(r), reasons=[];
 if(due)reasons.push(`${due} address setting${due===1?' needs':'s need'} review`);
 if(n)reasons.push(`${n} decision${n===1?'':'s'} waiting`);
 if(r.dropped_login)reasons.push('Not all decisions could be stored: restart learning');
 if(r.suggested_profiles?.length)reasons.push('App profile ready to review');
 return {r,origin,markers,reasons,decisions:n>0,attention:reasons.length>0||r.in_zoraxy&&!r.protected&&!r.disabled,learning:hostState(r)==='learn'};
}
const expandedRoutes=new Set();
function hostStatus(r){
 const state=hostState(r);
 if(state==='uninspected')return r.in_zoraxy?`Not inspected – add tag ${hostsData.routes.tags?.join(' / ')||'waf'} in Zoraxy`:'Not inspected';
 if(state==='restart')return 'Not blocking yet · learning must restart';
 if(state==='waiting'){const n=openCount(r);return `Not blocking yet · ${n} decision${n===1?'':'s'} open`;}
 if(state==='learn'){
  if(r.learning?.state==='ready')return 'Learning · waiting for the next check';
  return r.learning?.until?`Learning · ends ${new Date(r.learning.until).toLocaleDateString('en-GB',{day:'numeric',month:'short'})}`:'Learning · starts on first request';
 }
 return {off:'Off',report:'Report only',block:'Blocking'}[state]||'Not inspected';
}
function hostLink(text,href,action,cls){const a=el('a',text,cls);a.href=href;a.onclick=e=>{e.preventDefault();Promise.resolve().then(action).catch(e=>notice(e.message,true));};return a;}
for(const chip of $('host-chips').querySelectorAll('[data-filter]'))chip.onclick=()=>{$('host-filter').value=chip.dataset.filter;renderHosts();};
for(const id of ['host-search','host-filter'])$(id).addEventListener('input',renderHosts);
const differingControls={'host-mode':'mode','host-body':'max-body','host-timeout':'body-timeout','host-pl':'paranoia','host-max-fields':'max-fields','host-url-field-overflow':'url-field-overflow','host-field-overflow':'field-overflow','host-structured-oversize':'structured-oversize','host-upload-oversize':'upload-oversize','host-failure':'fail-closed'};
function differs(host,key){if(key==='invert_failure_hosts')return config.invert_failure_hosts.includes(host);const own=config.hosts[host]?.[key],base=key==='paranoia_level'?config.coraza.paranoia_level:config[key];return !!own&&own!=='inherit'&&own!==base;}
function showDifferences(){for(const [local,id] of Object.entries(differingControls)){const key=hostFields[local]||'invert_failure_hosts',n=$('diff-'+id)||document.createElement('a');n.id='diff-'+id;n.href='#hosts';const count=hostsData.hosts.filter(r=>differs(r.host,key)).length;n.hidden=!count;n.textContent=`${count} ${count===1?'host differs':'hosts differ'}`;const field=$(id).closest('.field'),hint=$(id+'-hint')||field.querySelector('p.muted');(hint||$(id)).after(n);n.onclick=e=>{e.preventDefault();const select=$('host-filter');select.querySelector('[data-setting]')?.remove();const opt=new Option(`Own settings: ${key}`,`own:${key}`);opt.dataset.setting=key;select.add(opt);select.value=opt.value;$('host-search').value='';tab('hosts');renderHosts();};}}
// Where Zoraxy forwards a host, as addresses: one quiet line under its name.
// On the host page with port and, for a name, what it resolves to.
function upstreamDetail(r){const bare=a=>a.replace(/:\d+$/,'').replace(/^\[|\]$/g,'');return (r?.upstreams||[]).map(u=>u.address+(u.ips?.length&&!u.ips.includes(bare(u.address))?' · '+u.ips.join(', '):'')).join(', ');}
function upstreamCell(name,r){const ups=r.upstreams||[];if(!ups.length)return name;const bare=a=>a.replace(/:\d+$/,'').replace(/^\[|\]$/g,''),ips=[...new Set(ups.flatMap(u=>u.ips?.length?u.ips:[bare(u.address)]))];const line=el('span','→ '+ips.join(', '),'host-upstream');line.title='Zoraxy forwards to '+ups.map(u=>u.address+(u.ips?.length&&!u.ips.includes(bare(u.address))?' ('+u.ips.join(', ')+')':'')).join(', ');const d=el('div','','host-name-cell');d.append(name,line);return d;}
function renderHosts() {
 if (!hostsData || !config) return;
 $('mode-reach').textContent=defaultReach();
 showDifferences();
 const ri = hostsData.routes, tags = (ri.tags || []).join(' / ');
 $('routes-note').textContent = !ri.available ? 'Zoraxy has not given this plugin access to its route list yet. Restart Zoraxy once after installing or updating the plugin; until then the list shows hosts from traffic.' : ri.error ? `Zoraxy route list: ${ri.error}${ri.loaded ? ' (showing the last list read)' : ''}.` : ri.loaded ? (tags ? `Only Zoraxy routes with the tag ${tags} are inspected.` : 'No Zoraxy tag sends traffic to this plugin yet: assign the plugin to a tag in Zoraxy → Plugins.') : 'Reading the route list from Zoraxy.';
 const ed = $('host-editor');
 const search=val('host-search').trim().toLowerCase(),filter=val('host-filter');
 const views=hostsData.hosts.map(hostView),dueGroups=new Set(views.filter(x=>x.attention).map(({r})=>r.route||r.host));
 const visible=views.filter(v=>(filter.startsWith('own:')?differs(v.r.host,filter.slice(4)):!filter||v[filter])&&v.r.host.includes(search)).sort(({r:a},{r:b})=>{const x=a.route||a.host,y=b.route||b.host;return Number(dueGroups.has(y))-Number(dueGroups.has(x))||x.localeCompare(y)||Number(!!a.route)-Number(!!b.route)||a.host.localeCompare(b.host);});
 $('host-add').hidden=ri.loaded;
 $('known-hosts').replaceChildren(...views.map(({r})=>new Option(r.host,r.host)));
 failureChoices();
 const selectedHost=val('filter-host');$('filter-host').replaceChildren(new Option('All hosts',''),...views.map(({r})=>new Option(r.host,r.host)));$('filter-host').value=selectedHost;
 for(const id of ['selftest-host','exception-host'])$(id).setAttribute('list','known-hosts');
 const aliases=new Map();for(const {r} of views)if(r.route)aliases.set(r.route,(aliases.get(r.route)||0)+1);
 $('host-count').hidden=!filter&&!search;$('host-count').textContent=`${visible.length} of ${views.length} hosts`;
 table('host-list',['Host','Protection'],visible.map(({r,reasons})=>{
  const status=hostStatus(r),s=el('span',status,'host-state state-'+(r.protected&&!r.disabled?r.mode:'off'));
  const box=actions(s),n=openCount(r);if(n)box.append(hostLink(`Review ${n} decision${n===1?'':'s'} ›`,'#host-review',()=>openFindings(r.host,true),'review-host'));
  if(aliases.has(r.host)&&!search&&!filter){const b=button(`Aliases (${aliases.get(r.host)})`,()=>{if(expandedRoutes.has(r.host))expandedRoutes.delete(r.host);else expandedRoutes.add(r.host);renderHosts();});b.setAttribute('aria-expanded',String(expandedRoutes.has(r.host)));box.append(b);}
  if(filter==='attention'&&reasons.length)box.append(muted(reasons.join(' · ')));
  const name=hostLink('','#host-page',()=>fillHostForm(r.host,r.override),'host-labels host-link');for(const [i,label] of r.host.split('.').entries()){if(i){name.append('.',el('wbr'));}name.append(el('span',label));}return [upstreamCell(name,r),box];
 }), 'No matching hosts.', true);
 const listed=new Set(visible.map(({r})=>r.host));
 document.querySelectorAll('#host-list tbody tr').forEach((row,i)=>{const r=visible[i]?.r;if(!r)return;row.dataset.host=r.host;row.classList.toggle('alias-row',!!r.route);row.onclick=e=>{if(!e.target.closest('a,button'))row.querySelector('.host-link').click();};row.hidden=!!(r.route&&listed.has(r.route)&&!filter&&!search&&!expandedRoutes.has(r.route));});
 const v=views.find(v=>v.r.host===val('host-key'));
 {const up=!ed.hidden&&v?upstreamDetail(v.r):'',line=$('host-upstream');line.hidden=!up;if(line.textContent!==(up&&'→ '+up)){line.textContent=up&&'→ '+up;line.title=up&&'Zoraxy forwards this host to '+up;}}
 if(ed.hidden||!v)replaceStable($('host-context'),[]);
 if(!ed.hidden&&v){hostActions();const {r,origin,markers}=v;
  const restartable = r.protected && !r.disabled && r.mode !== 'off' && (!r.learning || r.learning.state !== 'waiting');
  const rare = [
   r.findings.length && !r.open ? button(`Decisions (${r.findings.length})`, () => openFindings(r.host, false)) : null,
   r.learning ? button('Block now', () => setHostMode(r.host, 'block', `Block attacks on ${r.host} now, before its learning period is over?` + (r.open ? ` Its ${r.open} open decision${r.open === 1 ? '' : 's'} may then block real users.` : '')), false, 'basic red') : null,
   restartable ? button(!r.learning && r.mode === 'report' ? 'Start learning' : 'Restart learning', async () => { if (!await ask(`Let ${r.host} learn for ${config.learning.days} days from its next request, then block on its own?` + (r.findings.length ? ` Its ${r.findings.length} decision${r.findings.length === 1 ? ' is' : 's are'} cleared.` : '')) || !await confirmCopy(r.host)) return; await api('api/hosts/restart', {method: 'POST', body: JSON.stringify({host: r.host})}); await refreshConfig(); await refreshHosts(); renderPolicies(); await refreshChanges(); notice(`${r.host} learns again from its next request.`); }) : null,
   r.override ? button('Remove own settings', async () => { if (!await ask(`Remove the settings for ${r.host}? This removes its mode, extra methods, check limit, inspection time and strictness, field limits, actions for large requests and records of applied or dismissed profiles. Address settings, saved exceptions and failure behaviour stay.`)) return; await save(c => { delete c.hosts[r.host]; }, `${r.host} follows the default settings again.`); if (val('host-key') === r.host) closeHostEditor(); }, false, 'basic red') : null];
  replaceStable($('host-context'),[stack(origin,...markers.map(m=>m.endsWith('needs review')?button(m,()=>$('budget-list').scrollIntoView()):muted(m)),partialNote(r),methodsCell(parentSettings(r.host).methods||r.methods),appliedProfilesCell(r),learnText(r),actions(...rare.filter(Boolean)))],{swapHandlers:true});
 }
 for(const chip of $('host-chips').querySelectorAll('[data-filter]')){const k=chip.dataset.filter;chip.textContent=`${{decisions:'Decisions open',learning:'Learning',attention:'Needs attention','':'All'}[k]} (${views.filter(v=>!k||v[k]).length})`;chip.setAttribute('aria-pressed',String(filter===k));}
 // A filter from Settings (hosts with their own value of one setting) shows as a removable tag.
 const own=filter.startsWith('own:')?filter.slice(4):'';replaceStable($('host-filter-tags'),own?[filterTag(`Own setting: ${own}`,()=>{$('host-filter').value='';renderHosts();})]:[]);
}
const STATUS = {open: 'Open: holds the host', scanner: 'No login, from the internet: does not hold the host', dismissed: 'Marked as attack', resolved: 'Resolved'};
function renderLearning() {
 if (!hostsData || !config) return;
 const L = hostsData.learning;
 $('learn-intro').textContent = setupRequired ? 'Protection is not on yet. Start learning on the Overview.' : config.mode === 'learn' || L.learning ? `${countLine(hostCounts(hostsData.hosts))}.${!hostsData.hosts.some(r => r.protected) ? ' Hosts appear here with their first inspected request.' : ''}` : 'No host is learning. Set the default mode to Learn, then block (Settings) or restart learning on a host (Hosts).';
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
    const open=async()=>{if(!await fillHostForm(r.host,config.hosts[r.host]))return false;if(val('host-key')!==r.host)return false;
     if(!document.querySelector(`#host-list tr[data-host="${CSS.escape(r.host)}"]`)){$('host-search').value='';$('host-filter').value='';renderHosts();}return true;};
    const address=async()=>{if(await open())limitUI.openFinding(r.host,f,true);};
    if(f.limit_kind==='body')acts.push(hostLink('Large request settings for this address ›','#budget-form',address),hostLink('Check limit for this host ›','#host-page',async()=>{if(await open())$('host-body').focus();}));
    else {const v=(hostsData.field_budgets||[]).find(v=>v.host===r.host&&v.method===f.method&&v.path===(f.example||f.path));if(v)acts.push(fieldBudgetUI(v));acts.push(hostLink('Partial field checks for this address ›','#budget-form',address));}
   }
   if (open.some(x => x.id === 911100)) acts.push(button(`Allow ${f.method} on ${r.host}`, () => allowMethods(r.host, [f.method], f.key), false, f.status === 'open' ? 'primary' : ''));
   if (exRules.length) acts.push(!capabilities.rule_exclusions?el('span','Exceptions are not available with the selected engine.'):hostLink(exceptionActionLabel(exRules),'#exception-editor', () => draft({rule_id: exRules[0].id, host: r.host, method: f.method, path: f.exception_path, argument: exRules[0].argument}, '', exRules, `Lifetime totals for this decision: ${fmt(f.count)} requests, ${fmt(f.with_login)} had a login header (not verified), from ${fmt(f.client_count)}${f.client_count>=32?'+':''} client${f.client_count === 1 ? '' : 's'}. Latest: ${f.example}`, {host: r.host, key: f.key})));
   if (f.status !== 'resolved') acts.push(button(f.dismissed ? 'Reopen' : limitFinding ? 'Reject these requests' : 'Mark as attack', async () => {
    if (limitFinding && !f.dismissed && !await ask(`Reject these requests for ${r.host}: ${f.method} ${f.path}? This resolves its learning hold; once the learning period and other holds end, requests over the saved limits can be rejected. This does not raise a limit or permit partial inspection.`, 'Reject these requests', true)) return;
    const flip = d => api('api/findings/dismiss', {method: 'POST', body: JSON.stringify({host: r.host, key: f.key, dismissed: d})}).then(refreshHosts).then(() => { renderHosts(); renderLearning(); });
    await flip(!f.dismissed);
    const now = hostsData.hosts.find(x => x.host === r.host)?.learning, over = now && ['held', 'ready'].includes(now.state);
    const then = !over ? `after the learning period ${r.host} blocks such requests.` : now.open ? `${now.open} open decision${now.open === 1 ? '' : 's'} still hold${now.open === 1 ? 's' : ''} ${r.host}.` : `${r.host} has no open decisions left and starts blocking within a minute.`;
    notice(f.dismissed ? 'Decision reopened.' : `${f.method} ${f.path} ${limitFinding ? 'Rejection kept' : 'marked as attack'}: ${then}`, false, f.dismissed ? null : {label: 'Undo', fn: () => flip(false)}, document.querySelector('#learning .findings-filter'));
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
 table('findings', ['Host', 'Request', 'Rules', 'Status', 'Decision'], rows, all ? 'No decisions.' : 'No open decisions.');
 const lostOn = hostsData.hosts.filter(r => r.dropped_login && (!findingsHost || r.host === findingsHost));
 if (lostOn.length) $('findings').append(el('p', `Not kept (storage limit): ${lostOn.map(r => `${r.dropped_login} login-related decision${r.dropped_login === 1 ? '' : 's'} on ${r.host}`).join(', ')}. Resolve the others, then restart learning on the host so they are seen again.`, 'warn-text'));
 const proxied = hostsData.hosts.filter(r => r.local_ignored && (!findingsHost || r.host === findingsHost)).map(r => r.host);
 if (proxied.length) $('findings').append(el('p', `Many requests on ${proxied.join(', ')} come from private addresses. Zoraxy may be behind another proxy and unable to see the real clients. Those addresses alone do not keep a decision open.`, 'muted'));
 const note = $('findings-host-note'); note.replaceChildren();
 if (findingsHost) { note.append(`Only ${findingsHost} · `); const b = el('button', 'all hosts', 'linkish'); b.type = 'button'; b.addEventListener('click', () => { findingsHost = ''; renderLearning(); }); note.append(b); }
}
$('findings-all').addEventListener('change', renderLearning);
for (const [t, render] of [['learning', renderLearning], ['hosts', renderHosts]]) document.querySelector(`[data-tab="${t}"]`).addEventListener('click', () => { if (t === 'learning') findingsHost = ''; refreshHosts().then(render).catch(e => notice(e.message, true)); });



// ---- service profile review (no policy changes until explicit Apply) ----
let profileCatalogue = [], profileReviews = new Map(), profileMessages = new Map();
const profileKey = (host, id) => host + ':' + id;
async function openProfile(host, id, target = 'profile-suggest', catalogueToken = '') {
 const preview = await api('api/profiles/preview?host=' + encodeURIComponent(host) + '&id=' + encodeURIComponent(id) + (catalogueToken ? '&source=community&catalogue_token=' + encodeURIComponent(catalogueToken) : ''));
 profileReviews.set(profileKey(host, id), {preview, target});
 if (target === 'community-profile-review') renderCommunityReview();
 else if (target === 'profile-page') renderProfilePage();
 else if (target === 'profile-suggest') renderLearning(); else renderManualProfile();
}
// App profile tasks from To do open on a page of their own: the update review, or the
// suggestions with their reviews, and nothing of Learning around them.
let profilePageMode = 'update';
function renderProfilePage() {
 const wrap = $('profile-page-review');
 if (profilePageMode === 'suggestions') return renderProfileSuggestions(wrap, 'profile-page', '');
 wrap.replaceChildren();
 for (const entry of profileReviews.values()) if (entry.target === 'profile-page') wrap.append(profileReviewCard(entry));
}
$('profile-back').onclick = e => { e.preventDefault(); tab('overview'); };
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
 const d = document.createElement('details'), s = document.createElement('summary'); s.textContent = 'Rule numbers'; d.append(s, el('div', r.join(', ')));
 return d;
}
// One entry per method + path + field: the rules it stops, where, and why (reason without the profile prefix).
// Long field names (json.props.attachments.0.actions.0.integration.url) wrap after a dot, never inside a word.
function breakAfterDots(node) {
 const text = node.textContent; if (!/\S{24,}/.test(text)) return;
 node.replaceChildren(...text.split(/(?<=\.)/).flatMap((part, i) => i ? [document.createElement('wbr'), part] : [part]));
}
function profileEntries(list, expiry, cls = '') {
 const ul = el('ul', '', cls);
 for (const g of byEntry(list)) {
  const why = String(g.ex.reason || '').replace(/^.+? v\d+: /, '');
  // A safe protocol variant still checks the content; say what it accepts instead of "stop checking".
  const head = el('strong', g.ex.all_rules ? `Field ${g.ex.argument} is not inspected` : g.ex.protocol && PROTOCOL_WORDS[g.ex.protocol] ? `${ruleText(g.rules)}: ${PROTOCOL_WORDS[g.ex.protocol]}` : `${ruleText(g.rules)} ${g.rules.length === 1 ? 'stops' : 'stop'} checking ${g.ex.argument ? 'field ' + g.ex.argument : 'this request'}`);
  breakAfterDots(head);
  const until = !expiry ? null : muted(g.ex.no_expiry ? 'never expires' : `expires ${new Date(g.ex.expires_at).toLocaleDateString(LOCALE, DATE)}`);
  const li = el('li'); li.append(stack(head, el('div', `${g.ex.method} ${g.ex.path}`), muted(why), until, allRules(g.rules)));
  ul.append(li);
 }
 return ul;
}
// A catalogue offer names its whole community share on top of the version the
// plugin ships, not only what is new on this host: several small updates add up.
function communityShare(pr, p) {
 const fresh = l => pr.new.some(e => e.method === l.method && e.path === l.path && (e.argument || '') === (l.argument || '') && l.rules.includes(e.rule_id));
 const n = pr.community.length, added = pr.community.filter(fresh).length, lines = n === 1 ? 'line' : 'lines';
 const d = document.createElement('details'), s = document.createElement('summary'); d.className = 'profile-community';
 // One label element: the summary lays out its children as separate items.
 const label = el('span', pr.shipped_version ? `From the community: ${n} ${lines} on top of the version shipped with the plugin (v${pr.shipped_version})` : `From the community: all ${n} ${lines} (the plugin ships no ${p.name} profile)`);
 if (added) label.append(' ', el('span', `· ${added} new in this update`, 'profile-community-count'));
 s.append(label);
 const ul = el('ul');
 for (const l of pr.community) {
  const head = el('strong', `${l.argument ? 'Field ' + l.argument : 'Whole request'} · ${ruleText(l.rules)}`); breakAfterDots(head);
  const li = el('li'); li.append(stack(head, el('div', `${l.method} ${l.path}`), fresh(l) ? el('div', 'New in this update', 'profile-community-new') : null));
  ul.append(li);
 }
 d.append(s, muted('Every line here was reviewed and passed the attack test of this plugin, counted together with all other lines for the same field.'), ul);
 return d;
}
function profileReviewCard(entry) {
 const pr = entry.preview, p = pr.profile, key = profileKey(pr.host, p.id), box = el('div', '', 'profile-review');
 box.dataset.profile = p.id; box.dataset.host = pr.host;
 const known = profileCatalogue.find(x => x.id === p.id), current = hostsData?.hosts.find(h => h.host === pr.host)?.applied_profiles?.find(x => x.id === p.id);
 const update = !!current && current.version < p.version, owned = !pr.unchanged && pr.removed.length > 0, entries = list => byEntry(list).length;
 box.append(el('h3', `${p.name} profile${update ? ' update' : ''} · ${pr.host}`));
 // One line says what changes; the lists below show only that, no list twice.
 if (owned) box.append(el('p', [[pr.new, 'new exception', 'new exceptions'], [pr.dropped, 'removed', 'removed'], [pr.kept, 'unchanged', 'unchanged']].filter(([l]) => l.length).map(([l, one, many]) => `${entries(l)} ${entries(l) === 1 ? one : many}`).join(' · '), 'profile-summary'));
 if (pr.open && !pr.unchanged) box.append(el('p', pr.covers === pr.open ? `Resolves all ${pr.open} open decision${pr.open === 1 ? '' : 's'} on this host.` : `Resolves ${pr.covers} of ${pr.open} open decisions on this host; review the others individually.`, pr.covers === pr.open ? '' : 'warn-text'));
 const short = c => String(c || '').slice(0, 7);
 if (p.crs_plugin) {
  box.append(el('p', `${known?.origin === 'crs-community' ? 'CRS community package' : 'Official OWASP CRS package'} ${p.crs_plugin}, for this host only.`));
  if (pr.plugin_before && pr.plugin_before !== pr.plugin_after) {
   box.append(el('p', `Package update ${short(pr.plugin_before)} → ${short(pr.plugin_after)}`));
   box.append(button('View rule diff', () => openOutside((known?.repository || 'https://github.com/coreruleset/' + p.crs_plugin + '-plugin') + '/compare/' + pr.plugin_before + '...' + pr.plugin_after)));
  }
 }
 if (owned) {
  // New lines (and lines that stopped applying) get one year; unchanged ones keep their date.
  if (pr.new.length) box.append(el('h4', update ? 'New in this update · expires in 1 year' : 'Applies again · expires in 1 year'), profileEntries(pr.new, false, 'profile-new'));
  if (pr.dropped.length) box.append(el('h4', 'No longer in the profile · checked again after Apply'), profileEntries(pr.dropped, false, 'profile-dropped'));
  if (pr.kept.length) { const d = document.createElement('details'), s = document.createElement('summary'); d.className = 'profile-kept'; s.textContent = `Unchanged (${entries(pr.kept)})`; d.append(s, profileEntries(pr.kept, true)); box.append(d); }
 } else if (!pr.unchanged && pr.new.length) box.append(el('h4', 'Exceptions after Apply · expire in 1 year'), profileEntries(pr.new, false, 'profile-new'));
 if (!pr.added.length && !p.crs_plugin && !pr.unchanged) box.append(muted('No rule exceptions.'));
 if (pr.source === 'community' && pr.community?.length) box.append(communityShare(pr, p));
 let consent = null;
 const extra = pr.methods_after.filter(m => !pr.methods_before.includes(m));
 if (extra.length && !pr.unchanged) { const l = el('label', '', 'profile-consent'); consent = document.createElement('input'); consent.type = 'checkbox'; consent.checked = !!entry.confirmMethods; l.append(consent, ` Also allow ${extra.join(', ')} on this host (needed to apply the profile)`); box.append(l); }
 if (pr.blocked && !pr.unchanged) box.append(el('p', pr.blocked, 'warn-text profile-blocked'));
 const apply = button(pr.unchanged ? 'Applied' : update ? 'Apply update' : 'Apply profile', async () => {
  if (busy) return; busy = true; apply.disabled = true;
  let saved = false;
  try {
   if(!await confirmCopy(pr.host))return;
   const result = await api('api/profiles/change', {method:'POST', body:JSON.stringify({host:pr.host, id:p.id, action:'apply', confirm_methods:!!consent?.checked, revision:pr.revision, source:pr.source || '', catalogue_token:pr.catalogue_token || ''})});
   saved = true; config = result.config;
   if (pr.source === 'community') communityUI.renderProfileUpdates();
   await refreshHosts();
   const host = hostsData.hosts.find(h => h.host === pr.host);
   const resolved = (host?.findings || []).filter(f => f.status === 'resolved' && result.resolved_keys.includes(f.key)).length;
   profileMessages.set(key, {text:`${p.name} profile applied. ${resolved} decision${resolved === 1 ? '' : 's'} made.`, error:false});
   entry.preview = {...pr, unchanged:true}; renderPolicies(); await refreshChanges();
   syncHostEditor(pr.host);
  } catch (e) {
   profileMessages.set(key, {text:saved ? 'Profile saved. Refresh failed; reload to see the decisions.' : e.message, error:true});
   if (saved) entry.preview = {...pr, unchanged:true};
  } finally { busy = false; renderLearning(); renderManualProfile(); renderCommunityReview(); renderProfilePage(); }
 }, pr.unchanged || !!pr.blocked || (!!consent && !consent.checked), 'primary');
 if (consent) consent.addEventListener('change', () => { entry.confirmMethods = consent.checked; apply.disabled = !consent.checked || busy || !!pr.blocked; });
 box.append(apply);
 const msg = profileMessages.get(key); if (msg) { const n = el('div', msg.text, 'inline-notice ui message ' + (msg.error ? 'negative' : 'positive')); n.setAttribute('role', msg.error ? 'alert' : 'status'); box.append(n); }
 box.append(button(update && !pr.unchanged ? 'Not now' : pr.source === 'community' ? 'Keep current policy' : 'Close review', () => { profileReviews.delete(key); profileMessages.delete(key); renderLearning(); renderManualProfile(); renderCommunityReview(); if (entry.target === 'profile-page') tab('overview'); }));
 return box;
}
function renderProfileSuggestions(wrap = $('profile-suggest'), target = 'profile-suggest', onlyHost = findingsHost) {
 wrap.replaceChildren(); const shown = new Set();
 for (const r of hostsData.hosts) {
  if (onlyHost && onlyHost !== r.host) continue;
  for (const p of r.suggested_profiles || []) {
   const key = profileKey(r.host,p.id), line = el('div', '', 'profile-suggestion card'); line.dataset.profile = p.id; line.dataset.host = r.host;
   line.append(el('p', `${r.host} · Looks like ${p.name} (${p.evidence}).`), button('Review profile', () => openProfile(r.host,p.id,target), false, 'primary'), button('Not ' + p.name, async () => {
    if(!await confirmCopy(r.host))return;
    const result = await api('api/profiles/change', {method:'POST',body:JSON.stringify({host:r.host,id:p.id,action:'dismiss',confirm_methods:false,revision:config.revision})});config=result.config;profileReviews.delete(key);await refreshHosts();renderPolicies();await refreshChanges();notice(`${p.name} suggestion dismissed for ${r.host}.`,false,null,target==='profile-page'?$('profile-page-title'):$('learn-intro'));
   }));
   const entry = profileReviews.get(key); if (entry?.target === target) { line.append(profileReviewCard(entry)); shown.add(key); } wrap.append(line);
  }
 }
 for (const [key, entry] of profileReviews) if (entry.target === target && !shown.has(key) && (!onlyHost || onlyHost === entry.preview.host)) wrap.append(profileReviewCard(entry));
}
function renderManualProfile() {
 const wrap = $('host-profile-review'); wrap.replaceChildren();
 for (const entry of profileReviews.values()) if (entry.target === 'host-profile-review' && entry.preview.host === val('host-key').trim().toLowerCase()) wrap.append(profileReviewCard(entry));
}
// A profile applied while the host editor is open changed the host's methods:
// the open form shows them, so a later "Save host" keeps them.
function syncHostEditor(host) {
 if ($('host-editor').hidden || val('host-key').trim().toLowerCase() !== host) return;
 const m = config.hosts[host]?.methods || parentSettings(host).methods || [];
 $('host-methods').value = !m.length ? 'website' : same(m, hostsData.app_methods) ? 'app' : 'custom'; $('host-methods-custom').value = m.join(' '); $('host-methods-custom-field').hidden = val('host-methods') !== 'custom';
 fillProfileSelect();
}
// No version number: it reads like the app's own version.
function appliedProfileLabel(p){
 return `${p.name}${p.modified?' · modified':''}${p.inactive?' · inactive':''}`;
}
function fillProfileSelect() {
 const host=val('host-key').trim().toLowerCase(),r=hostsData?.hosts.find(h=>h.host===host);
 renderProfilePicker({summary:$('host-profile'),options:$('host-profile-options'),catalogue:profileCatalogue,applied:r?.applied_profiles||[],suggested:r?.suggested_profiles||[],el,onPick:id=>{
  $('host-profile-picker').open=false;
  if(!host){notice('Enter the host first.',true,null,$('host-profile-review'));return;}
  openProfile(host,id,'host-profile-review').catch(e=>notice(e.message,true));
 }});
 $('host-suggested-profiles').replaceChildren(...(r?.suggested_profiles||[]).map(p=>hostLink(`Suggested: ${p.name}${p.evidence?' — '+(p.evidence.includes(', backend port ')?'path and port match':'paths match'):''} ›`,'#host-profile-review',()=>openProfile(host,p.id,'host-profile-review'))));
}
function appliedProfilesCell(r) {
 return stack(...(r.applied_profiles || []).map(p => stack(el('span', appliedProfileLabel(p), 'profile-label'),
  p.update_available ? button('Profile update · review', async () => { for (const [k, e] of profileReviews) if (e.target === 'profile-page') profileReviews.delete(k); profilePageMode = 'update'; await openProfile(r.host, p.id, 'profile-page', p.update_source === 'community' ? p.update_token : ''); tab('profile-page'); }) : p.modified ? button('Restore profile · review', () => { findingsHost = r.host; tab('learning'); return openProfile(r.host,p.id); }) : null,
  button('Remove profile', async () => {
   const count = config.exceptions.filter(ex => ex.host === r.host && ex.source?.startsWith('profile:' + p.id + '@')).length;
   if (!await ask(`Remove ${p.name} from ${r.host}? Its ${count} profile exceptions are removed. Method changes stay.`, 'Remove profile', true)) return;
   const result = await api('api/profiles/change', {method:'POST',body:JSON.stringify({host:r.host,id:p.id,action:'remove',confirm_methods:false,revision:config.revision})});config=result.config;profileReviews.delete(profileKey(r.host,p.id));await refreshHosts();renderPolicies();await refreshChanges();notice(`${p.name} removed from ${r.host}. Method changes kept.`,false,null,$('routes-note'));
  },false,'basic')
 )));
}

const communityUI = initCommunity({api, getConfig: () => config, profileName: id => profileCatalogue.find(p => p.id === id)?.name || id, isBundled: id => profileCatalogue.some(p => p.id === id), getSuggestions: host => hostsData?.hosts?.find(h=>h.host===host)?.suggested_profiles || [], reviewProfile: (host, id, token) => openProfile(host, id, 'community-profile-review', token), removeExceptions: async (ids, message) => { await save(c => { c.exceptions = c.exceptions.filter(e => !ids.includes(e.id)); }, message); await refreshHosts(); }, invalidateReviews: token => {
 for (const [key, entry] of profileReviews) if (entry.target === 'community-profile-review' && entry.preview.catalogue_token !== token) { profileReviews.delete(key); profileMessages.delete(key); }
 renderCommunityReview();
}});
const listUI=exceptionList({routeFor:aliasRoute,ask,policy:renderExceptionPolicy,getConfig:()=>config,getActivity:()=>decisionActivity,el,button,editor:ruleEditors,details:items=>profileEntries(items,true),commit:(rev,fn,msg)=>saveDecision(rev,fn,msg,$('exceptions').querySelector('h2')),afterRemove:()=>communityUI.saved()});
const fieldBudgetUI = initFieldBudget({api,getConfig:()=>config,save,ask,notice,refresh:async()=>{await refreshHosts();await refreshEvents();}});
const occurrenceBudget = ev => ev.field_budget || (hostsData?.field_budgets || []).find(v=>v.host===ev.host&&v.method===ev.method&&v.path===ev.path);
const limitUI = initLimitPolicy({api, addressID, getDevice:()=>deviceState,getConfig: () => config, getHosts: () => hostsData, save, refreshHostFields, ask, notice, onForm});
deviceMeasurement({api,notice});
for(const id of ['body-timeout','host-timeout']){const field=$(id).closest('.field'),note=field.querySelector('p:not(.setting-help)')||el('p','','muted');note.textContent='Longest time a request may wait for and spend in the check. If it takes longer, “If inspection fails” decides.';field.append(note);}
// Links in alerts. The page reports the address it is opened with (unless
// the admin keeps another one) and opens what an alert links to:
// #open-event=<id>, #open-events?<filters>, #open-tab=<tab>.
let alertLink={base:'',manual:false};
function pageBase(){return location.origin+location.pathname.replace(/[^/]*$/,'');}
function renderAlertLink(){const input=$('alert-link-base');if(document.activeElement!==input)input.value=alertLink.manual?alertLink.base:'';input.placeholder=alertLink.base||pageBase();$('alert-link-state').textContent=!alertLink.base?'Alerts carry no links yet: open this page once through Zoraxy.':alertLink.manual?`Alerts link to ${alertLink.base} (kept).`:`Alerts link to ${alertLink.base} (automatic).`;}
async function learnLinkBase(){alertLink=await api('api/alert-link');if(!alertLink.manual&&alertLink.base!==pageBase()&&/^https?:$/.test(location.protocol))alertLink=await api('api/alert-link',{method:'POST',body:JSON.stringify({base:pageBase(),learn:true})});renderAlertLink();}
$('alert-link-base').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();$('alert-link-save').click();}});// its own save, not the alerts form's
$('alert-link-save').addEventListener('click',()=>Promise.resolve().then(async()=>{alertLink=await api('api/alert-link',{method:'POST',body:JSON.stringify({base:val('alert-link-base')})});if(!alertLink.manual)await learnLinkBase();$('alert-link-base').value=alertLink.manual?alertLink.base:'';renderAlertLink();notice(alertLink.manual?'Address saved: alerts link to it.':'Automatic again: alerts link to the address you open this page with.');}).catch(e=>notice(e.message,true)));
async function openFromLink(){
 const h=location.hash.slice(1);
 if(h.startsWith('open-event=')){const id=h.slice(11);if(!/^[0-9a-f]{8,64}$/.test(id))return;clearFilters();findingFilter={inputs:filterValues(),id};openDetailID=id;$('events-scope').textContent='The request from the alert';tab('events');await refreshEvents(true);const reveal=(n=0)=>{const card=$('event-card');if(!card){if(n<30)setTimeout(()=>reveal(n+1),100);return;}card.tabIndex=-1;card.focus({preventScroll:true});let moved=false;for(const e of ['wheel','touchstart','keydown'])addEventListener(e,()=>{moved=true;},{once:true,passive:true});
  // The details load after the card appears: keep it in view while the page grows, until the admin scrolls.
  const keep=new ResizeObserver(()=>{if(!moved&&card.isConnected)card.scrollIntoView({block:'start'});});for(const n of [$('events'),card,...card.children])keep.observe(n);setTimeout(()=>keep.disconnect(),3000);card.scrollIntoView({block:'start'});};requestAnimationFrame(()=>reveal());return;}
 if(h.startsWith('open-events?')){const q=new URLSearchParams(h.slice(12)),get=k=>(q.get(k)||'').slice(0,1024);clearFilters();const hostSelect=$('filter-host'),host=get('host');if(host&&hostSelect.tagName==='SELECT'&&![...hostSelect.options].some(o=>o.value===host))hostSelect.add(new Option(host,host));hostSelect.value=host;if(['blocked','too_large','would_block'].includes(get('action')))resultFilter=get('action');findingFilter={inputs:filterValues(),window:true,method:get('method'),path:get('path'),limit_kind:['fields','body'].includes(get('limit_kind'))?get('limit_kind'):'',rules:get('rule_ids').split(',').filter(x=>/^\d+$/.test(x)),first_seen:get('since'),last_seen:get('until')};const from=findingFilter.first_seen?new Date(findingFilter.first_seen):null;$('events-scope').textContent=['From an alert',get('host'),[get('method'),get('path')].filter(Boolean).join(' '),from&&!isNaN(from)?'since '+from.toLocaleString(LOCALE,FULL):''].filter(Boolean).join(' · ');tab('events');await refreshEvents(true);return;}
 if(h.startsWith('open-tab=')){const t=h.slice(9);if(['overview','events','exceptions','hosts'].includes(t))tab(t);}
}
load().then(()=>Promise.all([learnLinkBase(),openFromLink()])).catch(e=>notice(e.message,true));
