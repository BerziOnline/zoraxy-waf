'use strict';
// Calibration: p95 cost per body field, CRS PL1, measured 2026-11-14.
// This estimate is not a latency bound: byte size, payload complexity and contention matter.
export const MEASURED_CALIBRATION = {ms_per_field: 0.477, machine: 'a 4-core Intel N100'};
export const POLICY_HINTS = {
 block: 'On blocking hosts, closes the URL inspection gap: values beyond the limit do not reach the app unchecked. Legitimate bulk requests fail until you raise their path limit; learning/report records instead.',
 prefix: 'Avoids rejecting large requests for this limit. Anything beyond the inspected prefix reaches the app unchecked; other rules can still block it.',
 block_notify: 'Closes the body field gap and records a notice. Legitimate bulk requests fail on blocking hosts until you raise their path limit; learning records instead.',
 prefix_notify: 'Avoids rejection for this field limit and records a notice. Body values after the limit reach the app unchecked; other rules can still block it.',
 reject: 'On blocking hosts, closes the body size gap: oversized bodies do not reach the app unchecked. Legitimate bulk requests/uploads fail until policy changes; learning/report records instead.',
 legacy: 'Keeps upgrade behaviour controlled by reject_oversize, including its existing learning/report semantics. Does not adopt the new content-class defaults.',
 inherit: 'Follows the next broader saved setting, avoiding duplicate configuration. Later changes to that setting also change the effective policy here.'
};
export function proposedLimit(observed) {
 if (!Number.isFinite(observed) || observed < 0) throw new Error('Invalid observed maximum.');
 return Math.min(10000, Math.ceil(Math.ceil(observed * 1.5) / 100) * 100);
}
export function effectiveLimits(config, host = '', path = {}, route = '') {
 const own = config.hosts?.[host] || config.hosts?.[route] || {}, max = own.max_fields || config.max_fields || 1000;
 const field = own.field_overflow || config.field_overflow || 'prefix_notify';
 const size = key => { const v = own[key] || config[key] || 'legacy'; return v === 'legacy' ? (config.reject_oversize ? 'reject' : 'prefix') : v; };
 return {url_max_fields: path.url_max_fields || max, body_max_fields: path.body_max_fields || max,
  url_field_overflow: path.url_field_overflow || own.url_field_overflow || config.url_field_overflow || (field === 'block_notify' ? 'block' : 'prefix'),
  field_overflow: path.field_overflow || field, structured_oversize: path.oversize_action || size('structured_oversize'), upload_oversize: path.oversize_action || size('upload_oversize'),
  body_timeout_ms: own.body_timeout_ms || config.body_timeout_ms};
}
export function timeEstimate(max, calibration, timeout) {
 if (!calibration || !(calibration.ms_per_field > 0) || !Number.isFinite(calibration.ms_per_field)) return null;
 const ms = max * calibration.ms_per_field; return {ms, warn: ms > timeout, machine: calibration.machine || 'unnamed machine'};
}
export function pathError(path) {
 if (!path.startsWith('/') || path.startsWith('//') || /[?\s#*\\\u0000-\u001f\u007f]/.test(path) || new TextEncoder().encode(path).length > 1024 || path.split('/').some(s=>s==='.' || s==='..') || /%(?![0-9a-f]{2})/i.test(path)) return 'Use an exact path starting with /, without a query, fragment or wildcards.';
 if (path.split('/').some(s => /[{}]/.test(s) && s !== '{id}')) return 'Only a whole {id} segment is supported.';
 return '';
}
export function countError(value) { return Number.isInteger(value) && value >= 0 && value <= 10000 ? '' : 'Use a whole number from 0 (inherit) to 10000.'; }
export function needsExpiry(p) { return p.url_field_overflow === 'prefix' || p.field_overflow === 'prefix_notify' || p.oversize_action === 'prefix'; }
export function defaultExpiry(now = new Date()) { return new Date(new Date(now).getTime() + 365 * 86400000).toISOString(); }
export function expiryText(p, policy, now = new Date()) {
 if (!needsExpiry(p)) return 'Raised field limits do not expire. Full inspection costs more CPU and RAM.';
 if (p.no_expiry) return 'This prefix exception never expires: later values or bytes remain unchecked until you remove it. A date prompts a review.';
 if (!p.expires_at) return 'Choose an expiry date (default 365 days) or explicitly choose no expiry. Prefix inspection leaves later values or bytes unchecked.';
 const left = new Date(p.expires_at) - new Date(now), end = policy === 'disable' ? 'inherit the broader saved policy' : 'keep applying and require review';
 return left <= 0 ? `Prefix exception expired: ${end}.` : `Prefix exception expires ${new Date(p.expires_at).toLocaleString()}: ${end}.` + (left <= 14 * 86400000 ? ' Expiry is within 14 days; review it now.' : ' Review the unchecked portion before expiry.');
}
export function applyRecommended(config, host) {
 config.hosts ||= {}; config.hosts[host] = {...config.hosts[host], url_field_overflow: 'block', field_overflow: 'block_notify', structured_oversize: 'reject', upload_oversize: 'reject'};
}
export function recommendationText(config, host, r) {
 const o = config.hosts?.[host] || {};
 const changes = Object.entries({url_field_overflow:'block', field_overflow:'block_notify', structured_oversize:'reject', upload_oversize:'reject'}).map(([k,v]) => `${k}: ${o[k] || 'inherit'} → ${v}`).join('\n');
 const paths = (r.paths || []).map(p => `${p.method} ${p.path} (${p.count} recorded)`).join('\n') || 'No rejected paths found in retained records; this is not proof of no impact.';
 return `Switch ${host} to recommended?\nExactly these host settings are saved:\n${changes}\n\nBody size, field count, mode and learning stay unchanged. Existing path overrides stay unchanged.\nObserved paths that would have been rejected in the last 7 days:\n${paths}\nOverflow: ${r.overflow_count || 0}; oversize: ${r.oversize_count || 0}.\nLast 7-day evidence begins ${r.since || 'at an unknown retained-log boundary'}. ${r.omitted_paths ? `${r.omitted_paths} additional paths omitted from the bounded view. ` : ''}Retained logs are incomplete; older or evicted requests may be missing. This is not a complete impact prediction. Nothing is applied until you confirm.`;
}
export function observationText(o) { return `${o.samples} samples · max URL ${o.url_fields}, body ${o.body_fields} fields · max body ${o.body_bytes} bytes · ${o.content_class || 'unknown content'} · last seen ${o.last_seen || 'unknown'}`; }
export function isLimitFinding(f) { return ['fields','body'].includes(f.limit_kind) || (f.rules || []).some(r=>[200004,200005].includes(Number(r.id))); }
export function findingBudget(f, prefix = false) {
 const body = f.limit_kind === 'body';
 return {method:f.method, path:f.path, url_max_fields:prefix ? 0 : proposedLimit(f.max_url_fields || 0), body_max_fields:prefix ? 0 : proposedLimit(f.max_body_fields || 0), url_field_overflow:prefix && !body ? 'prefix' : '', field_overflow:prefix && !body ? 'prefix_notify' : '', oversize_action:prefix && body ? 'prefix' : ''};
}

// All strings, including attacker-controlled observed paths, enter through textContent.
// Dependencies are the existing app's audited save/rebase flow and in-page dialog.
export function initLimitPolicy({api, getConfig, getHosts = () => null, save, ask, notice, onForm}) {
 const routeFor = h => getHosts()?.hosts?.find(r=>r.host===h)?.route || '';
 const effectiveFor = (c,h,p = {}) => effectiveLimits(c,h,p,routeFor(h));
 const $ = id => document.getElementById(id), value = id => $(id).value;
 const element = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
 const act = (text, fn, id) => { const b = element('button', text, 'ui small button'); b.type = 'button'; if (id) b.id = id; b.addEventListener('click', () => Promise.resolve().then(fn).catch(e => notice(e.message, true))); return b; };
 const local = iso => { const d = new Date(iso); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0,16); };
 const field = (parent, label, id, type = 'text') => { const box = element('div', undefined, 'field'); const l = element('label', label); l.htmlFor = id; const n = element('input'); n.id = id; n.type = type; box.append(l,n); parent.append(box); return n; };
 const select = (parent, label, id, options) => { const box = element('div', undefined, 'field'); const l = element('label', label); l.htmlFor = id; const n = element('select'); n.id = id; for (const [v,t] of options) n.add(new Option(t,v)); const hint = element('p', '', 'muted'); hint.id = id + '-hint'; box.append(l,n,hint); parent.append(box); n.addEventListener('input', () => { hint.textContent = POLICY_HINTS[n.value || 'inherit']; }); n.dispatchEvent(new Event('input')); return n; };
 let calibration = MEASURED_CALIBRATION, loaded = null, selectedHost = '', request = 0, editID = '', createdAt = '', draftEvidence = '';
 const card = element('div', undefined, 'card limits-card ui form'); card.id = 'limits-card'; card.append(element('h3','Path inspection budgets (path_budgets)'));
 card.append(element('p','Exact host + method + path only. {id} matches numeric, UUID, hex (16+ characters) or base62 (20+ characters) ID segments, not ordinary names. No other wildcards.'));
 const host = field(card, 'Host (host)', 'limits-host'); host.maxLength = 253;
 card.append(act('Load limits', () => loadHost(value('limits-host')), 'limits-refresh'));
 const status = element('p','','muted'); status.id = 'limits-status'; card.append(status);
 const evictions = element('p','','warn-text'); evictions.id = 'limits-evictions'; card.append(evictions);
 const list = element('div'); list.id = 'budget-list'; card.append(list);
 const add = act('Add path budget', () => openDraft(), 'budget-add'); add.disabled = true; card.append(add);
 const editor = element('div',undefined,'card'); editor.id = 'budget-editor'; editor.hidden = true; editor.append(element('h4','Review path budget'));
 const form = element('form',undefined,'ui form'); form.id = 'budget-form';
 const evidence = element('p','','muted'); evidence.id = 'budget-evidence'; form.append(evidence);
 const method = field(form,'HTTP method (method)','budget-method'); method.required = true; method.maxLength = 16; method.pattern = '[A-Z][A-Z\\-]{0,15}';
 const path = field(form,'Exact or ID-template path (path)','budget-path'); path.required = true; path.maxLength = 1024;
 form.append(element('p','Exact paths take precedence over matching ID templates. Coraza currently requires equal effective URL/body field maxima. Set both to the same larger value when needed; the server rejects unsupported combinations. Requests are never split or rewritten.','muted'));
 for (const [label,id] of [['URL field maximum (url_max_fields; 0 = inherit)','budget-url-max'],['Body field maximum (body_max_fields; 0 = inherit)','budget-body-max']]) { const n = field(form,label,id,'number'); n.min = '0'; n.max = '10000'; n.step = '1'; n.required = true; }
 // Field definitions are attached by the shared accessible disclosure below.
 select(form,'URL overflow (url_field_overflow)','budget-url-policy',[['','Inherit host/global'],['block','Reject overflow'],['prefix','Inspect first part']]);
 select(form,'Body field overflow (field_overflow)','budget-field-policy',[['','Inherit host/global'],['block_notify','Reject and report'],['prefix_notify','Inspect first fields and report']]);
 select(form,'Oversize body (oversize_action)','budget-oversize',[['','Inherit by content class'],['reject','Reject'],['prefix','Inspect first part']]);
 const effect = element('p','','muted'); effect.id = 'budget-effective'; const estimate = element('p'); estimate.id = 'path-limit-estimate'; form.append(effect,estimate);
 const expiry = field(form,'Prefix exception expires (expires_at)','budget-expiry','datetime-local');
 const neverLabel = element('label',''); const never = element('input'); never.type = 'checkbox'; never.id = 'budget-never'; neverLabel.append(never,' No expiry (no_expiry)'); form.append(neverLabel);
 const warning = element('p','','warn-text'); warning.id = 'budget-expiry-warning'; form.append(warning);
 const submit = element('button','Save path budget','ui primary button'); submit.type = 'submit'; form.append(submit, act('Cancel',()=>{editor.hidden=true;},'budget-cancel')); editor.append(form); card.append(editor);
 const observed = element('div'); observed.id = 'limit-observations'; card.append(element('h4','Observed requests and proposals'),element('p','Maxima and sample counts reset on plugin restart. Storage is bounded to 200 paths per host and 5000 total with LRU eviction. Missing traffic is not proof that a lower limit is safe.','muted'),observed);
 const recommend = act('Switch to recommended',async()=>{
  const h = selectedHost; if (!loaded || !h || h !== value('limits-host').trim().toLowerCase()) throw new Error('Load the host before reviewing a recommendation.');
  const revision = getConfig().revision, data = await api('api/limits?host=' + encodeURIComponent(h));
  if (!await ask(recommendationText(getConfig(), h, data.recommended || {}),'Save recommended')) return;
  if (getConfig().revision !== revision) throw new Error('Configuration changed during review. Load limits and review the recommendation again.');
  if (selectedHost !== h) throw new Error('Host changed during review. Load limits again.');
  await save(c=>applyRecommended(c,h)); renderList();renderEstimates();
 },'limits-recommend'); recommend.disabled=true; card.append(recommend,element('p','Recommended rejects URL/body overflow and oversized structured bodies/uploads on this host. Advantage: closes unchecked-input gaps. Cost: legitimate bulk traffic may fail; retained logs cannot predict all impact. Existing path overrides still apply.','muted'));
 $('hosts').append(card);
 function displayEstimate(target,max,timeout) {
  const r = timeEstimate(max,calibration,timeout);
  target.textContent = r ? `Body inspection time: ${Math.ceil(r.ms)} ms estimated (${max} body fields × ${calibration.ms_per_field} ms/field on ${r.machine}); about ${Math.ceil(calibration.ms_per_field * 1000)} ms per extra 1000 fields. ${r.warn ? 'This exceeds' : 'This is within'} body_timeout_ms (${timeout} ms). Field-only estimate, not a latency guarantee: large values and load cost extra; timeout is not hard engine cancellation.` : 'Body inspection time estimate unavailable; calibration could not be loaded.';
  target.className = r?.warn ? 'warn-text' : 'muted';
 }
 function updateHints() {
  for (const prefix of ['', 'host-']) for (const key of ['url-field-overflow','field-overflow','structured-oversize','upload-oversize']) { const n = $(prefix+key), hint = $(prefix+key+'-hint'); if(n && hint) hint.textContent=POLICY_HINTS[n.value || 'inherit']; }
 }
 function renderEstimates() {
  const c = getConfig(); if(!c)return; updateHints();
  displayEstimate($('global-limit-estimate'), Number(value('max-fields')) || c.max_fields || 1000, Number(value('body-timeout')) || c.body_timeout_ms);
  displayEstimate($('host-limit-estimate'), Number(value('host-max-fields')) || c.max_fields || 1000, Number(value('host-timeout')) || c.body_timeout_ms);
  const effective = effectiveFor(c,value('host-key').trim().toLowerCase());
  $('host-limit-inheritance').textContent = `Saved global → host: URL ${effective.url_max_fields}, body ${effective.body_max_fields} fields; URL ${effective.url_field_overflow}; body ${effective.field_overflow}; structured ${effective.structured_oversize}; upload ${effective.upload_oversize}. Empty options inherit global settings. Save the host to apply your draft.`;
 }
 function fillGlobal() { const c=getConfig(); for(const [id,k] of [['url-field-overflow','url_field_overflow'],['structured-oversize','structured_oversize'],['upload-oversize','upload_oversize']]) $(id).value=c[k] || (k==='url_field_overflow' ? (c.field_overflow==='block_notify'?'block':'prefix') : 'legacy'); renderEstimates(); }
 function fillHost(o = {}) { for(const [id,k] of [['host-url-field-overflow','url_field_overflow'],['host-structured-oversize','structured_oversize'],['host-upload-oversize','upload_oversize']]) $(id).value=o[k] || ''; renderEstimates(); }
 function budgetValue() {
  const p = {id:editID,host:selectedHost,method:value('budget-method').trim(),path:value('budget-path').trim(),url_max_fields:Number(value('budget-url-max')),body_max_fields:Number(value('budget-body-max')),url_field_overflow:value('budget-url-policy'),field_overflow:value('budget-field-policy'),oversize_action:value('budget-oversize'),created_at:createdAt || new Date().toISOString()};
  if (needsExpiry(p)) { p.no_expiry=never.checked; if(!p.no_expiry && expiry.value) p.expires_at=new Date(expiry.value).toISOString(); }
  return p;
 }
 function updateDraft() {
  const c=getConfig(); if(!c)return;
  path.setCustomValidity(pathError(path.value));
  for(const id of ['budget-url-max','budget-body-max'])$(id).setCustomValidity(countError(Number(value(id))));
  const p=budgetValue(), loose=needsExpiry(p); expiry.disabled=!loose || never.checked; expiry.required=loose && !never.checked; never.disabled=!loose;
  if(loose && !expiry.value)expiry.value=local(defaultExpiry());
  const active = !(c.expired_exceptions==='disable' && p.expires_at && new Date(p.expires_at)<=new Date());
  const e=effectiveFor(c,selectedHost,active?p:{});
  effect.textContent=`Effective global → host → path: URL ${e.url_max_fields}, body ${e.body_max_fields} fields; URL ${e.url_field_overflow}; body ${e.field_overflow}; structured ${e.structured_oversize}; upload ${e.upload_oversize}.`;
  warning.textContent=expiryText(budgetValue(),c.expired_exceptions); displayEstimate(estimate,e.body_max_fields,e.body_timeout_ms);
  for(const id of ['budget-url-policy','budget-field-policy','budget-oversize'])$(id+'-hint').textContent=POLICY_HINTS[value(id)||'inherit'];
 }
 form.addEventListener('input',updateDraft);form.addEventListener('change',updateDraft);
 function openDraft(p = {}, proof = '') {
  if(!selectedHost)throw new Error('Load an exact host first.');
  editID=p.id || '';createdAt=p.created_at || '';draftEvidence=proof;evidence.textContent=proof || 'New explicit path rule; no observation evidence selected.';
  method.value=p.method || 'POST';path.value=p.path || '/';$('budget-url-max').value=p.url_max_fields || 0;$('budget-body-max').value=p.body_max_fields || 0;
  $('budget-url-policy').value=p.url_field_overflow || '';$('budget-field-policy').value=p.field_overflow || '';$('budget-oversize').value=p.oversize_action || ''; never.checked=!!p.no_expiry;expiry.value=p.expires_at?local(p.expires_at):local(defaultExpiry());
  editor.hidden=false;updateDraft();editor.scrollIntoView({block:'nearest'});path.focus();
 }
 onForm('budget-form',async()=>{
  updateDraft();if(!form.checkValidity()){form.reportValidity();return;}
  const p=budgetValue(),text=`Save path budget for ${p.host}: ${p.method} ${p.path}?\nURL max ${p.url_max_fields || 'inherit'}; body max ${p.body_max_fields || 'inherit'}; URL ${p.url_field_overflow || 'inherit'}; body ${p.field_overflow || 'inherit'}; oversize ${p.oversize_action || 'inherit'}.\n${effect.textContent}\n${estimate.textContent}\n${warning.textContent}\n${draftEvidence}\nThis does not change request bytes, mode or learning. The server validates supported combinations.`;
  if(!await ask(text,'Save path budget'))return;
  const fresh=await save(c=>{c.path_budgets ||= []; if(!p.id){p.id=crypto.randomUUID();c.path_budgets.push(p);}else{const index=c.path_budgets.findIndex(x=>x.id===p.id);if(index<0)throw new Error('Path budget was removed. Reload before editing.');c.path_budgets[index]=p;}});
  if(fresh){editor.hidden=true;renderList();}
 });
 function renderList() {
  const c=getConfig(); if(!c)return;list.replaceChildren();
  for(const p of (c.path_budgets || []).filter(p=>p.host===selectedHost)) {
   const row=element('div',undefined,'limit-budget');const inactive=c.expired_exceptions==='disable' && p.expires_at && new Date(p.expires_at)<=new Date(),e=effectiveFor(c,selectedHost,inactive?{}:p);
   row.append(element('strong',`${p.method} ${p.path}`),element('p',`Effective URL ${e.url_max_fields}, body ${e.body_max_fields} fields · URL ${e.url_field_overflow} · body ${e.field_overflow} · structured ${e.structured_oversize} · upload ${e.upload_oversize}`),element('p',expiryText(p,c.expired_exceptions),'warn-text'));
   const time=element('p');displayEstimate(time,e.body_max_fields,e.body_timeout_ms);row.append(time,act('Edit',()=>openDraft(p)),act('Remove',async()=>{if(!await ask(`Remove path budget for ${p.host}: ${p.method} ${p.path}? This path inherits the host/global policies again.`,'Remove budget',true))return;await save(c=>{c.path_budgets=(c.path_budgets || []).filter(x=>x.id!==p.id);});renderList();}));list.append(row);
  }
  if(!list.children.length)list.append(element('p','No saved path budgets for this host.','muted'));
 }
 async function loadHost(input) {
  const h=input.trim().toLowerCase();if(!h || /[\s/*:]/.test(h))throw new Error('Enter an exact hostname without scheme, path or wildcard.');
  const token=++request;selectedHost=h;host.value=h;loaded=null;recommend.disabled=true;add.disabled=true;editor.hidden=true;status.textContent='Loading limits…';observed.replaceChildren();list.replaceChildren();evictions.textContent='';
  try {const data=await api('api/limits?host='+encodeURIComponent(h));if(token!==request)return;loaded=data;calibration=data.calibration?.ms_per_field>0?data.calibration:MEASURED_CALIBRATION;
   status.textContent=`Loaded ${h}. Observation maxima and sample counts reset on plugin restart. Recommendations use incomplete retained logs from the last 7 days.`;
   const n=data.observations?.evictions || 0;evictions.textContent=n ? `Warning: ${n} observation entries evicted (LRU); proposals may miss earlier maxima.` : 'No observation evictions reported; this does not prove complete traffic coverage.';
   for(const o of data.observations?.observations || []){const row=element('div',undefined,'limit-budget');row.append(element('strong',`${o.method} ${o.path}`),element('p',observationText(o)),act('Propose path budget',()=>openDraft({method:o.method,path:o.path,url_max_fields:proposedLimit(o.url_fields),body_max_fields:proposedLimit(o.body_fields)},observationText(o))));observed.append(row);}
   if(!observed.children.length)observed.append(element('p','No retained observations. No safe limit can be inferred.','muted'));
   add.disabled=false;recommend.disabled=false;renderList();renderEstimates();
  }catch(e){if(token===request){status.textContent='Could not load observations/recommendation: '+e.message;add.disabled=false;renderList();}throw e;}
 }
 host.addEventListener('input',()=>{loaded=null;selectedHost='';++request;recommend.disabled=true;add.disabled=true;editor.hidden=true;list.replaceChildren();observed.replaceChildren();evictions.textContent='';status.textContent='Host changed; load limits before editing.';});
 for(const prefix of ['', 'host-'])for(const key of ['url-field-overflow','field-overflow','structured-oversize','upload-oversize','max-fields'])$(prefix+key).addEventListener('input',renderEstimates);
 for(const id of ['body-timeout','host-timeout','host-key'])$(id).addEventListener('input',renderEstimates);
 return {fillGlobal,fillHost,renderEstimates,renderList,openFinding:async(h,f,prefix=false)=>{await loadHost(h);openDraft(findingBudget(f,prefix),`Learning finding: ${f.count} samples; max URL ${f.max_url_fields || 'unknown'}, body ${f.max_body_fields || 'unknown'} fields; max body ${f.max_body_bytes || 'unknown'} bytes; last seen ${f.last_seen || 'unknown'}. Review maxima and supported equal URL/body caps before saving. A path field limit does not raise the body byte limit.`);}};
}
