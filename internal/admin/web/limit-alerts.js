'use strict';
export const LIMIT_MESSAGE_CAP = 200;
export function limitAlertValues(a) {
 return {limit_block_delivery:a.limit_block_delivery || 'first_then_summary',limit_alert_window_minutes:a.limit_alert_window_minutes || 15,limit_partial_alerts:a.limit_partial_alerts ?? true,learning_limit_alerts:a.learning_limit_alerts ?? true};
}
export function limitAlertWarning(a) {
 if (!a.sinks?.length) return 'Limit blocks cannot be reported: no e-mail address or webhook configured.';
 return a.enabled ? '' : 'Limit blocks cannot be reported: alert delivery is disabled.';
}
export function deliveryHint(value) {
 if(value==='first_then_summary')return 'You learn about it within a minute; repeats arrive bundled with exact counts. No mail flood during attacks.';
 if(value==='every_block')return `One message per blocked request. An attack can send hundreds of messages and your mail provider may throttle you; above ${LIMIT_MESSAGE_CAP} per minute the rest is bundled automatically.`;
 throw new Error('Unsupported limit report delivery.');
}
export function initLimitAlerts(doc = document) {
 const $=id=>doc.getElementById(id);
 function hints(){
  $('limit-delivery-hint').textContent=deliveryHint($('limit-block-delivery').value);
  $('limit-partial-hint').textContent=$('limit-partial-alerts').checked?'You also hear about requests that passed only partly inspected.':'Those gaps then only appear in the dashboard and the report.';
  $('learning-limit-hint').textContent=$('learning-limit-alerts').checked?'You also hear about requests that would be blocked after learning.':'Those findings then only appear in the dashboard and the report.';
 }
 for(const id of ['limit-block-delivery','limit-partial-alerts','learning-limit-alerts'])$(id).addEventListener('change',hints);
 return {
  fill(a){const v=limitAlertValues(a);$('limit-block-delivery').value=v.limit_block_delivery;$('limit-alert-window').value=v.limit_alert_window_minutes;$('limit-partial-alerts').checked=v.limit_partial_alerts;$('learning-limit-alerts').checked=v.learning_limit_alerts;hints();this.warning(a);},
  read(){return {limit_block_delivery:$('limit-block-delivery').value,limit_alert_window_minutes:Number($('limit-alert-window').value),limit_partial_alerts:$('limit-partial-alerts').checked,learning_limit_alerts:$('learning-limit-alerts').checked};},
  warning(a){for(const id of ['limit-delivery-warning','limit-overview-warning']){const n=$(id);n.textContent=limitAlertWarning(a);n.hidden=!n.textContent;}}
 };
}
