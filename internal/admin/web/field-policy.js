'use strict';
export const DEFAULT_FIELD_LIMIT = 1000;
export const FIELD_POLICY_LABEL = {prefix_notify: 'Check first fields, report', block_notify: 'Reject and report'};
export function effectiveFields(config, host, route = '') {
 const own = config.hosts?.[host], routed = config.hosts?.[route];
 const o = own || routed || {};
 return {limit: o.max_fields || config.max_fields || DEFAULT_FIELD_LIMIT, policy: o.field_overflow || config.field_overflow || 'prefix_notify'};
}
export function fieldImpact(limit, policy, mode, alertsReady) {
 const outcome = mode === 'off' ? 'Inspection is off; this policy takes effect when inspection is enabled.' : policy === 'block_notify' ? `Above ${limit} body fields: blocking hosts reject (400); learning/report hosts record instead. This does not restart learning.` : `Body fields after the first ${limit} are not inspected; the original request still reaches the service unless another rule blocks it.`;
 return outcome + (alertsReady ? ' Notifications use the saved alert receivers.' : ' Events are recorded, but notifications are off: under Settings › Notifications, enable alerts and save a receiver.');
}
export function partialDescription(ev) {
 if (ev.inspection_limit === 'json_memory') return 'JSON expansion exceeded the inspection memory budget';
 if (ev.inspection_limit === 'json_depth') return 'JSON nesting exceeded the inspection depth budget';
 if (ev.partial === 'fields') return ev.field_limit > 0 ? `fields behind the first ${ev.field_limit} not inspected` : 'fields beyond the inspection limit not inspected';
 return 'body partly inspected';
}
