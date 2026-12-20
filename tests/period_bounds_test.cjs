'use strict';
// Period presets and custom bounds of the Events tab (periodBounds in app.js).
// Only the checked-in function is evaluated, with fixed inputs and clock.
const test = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs');
const app = fs.readFileSync('internal/admin/web/app.js', 'utf8');
const src = app.match(/^function periodBounds\([^]*?^\}/m)?.[0];
const H = 36e5, D = 864e5;
function bounds(p, {now, hours = [], days = [], inputs = {}, exact = null}) {
  const real = Date.now;
  Date.now = () => now;
  try {
    return new Function('historyBuckets', 'val', 'periodExact', `${src};return periodBounds`)({hours, days}, id => inputs[id] || '', exact)(p);
  } finally { Date.now = real; }
}
const iso = t => new Date(t).toISOString();
// Server days start at 23:00 UTC (its midnight in CET); the browser's zone does not matter.
const d0 = Date.parse('2026-12-20T23:00:00Z') - D; // today on the server
const days = Array.from({length: 30}, (_, i) => iso(d0 - (29 - i) * D));
const h23 = Date.parse('2026-12-20T09:00:00Z');
const hours = Array.from({length: 24}, (_, i) => iso(h23 - (23 - i) * H));

test('function found', () => assert.ok(src, 'periodBounds in app.js'));

test('presets follow the server buckets', () => {
  const now = d0 + 10 * H;
  assert.equal(bounds('today', {now, days}).since, iso(d0));
  assert.equal(bounds('7d', {now, days}).since, iso(d0 - 6 * D));
  assert.equal(bounds('30d', {now, days}).since, iso(d0 - 29 * D));
  assert.equal(bounds('24h', {now: h23 + H / 2, hours}).since, hours[0]);
  assert.equal(bounds('1h', {now}).since, iso(now - H));
  assert.deepEqual(bounds('', {now}), {});
});

test('presets move on when the day or hour has passed since the buckets were read', () => {
  const later = d0 + D + 2 * H; // the next server day
  assert.equal(bounds('today', {now: later, days}).since, iso(d0 + D));
  assert.equal(bounds('7d', {now: later, days}).since, iso(d0 - 5 * D));
  assert.equal(bounds('24h', {now: h23 + 2 * H + 600e3, hours}).since, hours[2]);
  assert.equal(bounds('24h', {now: h23 + 30 * H, hours}).since, iso(h23 + 7 * H));
});

test('edge cases: no buckets, few days, a clock behind the last bucket', () => {
  const now = Date.parse('2026-12-20T10:30:00Z');
  const local = back => { const d = new Date(now); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - back); return d.toISOString(); };
  assert.equal(bounds('today', {now}).since, local(0), 'without buckets: local midnight');
  assert.equal(bounds('30d', {now}).since, local(29));
  const h = new Date(now); h.setMinutes(0, 0, 0);
  assert.equal(bounds('24h', {now}).since, iso(+h - 23 * H));
  const few = days.slice(-3); // a young instance: three server days
  assert.equal(bounds('7d', {now: d0 + H, days: few}).since, iso(d0 - 6 * D), 'counted on from the oldest known day');
  assert.equal(bounds('today', {now: d0 - H, days}).since, iso(d0), 'a clock behind the last bucket keeps it');
  assert.equal(bounds('24h', {now: h23 - H, hours}).since, hours[0]);
});

test('custom: exact link bounds per field, typed minutes otherwise', () => {
  // Autumn clock change: 02:00 local exists twice; the link keeps its exact instants.
  const exact = {since: ['2026-10-25T02:00', '2026-10-25T01:00:00.000Z'], before: ['2026-10-25T03:00', '2026-10-25T02:00:00.000Z']};
  const inputs = {'filter-since': '2026-10-25T02:00', 'filter-until': '2026-10-25T03:00'};
  assert.deepEqual(bounds('custom', {now: 0, inputs, exact}), {since: '2026-10-25T01:00:00.000Z', before: '2026-10-25T02:00:00.000Z'});
  const typed = bounds('custom', {now: 0, inputs: {...inputs, 'filter-until': '2026-10-25T05:00'}, exact});
  assert.equal(typed.since, '2026-10-25T01:00:00.000Z', 'the unchanged From keeps its exact bound');
  assert.equal(typed.before, new Date('2026-10-25T05:00').toISOString());
  assert.deepEqual(bounds('custom', {now: 0, inputs: {}}), {since: '', before: ''});
});
