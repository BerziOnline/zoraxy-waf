// Unit test for rebase() in app.js: node tests/rebase_test.cjs
'use strict';
const fs = require('fs'), path = require('path'), assert = require('assert');
const src = fs.readFileSync(path.join(__dirname, '../internal/admin/web/app.js'), 'utf8');
const start = src.indexOf('function rebase('), end = src.indexOf('\n}\n', start) + 2;
assert(start > 0, 'rebase() not found');
const rebase = new Function(src.slice(start, end) + '\nreturn rebase;')();
const sinkA = {id: 'a', name: 'chat', url: 'https://x/hooks/1'}, sinkB = {id: 'b', name: 'hook', url: 'https://y'};
const base = {mode: 'learn', hosts: {'h.example': {mode: 'learn', max_body_kb: 0}}, alerts: {sinks: [sinkA]}, exceptions: [{id: 'e1', rule_id: 1}]};
const clone = v => structuredClone(v);
// Disjoint changes: my receiver, their host switch.
let mine = clone(base); mine.alerts.sinks.push(sinkB);
let theirs = clone(base); theirs.hosts['h.example'].mode = 'block';
let r = rebase(base, mine, theirs);
assert(!r.conflict && r.config.alerts.sinks.length === 2 && r.config.hosts['h.example'].mode === 'block', JSON.stringify(r));
// Both add different exceptions: both kept.
mine = clone(base); mine.exceptions.push({id: 'e2', rule_id: 2});
theirs = clone(base); theirs.exceptions.push({id: 'e3', rule_id: 3});
r = rebase(base, mine, theirs);
assert(!r.conflict && r.config.exceptions.map(x => x.id).join() === 'e1,e3,e2', JSON.stringify(r));
// I remove one they did not touch: removed. I remove one they changed: conflict.
mine = clone(base); mine.exceptions = [];
r = rebase(base, mine, clone(base));
assert(!r.conflict && r.config.exceptions.length === 0, JSON.stringify(r));
theirs = clone(base); theirs.exceptions[0].rule_id = 9;
r = rebase(base, mine, theirs);
assert(r.conflict === 'exceptions › e1', JSON.stringify(r));
// The same field changed on both sides: conflict named by its path.
mine = clone(base); mine.hosts['h.example'].max_body_kb = 48;
theirs = clone(base); theirs.hosts['h.example'].max_body_kb = 16;
r = rebase(base, mine, theirs);
assert(r.conflict === 'hosts › h.example › max_body_kb', JSON.stringify(r));
// Expiry: I let an exception never expire (date removed, flag added), they change its reason: both kept.
const dated = {...base, exceptions: [{id: 'e1', rule_id: 1, reason: 'old', expires_at: '2027-01-01T00:00:00Z'}]};
mine = clone(dated); delete mine.exceptions[0].expires_at; mine.exceptions[0].no_expiry = true;
theirs = clone(dated); theirs.exceptions[0].reason = 'new';
r = rebase(dated, mine, theirs);
assert(!r.conflict && r.config.exceptions[0].no_expiry === true && !('expires_at' in r.config.exceptions[0]) && r.config.exceptions[0].reason === 'new', JSON.stringify(r));
// Both change the expiry of the same exception: conflict, nothing merged silently.
theirs = clone(dated); theirs.exceptions[0].expires_at = '2028-01-01T00:00:00Z';
r = rebase(dated, mine, theirs);
assert(r.conflict === 'exceptions › e1 › expires_at', JSON.stringify(r));
// The global setting and the mail server merge like any other field.
mine = clone(base); mine.expired_exceptions = 'disable';
theirs = clone(base); theirs.alerts.smtp = {host: 'smtp.example.com', port: 587};
r = rebase(base, mine, theirs);
assert(!r.conflict && r.config.expired_exceptions === 'disable' && r.config.alerts.smtp.host === 'smtp.example.com', JSON.stringify(r));
// A concurrent deletion must not silently discard a local extension/edit.
mine = clone(dated); mine.exceptions[0].expires_at = '2028-01-01T00:00:00Z';
theirs = clone(dated); theirs.exceptions = [];
r = rebase(dated, mine, theirs);
assert(r.conflict === 'exceptions › e1', JSON.stringify(r));
// The same rule applies to mail receivers, which are also keyed by id.
mine = clone(base); mine.alerts.sinks[0].name = 'new name';
theirs = clone(base); theirs.alerts.sinks = [];
r = rebase(base, mine, theirs);
assert(r.conflict === 'alerts › sinks › a', JSON.stringify(r));
console.log('rebase ok');
