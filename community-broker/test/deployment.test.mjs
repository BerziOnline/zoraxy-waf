import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('Free preparation is opt-in, disabled, SQLite-only and does not override CPU budget', async () => {
 const base=JSON.parse(await readFile('wrangler.jsonc','utf8'));
 const free=JSON.parse(await readFile('wrangler.free.jsonc','utf8'));
 assert.equal(base.workers_dev,false);
 assert.equal(free.workers_dev,true);
 assert.deepEqual({...base,workers_dev:true},free);
 for(const cfg of [base,free]) {
  assert.equal(cfg.vars.ENABLED,'false');
  assert.equal(Object.hasOwn(cfg,'limits'),false);
  assert.equal(cfg.preview_urls,false);
  assert.equal(cfg.observability.enabled,false);
  assert.equal(cfg.logpush,false);
  assert.deepEqual(cfg.migrations,[{tag:'v1',new_sqlite_classes:['Intake']}]);
  assert.deepEqual(cfg.durable_objects.bindings,[{name:'INTAKE',class_name:'Intake'}]);
  assert.equal(Object.hasOwn(cfg,'account_id'),false);
  assert.equal(Object.hasOwn(cfg,'routes'),false);
 }
});
