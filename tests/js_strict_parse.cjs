// Full syntax check of the UI modules: node tests/js_strict_parse.cjs
// Plain `node --check` uses V8's lazy preparser and misses early errors inside
// functions (a const declared twice in one function); the browser then refuses
// the whole module and the page stays at "Loading…". --no-lazy compiles every
// function eagerly and reports them.
'use strict';
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'waf-js-'));
let bad = 0;
for (const f of fs.readdirSync(path.join(__dirname,'../internal/admin/web')).filter(f=>f.endsWith('.js'))) {
  const copy = path.join(dir, f.replace(/\.js$/, '.mjs'));
  fs.copyFileSync(path.join(__dirname, '../internal/admin/web', f), copy);
  const r = spawnSync(process.execPath, ['--no-lazy', '--check', copy], {encoding: 'utf8'});
  if (r.status !== 0) { bad++; console.error(`${f}:\n${(r.stderr || '').split('\n').slice(0, 4).join('\n')}`); }
}
fs.rmSync(dir, {recursive: true, force: true});
if (bad) process.exit(1);
console.log('js parse ok');
