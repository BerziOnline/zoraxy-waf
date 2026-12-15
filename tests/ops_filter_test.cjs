const fs=require('node:fs'),assert=require('node:assert/strict');
const html=fs.readFileSync('internal/admin/web/index.html','utf8');
assert.ok(!/<select id="filter-action"/.test(html),'duplicate result dropdown');
assert.match(html,/data-chip="too_large"/);
console.log('single result filter passed');
