const assert = require('node:assert/strict');
const fs = require('node:fs');
(async () => {
 const source = fs.readFileSync(require('node:path').join(__dirname,'../internal/admin/web/field-policy.js'),'utf8');
 const {effectiveFields,fieldImpact,partialDescription} = await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
 const c={max_fields:2500,field_overflow:'block_notify',hosts:{'api.example':{max_fields:5000,field_overflow:'prefix_notify'},'own.example':{mode:'inherit'}}};
 assert.deepEqual(effectiveFields(c,'api.example'),{limit:5000,policy:'prefix_notify'});
 assert.deepEqual(effectiveFields(c,'alias.example','api.example'),{limit:5000,policy:'prefix_notify'});
 assert.deepEqual(effectiveFields(c,'own.example','api.example'),{limit:2500,policy:'block_notify'});
 assert.deepEqual(effectiveFields({},'new.example'),{limit:1000,policy:'prefix_notify'});
 assert.match(fieldImpact(4800,'prefix_notify','block',false),/original request still reaches/);
 assert.match(fieldImpact(1000,'block_notify','learn',false),/does not restart learning/);
 assert.match(fieldImpact(1000,'block_notify','off',true),/Inspection is off/);
 assert.match(fieldImpact(1000,'block_notify','block',false),/notifications are off/);
 assert.equal(partialDescription({partial:'fields',field_limit:4800}),'fields behind the first 4800 not inspected');
 assert.equal(partialDescription({partial:'fields'}),'fields beyond the inspection limit not inspected');
 assert.doesNotMatch(partialDescription({partial:'fields',inspection_limit:'json_memory'}),/1000|fields behind/);
 console.log('field-policy UI semantics passed');
})().catch(e=>{console.error(e);process.exitCode=1});
