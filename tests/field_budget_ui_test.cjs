const assert=require('node:assert/strict'),fs=require('node:fs');
(async()=>{
 const code=fs.readFileSync('internal/admin/web/field-budget.js','utf8');
 const m=await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
 const v={host:'reports.example',method:'POST',path:'/api/import/customer-a/rows',n:2000,existing:1000};
 const c={revision:3,path_budgets:[]};
 Object.defineProperty(globalThis.crypto,'randomUUID',{value:undefined});
 m.raiseBudget(c,v,'2026-11-23T10:00:00Z');
 assert.equal(c.path_budgets.length,1);assert.equal(c.path_budgets[0].body_max_fields,2000);assert.equal(c.path_budgets[0].url_max_fields,2000);assert.equal(c.path_budgets[0].path,v.path);assert.equal(c.path_budgets[0].expires_at,undefined,'raised numeric limits follow existing no-expiry default');
 m.raiseBudget(c,v);assert.equal(c.path_budgets.length,1);
 c.path_budgets[0].body_max_fields=c.path_budgets[0].url_max_fields=4000;m.raiseBudget(c,v);assert.equal(c.path_budgets[0].body_max_fields,4000);
 assert.equal(m.budgetLabel({...v,existing:4000}),'All fields up to 2000 are already checked here');
 assert.equal(m.budgetLabel(v),'Check all fields here (up to 2000)');
 assert.equal(m.budgetLabel({...v,existing:4000,checking:false}),'Field budget up to 2000 is saved here; inspection is off');
 const expired={expired_exceptions:'disable',path_budgets:[{id:'expired',host:v.host,method:v.method,path:v.path,body_max_fields:1500,url_max_fields:1500,field_overflow:'prefix_notify',created_at:'2020-01-01T00:00:00Z',expires_at:'2021-01-01T00:00:00Z'}]};
 m.raiseBudget(expired,v,'2026-11-23T10:00:00Z');assert.equal(expired.path_budgets[0].body_max_fields,2000);assert.equal(expired.path_budgets[0].field_overflow,undefined);assert.equal(expired.path_budgets[0].expires_at,undefined);
 assert.throws(()=>m.raiseBudget(c,{...v,path:'/api/{id}'}));
 console.log('field budget UI assertions passed');
})().catch(e=>{console.error(e);process.exitCode=1});
