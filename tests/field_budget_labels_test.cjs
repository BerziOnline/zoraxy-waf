const assert=require('node:assert/strict'),fs=require('node:fs');
(async()=>{
 const source=fs.readFileSync('internal/admin/web/field-budget.js','utf8');const m=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
 const results=[];const test=(name,fn)=>{try{fn();results.push({name,pass:true})}catch(e){results.push({name,pass:false,error:e.message})}};
 const v={host:'app.example',method:'POST',path:'/bulk',n:2000,observed_max:1450,existing:1000,existing_url:1000,existing_body:1000,cost:{source:'measured',ms_per_field:.375},cost_line:'≈ 750 ms per request on this machine (0.375 ms per field, measured from your traffic)',help:'Any client can send that many fields.'};
 test('covered label',()=>assert.equal(m.budgetLabel(v),'Check all fields here (up to 2000)'));
 test('list and confirmation never quote an unmeasured duration',()=>{const info={...v,observed_max:8000,cap:2000,cost:{source:'estimate',ms_per_field:.5},warning:'8000 fields ≈ 4 s',help:'≈ 1000 ms'};const words=m.occurrenceText(info);assert.equal(words.cost,'No time estimate from traffic on this device yet.');assert.match(words.warning,/8000 fields/);assert.doesNotMatch(Object.values(words).join(' ')+m.budgetConfirmation({},info),/≈|\d+ (?:ms|s)\b/)});
 test('no borrowed device estimate',()=>{const text=m.budgetConfirmation({}, {...v,cost:{source:'estimate',ms_per_field:.5},help:'Each request may use ≈ 1000 ms of CPU.'});assert.match(text,/No time estimate from traffic on this device yet\./);assert.doesNotMatch(text,/\d+ ms/)});
 test('cut body never claims all fields',()=>{assert.equal(m.budgetLabel({...v,observed_max_incomplete:true,byte_limit:65536}),'Check up to 2000 fields here');assert.equal(m.budgetLabel({...v,byte_limit:65536}),'Check up to 2000 fields here')});
 test('no null cost in help',()=>{const c={path_budgets:[{id:'p',host:v.host,method:v.method,path:v.path,url_max_fields:3000,body_max_fields:1000}]};const text=m.budgetConfirmation(c,{...v,cost:{}});assert.ok(!text.includes('null'));assert.match(text,/Any client can send that many fields to this path/)});
 test('over-cap label',()=>assert.equal(m.budgetLabel({...v,observed_max:6400}),'Check up to 2000 fields here'));
 test('asymmetric confirmation tells actual save and no empty lines',()=>{const c={path_budgets:[{id:'p',host:v.host,method:v.method,path:v.path,url_max_fields:3000,body_max_fields:1000}]};const text=m.budgetConfirmation(c,v);assert.match(text,/URL limit 3000 and body limit 1000 become 3000/);assert.ok(!text.includes('\n\n'));assert.match(text,/1125 ms/);m.raiseBudget(c,v);assert.equal(c.path_budgets[0].body_max_fields,3000)});
 test('action uses primary and separates already checked',()=>{assert.match(source,/classList\.toggle\('primary'/);assert.match(source,/aria-disabled/)});
 test('path approval wording',()=>assert.ok(!source.includes('expired prefix approval')));
 test('learning fallback retained',()=>assert.match(fs.readFileSync('internal/admin/web/app.js','utf8'),/acts\.push\(hostLink\('Partial field checks for this address ›'/));
 console.log(JSON.stringify({results}));if(results.some(x=>!x.pass))process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1});
