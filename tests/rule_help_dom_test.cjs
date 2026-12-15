const assert=require('node:assert/strict');
const el=(tag,text='',cls='')=>({tag,text,cls,children:[],dataset:{},append(...v){this.children.push(...v)},addEventListener(){}});
const nodes=n=>typeof n==='string'?[]:[n,...n.children.flatMap(nodes)];const text=n=>typeof n==='string'?n:[n.text,...n.children.map(text)].join(' ');
(async()=>{
 const {assessFinding,findingHelp,exceptionLoss,exceptionActionLabel}=await import('../internal/admin/web/rule-help.js');
 const facts={942100:{family:'sqli'},920420:{family:'protocol'},932125:{family:'rce'}};
 const evidence={samples:2,scored_samples:2,local_samples:2,local_clients:2,clients:2,login_samples:2,days:2,max_score:5,families:['sqli'],facts_available:true,multi_family:false,unknown_family:false,protocol_only:false,first_seen:'2026-11-16T12:00:00Z',last_seen:'2026-11-18T12:00:00Z'};
 const auth={host:'authentik.example',method:'GET',path:'/flow',mode:'learn',rules:[{id:942100,argument:'state'},{id:942100,argument:'code_challenge'}],count:2,local:2,with_login:2,client_count:2,blocking_threshold:5,evidence};
 const render=f=>findingHelp(f,facts,{el,openOutside(){},showEvents(){}});
 const authHelp=render(auth),authText=text(authHelp),mm=render({...auth,host:'mm.example',path:'/api/v4/posts',method:'POST',rules:[{id:932125,argument:'json.message'},{id:942100,argument:'json.message'}],evidence:{...evidence,multi_family:true,families:['sqli','rce']}});
 const protocol={...auth,local:0,rules:[{id:920420}],evidence:{...evidence,local_samples:0,local_clients:0,families:['protocol'],protocol_only:false}};
 const unknown=assessFinding({...auth,with_login:2,evidence:{...evidence,unknown_multi_family:true,multi_family:false}},facts);
 const assertUpload=()=>assert.match(require('node:fs').readFileSync('internal/admin/web/index.html','utf8'),/counted under “Passed partly inspected” and in the report totals; no alert is sent/);
 let failures=0;const checks=[['upload totals wording',assertUpload],
 ['app not stored values',()=>{assert.ok(!text(mm).includes('read json.message in'));assert.match(text(mm),/not stored.*stored requests show when.*app|not stored.*stored requests show when.*Mattermost/)}],
 ['stored client claims',()=>{const t=text(render(protocol));assert.ok(!t.includes('Compare the request headers in the stored events'));assert.match(t,/User-Agent and Content-Type may be stored; both are claimed by the client/)}],
 ['stored source named',()=>assert.match(authText,/In 2 stored requests/)],
 ['friendly family label',()=>assert.match(authText,/Only one kind of rule matched \(SQL injection\)/)],
 ['learning score honest',()=>{assert.ok(!authText.includes('blocks at 5'));assert.match(authText,/Learning:.*not blocked/)}],
 ['grouped exception loss',()=>{assert.equal(nodes(authHelp).filter(n=>n.cls==='exception-protection').length,1);assert.match(authText,/If saved, rule 942100 stops checking state and code_challenge/)}],
 ['stored protocol proof required',()=>assert.equal(assessFinding(protocol,facts).label,'Check')],
 ['mixed family reason honest',()=>{assert.equal(unknown.label,'Check');assert.equal(unknown.primary,'');assert.ok(unknown.reasons.some(r=>r.startsWith('mixed:')));}],
 ['fallback truth',()=>assert.match(text(render({rules:[{id:942100}]})),/No stored evidence for this exception\./)],
 ['counter disagreement named',()=>assert.match(text(render({...auth,evidence:{...evidence,local_samples:1}})),/Lifetime.*2.*stored requests.*1/)],
 ['distinct rule action count',()=>assert.equal(exceptionActionLabel(auth.rules),'Exceptions for rule 942100 ›')],
 ['actual exception scope',()=>{const loss=exceptionLoss({...auth,exception_path:'/if/flow/*',exception_arguments:['json.*.state','json.*.code_challenge']})[0];assert.match(loss,/checking json\.\*\.state and json\.\*\.code_challenge on GET \/if\/flow\/\* for/);assert.equal(exceptionLoss(auth,[]).length,0)}],
 ['dialog lifetime labelled',()=>assert.ok(require('node:fs').readFileSync('internal/admin/web/app.js','utf8').includes('`Lifetime totals for this decision: ${fmt(f.count)}'))],
 ['no guessed value location',()=>{const result=assessFinding({...auth,local:0,evidence:{...evidence,local_samples:0,local_clients:0,name_only:true,plain_names:false,locations:['field name']}},facts);assert.equal(result.label,'Check');assert.ok(!result.reasons.join(' ').includes('Internet value matches'))}],
 ['mode-specific score text',()=>{for(const mode of ['learn','report','off','unknown','block']){const t=text(render({...auth,mode}));assert.equal(t.includes('A request is blocked from score 5 on.'),mode==='block');assert.equal(t.includes('Learning: requests are not blocked now'),mode==='learn');assert.equal(t.includes('Report only: requests are not blocked.'),mode==='report');assert.equal(t.includes('Inspection is off now.'),mode==='off')}}],
 ['score retained in ordered reasons',()=>{const r=assessFinding({...auth,count:4,local:4,evidence:{...evidence,samples:2,local_clients:1,unknown_family:true}},facts).reasons;assert.match(r[0],/^Evidence incomplete/);assert.ok(r[r.length-1].startsWith('Score'));assert.equal(new Set(r).size,r.length)}]
 ];for(const [name,check]of checks){try{check();console.log('PASS '+name)}catch(e){failures++;console.log('FAIL '+name+': '+e.message)}}assert.equal(failures,0);
})().catch(e=>{console.error(e);process.exitCode=1});
