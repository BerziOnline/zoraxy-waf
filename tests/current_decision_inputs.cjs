'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs');
// Only checked-in functions are evaluated; no event or network input is executable.
const app=fs.readFileSync('internal/admin/web/app.js','utf8');
test('changing either display filter invalidates an older event read',()=>{
 const line=app.split('\n').find(l=>l.includes("['group-similar','hide-scanners']")&&l.includes('addEventListener'));
 const handlers={};const result=new Function('$',`let filterGeneration=0;function refreshEvents(apply){if(apply)filterGeneration++;return Promise.resolve()};${line};return ()=>filterGeneration;`)(id=>({addEventListener:(_,fn)=>handlers[id]=fn}));
 handlers['group-similar']();assert.equal(result(),1);handlers['hide-scanners']();assert.equal(result(),2);
});
test('opening an event reads current findings for its decision',async()=>{
 const src=app.match(/^async function suggestions\([^]*?^\}/m)?.[0];assert.ok(src,'event detail decision entry point');
 const current=[{host:'a.example'}],row={host:'a.example',rule_id:933210};let fresh=false,assessed=false;
 const api=async path=>{if(path==='api/hosts'){fresh=true;return {hosts:current}}assert.equal(path,'api/events/one/suggestions');return [row]};
 const {assessFinding}=await import('../internal/admin/web/rule-help.js');
 const f={app_context:'mattermost',count:1,rules:[{id:931120,argument:'json.message'}],evidence:{samples:1,rfi_value_spaces:true}};
 const resolve=(hosts,suggestion)=>{assert.equal(fresh,true,'host data refreshed before assessment');assert.equal(hosts,current);assert.equal(suggestion,row);assessed=true;return f};
 const run=new Function('api','resolveFinding','allowRequest','$','addressKind','assessFinding','findingInput','uncheckable',`const config={revision:1},hostsData={hosts:[]},ruleFacts={},FIELD_LIMIT_RULES=[],el=null,button=null;${src};return suggestions`)(api,resolve,options=>options.legitimate,()=>({querySelector:()=>null}),()=>null,assessFinding,input=>input,()=>'');
 const recommendation=()=>run({id:'one'},{isConnected:true},{});
 assert.equal(await recommendation(),true);assert.ok(assessed);
 f.status='dismissed';assert.equal(await recommendation(),false,'marked as attack is not a legitimate profile match');
 f.status='open';f.evidence.multi_family=true;assert.equal(await recommendation(),false,'multiple attack families outweigh the profile match');
});
test('applied profile label discloses modified and inactive states, without a version',()=>{
 const helper=app.match(/^function appliedProfileLabel\([^]*?^\}/m)[0];
 const label=new Function(`${helper};return appliedProfileLabel`)();
 assert.equal(label({name:'Example',version:2,modified:true,inactive:true}),'Example · modified · inactive');
});
test('extension refuses a changed address revision before mutating it',async()=>{
 const mod=await import('../internal/admin/web/limit-policy.js');const row={id:'one',expires_at:'2027-01-01T00:00:00Z'},c={revision:2,path_budgets:[row]};assert.throws(()=>mod.extendAddress(c,'one',1),/Settings changed/);assert.equal(row.expires_at,'2027-01-01T00:00:00Z');
});
