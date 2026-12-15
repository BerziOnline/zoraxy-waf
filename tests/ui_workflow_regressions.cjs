const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync(path.join(__dirname,'../internal/admin/web/app.js'),'utf8');
(async()=>{
 let handler,previews=0;const notices=[];const nodes=new Map();const $=id=>{if(!nodes.has(id))nodes.set(id,{});return nodes.get(id)};
 const start=src.indexOf("onForm('host-form',"),end=src.indexOf("\n$('host-methods').",start);
 assert.ok(start>=0&&end>start);
 const ctx={hostValues:()=>({mode:'block',methods:[]}),changedHostValues:()=>({mode:'block'}),onForm:(_,fn)=>{handler=fn},val:id=>({'host-key':'shop.example','host-mode':'block','host-profile':'mattermost'}[id]||''),num:()=>0,capabilities:{paranoia_levels:true},formMethods:()=>[],methodsLabel:()=>'',MODE_LABEL:{block:'Block'},save:async()=>{notices.push('refresh failed');return false},$,openProfile:async()=>{previews++},notice:s=>notices.push(s)};
 ctx.aliasRoute=()=>''; // shop.example is a primary host, not an alias.
 vm.runInNewContext(src.slice(start,end),ctx);await handler();assert.equal(previews,0,'must not open profile review after a failed refresh');assert.deepEqual(notices,['refresh failed']);
 const reportLine=src.split('\n').find(l=>l.startsWith("$('report-send').addEventListener"));let report;
 vm.runInNewContext(reportLine,{$:()=>({addEventListener:(_,fn)=>report=fn}),api:async()=>({sent:1,total:1,error:'One recipient refused',stats:{}}),renderAlertStats:()=>{},notice:(text,error)=>{assert.equal(error,true);assert.match(text,/refused/);}});
 await report();
 for (const result of [{sent:2,total:3,error:'One address refused'}, {sent:3,total:3,error:''}]) {
  let message,failed;vm.runInNewContext(reportLine,{$:()=>({addEventListener:(_,fn)=>report=fn}),api:async()=>({...result,count_unit:'address_or_webhook',stats:{}}),renderAlertStats:()=>{},notice:(text,error)=>{message=text;failed=error}});
  await report();assert.match(message,/e-mail addresses or webhooks/);assert.doesNotMatch(message,/receivers|at least part/);assert.equal(failed,!!result.error);if(result.error)assert.match(message,/2 of 3/);
 }
 // A disabled submit must block Enter just as it blocks a click. This is
 // deterministic: no timing delay or browser-save race is involved.
 const formStart=src.indexOf('function onForm('),formEnd=src.indexOf('\n}',formStart)+2;
 const listeners={};let submits=0,submit={disabled:true};
 class Input {constructor(){this.type='text';}}
 const form={addEventListener:(name,fn)=>{listeners[name]=fn},querySelector:()=>submit,checkValidity:()=>true,closest:()=>({})};
 vm.runInNewContext(src.slice(formStart,formEnd)+"\nonForm('test',()=>submits());",{$:()=>form,HTMLInputElement:Input,submits:()=>{submits++},notice:()=>{}});
 const enter=()=>listeners.keydown({key:'Enter',target:new Input(),preventDefault(){}});
 enter();await Promise.resolve();assert.equal(submits,0,'Enter must not start work while Save is disabled');
 submit.disabled=false;enter();await Promise.resolve();assert.equal(submits,1,'enabled Enter must still submit');
 submit=null;enter();await Promise.resolve();assert.equal(submits,1,'no submit button means no action');
 console.log('UI workflow regressions passed');
})().catch(e=>{console.error(e);process.exitCode=1});
