import test from 'node:test';
import assert from 'node:assert/strict';
import {scopeFor,suggestion,broadScope,effects,protocolFor,scopeWords,clientNames} from '../internal/admin/web/learning-scope.js';
import {allowRequest} from '../internal/admin/web/allow-request.js';

// "Technical details" used to show "[]" for request-format checks
// (920420 content-type label, 920180 POST without length). The engine has safe
// variants for both; the decision now offers them instead of "no safe exception".
const host={host:'app.example'},data={field_budgets:[]};
const finding=(rule,extra={})=>({method:'GET',path:'/api/users/me',example:'/api/users/me',count:3,rules:[{id:rule,argument:''}],exception_arguments:[''],rule_resolved:[false],...extra});
test('request-format checks get their safe protocol variant',()=>{
 assert.equal(protocolFor(920420,''),'body-form');assert.equal(protocolFor(920180,''),'empty-body');
 assert.equal(protocolFor(920420,'json.x'),'');assert.equal(protocolFor(942100,''),'');
 const s=scopeFor(host,finding(920420),data,true);
 assert.deepEqual(s.parts,[{rule_id:920420,method:'GET',host:'app.example',exact_host:true,path:'/api/users/me',path_syntax:2,argument:'',protocol:'body-form'}]);
 assert.equal(scopeFor(host,finding(920180,{method:'POST'}),data,true).parts[0].protocol,'empty-body');
 // A path with a placeholder stays out, as for field exceptions.
 assert.deepEqual(scopeFor(host,finding(920420,{example:'/api/users/*'}),data,true).parts,[]);
});
test('a protocol variant is narrow; with an app profile match it is suggested',()=>{
 const f=finding(920420,{app_context:'immich'}),s=scopeFor(host,f,data,true);
 assert.equal(broadScope(s.parts,null),false);
 assert.equal(suggestion(f,s,s.parts,null),'Allow — app profile matches');
 assert.equal(broadScope([{...s.parts[0],protocol:''}],null),true,'without the variant a missing field stays broad');
});
test('effects and technical details say it in words, never "[]"',()=>{
 const s=scopeFor(host,finding(920420),data,true);
 assert.match(effects(s.parts,null),/content-type label accepted; the content is still checked/);
 assert.match(effects(scopeFor(host,finding(920180,{method:'POST'}),data,true).parts,null),/missing length accepted for requests without content/);
 assert.deepEqual(scopeWords([],null),['Nothing changes: no exception is selected.']);
 assert.deepEqual(scopeWords(s.parts,null),['Rule 920420 · GET app.example/api/users/me · content-type label accepted; the content is still checked']);
});
test('client names shorten user agents: apps keep name and version, browsers become "Browser"',()=>{
 assert.equal(clientNames(['immich-android/3.0.2']),'immich-android/3.0.2');
 assert.equal(clientNames(['Mattermost Mobile/2.46.0+6000835 (Xiaomi/degas_eea; 1…','Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0']),'Mattermost Mobile/2.46.0+6000835, Browser');
 assert.equal(clientNames(['Mozilla/5.0 a','Mozilla/5.0 b'],2),'Browser · 2 more');
 assert.equal(clientNames([]),'');
});
test('Events: a request-format check can be allowed with its safe variant',async()=>{
 const nodes=[];
 const el=(tag,text='',cls='')=>{const children=[],classes=new Set(cls.split(' '));const n={tag,textContent:text,cls,children,isConnected:true,hidden:false,setAttribute(){},addEventListener(k,f){this[k]=f;},append(...items){children.push(...items);},replaceChildren(...items){children.splice(0,children.length,...items);},classList:{toggle(c,on){on?classes.add(c):classes.delete(c);},contains:c=>classes.has(c)}};nodes.push(n);return n;};
 const ev={host:'app.example',method:'GET',path:'/api/users/me',trusted:true};
 let sent=null;
 await allowRequest({card:el('article'),technical:el('details'),ev,rows:[{...ev,rule_id:920420,argument:'',description:'Whole request'}],address:null,review:{},el,button:text=>el('button',text),revision:1,api:async(path,o)=>{sent=JSON.parse(o.body);return {revision:1};},commit:async()=>{}});
 assert.equal(sent.parts[0].protocol,'body-form');
 assert.equal(nodes.find(n=>n.cls==='decision-suggestion').textContent,'Suggested: Allow — from your network (confirmed)');
 assert.ok(!nodes.some(n=>n.textContent==='[]'),'no raw "[]"');
});
