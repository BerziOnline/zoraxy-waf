import test from 'node:test';
import assert from 'node:assert/strict';
import {scopeFor,suggestion,broadScope,effects,protocolFor,scopeWords,clientNames} from '../internal/admin/web/learning-scope.js';
import {allowRequest} from '../internal/admin/web/allow-request.js';

// "Technical details" used to show "[]" for request-format checks
// (920420 content-type label, 920180 POST without length). The engine has safe
// variants for both; the decision now offers them instead of "no safe exception".
const host={host:'app.example'},data={field_budgets:[]};
const finding=(rule,extra={})=>({method:'GET',path:'/photo/users/me',example:'/photo/users/me',count:3,rules:[{id:rule,argument:''}],exception_arguments:[''],rule_resolved:[false],...extra});
test('request-format checks get their safe protocol variant',()=>{
 assert.equal(protocolFor(920420,''),'body-form');assert.equal(protocolFor(920180,''),'empty-body');
 assert.equal(protocolFor(920420,'json.x'),'');assert.equal(protocolFor(942100,''),'');
 const s=scopeFor(host,finding(920420),data,true);
 assert.deepEqual(s.parts,[{rule_id:920420,method:'GET',host:'app.example',exact_host:true,path:'/photo/users/me',path_syntax:2,argument:'',protocol:'body-form'}]);
 assert.equal(scopeFor(host,finding(920180,{method:'POST'}),data,true).parts[0].protocol,'empty-body');
 // A path with a placeholder stays out, as for field exceptions.
 assert.deepEqual(scopeFor(host,finding(920420,{example:'/photo/users/*'}),data,true).parts,[]);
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
 assert.deepEqual(scopeWords(s.parts,null),['Rule 920420 · GET app.example/photo/users/me · content-type label accepted; the content is still checked']);
});
test('client names shorten user agents: apps keep name and version, browsers become "Browser"',()=>{
 assert.equal(clientNames(['immich-android/3.0.2']),'immich-android/3.0.2');
 assert.equal(clientNames(['Mattermost Mobile/2.46.0+6000835 (Xiaomi/degas_eea; 1…','Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0']),'Mattermost Mobile/2.46.0+6000835, Browser');
 assert.equal(clientNames(['Mozilla/5.0 a','Mozilla/5.0 b'],2),'Browser · 2 more');
 assert.equal(clientNames([]),'');
});
const words=n=>[n.textContent,...(n.children||[]).map(words)].filter(Boolean).join(' ');
test('Events: a request-format check can be allowed with its safe variant',async()=>{
 const nodes=[];
 const el=(tag,text='',cls='')=>{const children=[],classes=new Set(cls.split(' '));const n={tag,textContent:text,cls,children,isConnected:true,hidden:false,setAttribute(){},addEventListener(k,f){this[k]=f;},append(...items){children.push(...items);},replaceChildren(...items){children.splice(0,children.length,...items);},classList:{toggle(c,on){on?classes.add(c):classes.delete(c);},contains:c=>classes.has(c)}};nodes.push(n);return n;};
 const ev={host:'app.example',method:'GET',path:'/photo/users/me',trusted:true};
 let sent=null;
 await allowRequest({card:el('article'),technical:el('details'),ev,rows:[{...ev,rule_id:920420,argument:'',description:'Whole request'}],address:null,review:{},el,button:text=>el('button',text),revision:1,api:async(path,o)=>{sent=JSON.parse(o.body);return {revision:1};},commit:async()=>{}});
 assert.equal(sent.parts[0].protocol,'body-form');
 assert.equal(words(nodes.find(n=>n.cls==='decision-suggestion')),'Suggested: Allow It came from your own network (confirmed). A single hit like this is usually a false alarm there.');
 assert.ok(!nodes.some(n=>n.textContent==='[]'),'no raw "[]"');
});
test('Events: several attack types in one field are never suggested for Allow, whoever sent them',async()=>{
 const nodes=[];
 const el=(tag,text='',cls='')=>{const children=[],classes=new Set(cls.split(' '));const n={tag,textContent:text,cls,children,classes,isConnected:true,hidden:false,setAttribute(){},addEventListener(k,f){this[k]=f;},append(...items){children.push(...items);},replaceChildren(...items){children.splice(0,children.length,...items);},classList:{toggle(c,on){on?classes.add(c):classes.delete(c);},contains:c=>classes.has(c)}};nodes.push(n);Object.defineProperty(n,'nextElementSibling',{get:()=>nodes[nodes.indexOf(n)+1]});return n;};
 const ev={host:'studio.example',method:'POST',path:'/photo/albums/summer/upload',trusted:true,action:'blocked'},rows=[941100,942100].map(rule_id=>({...ev,rule_id,argument:'comment',description:'Field comment',family:rule_id===941100?'Cross-site scripting (XSS)':'SQL injection'}));
 const open=async more=>{nodes.length=0;await allowRequest({card:el('article'),technical:el('details'),ev:{...ev,...more},rows,address:null,review:{},el,button:text=>el('button',text),revision:1,api:async()=>({revision:1}),commit:async()=>{}});return {text:words(nodes.find(n=>n.cls==='decision-suggestion')),allow:nodes.find(n=>n.tag==='button'&&n.textContent==='Allow for 1 year')};};
 const a=await open({mixed:['Cross-site scripting (XSS)','SQL injection']});
 assert.equal(a.text,'Suggested: Keep blocking Script injection and SQL injection in one field. Real attacks look like this. Allow it only if you know the request.');
 assert.equal(a.allow.classes.has('primary'),false);assert.equal(a.allow.hidden,false,'the admin can still allow it');
 const strong=await open({strong:{type:'SQL injection',checks:3}});
 assert.equal(strong.text,'Suggested: Keep blocking 3 SQL injection checks hit the same field. Real attacks look like this. Allow it only if you know the request.');
 const scan=await open({probe:{requests:7,kinds:6,seconds:1,client:'10.0.0.41',client_name:'laptop.example'}});
 assert.equal(scan.text,'Suggested: Keep blocking This looks like a security test or a scan: 7 requests from laptop.example hit 6 different kinds of check within 1 second. If this was not your own test, check that device.');
 for(const x of [strong,scan]){assert.equal(x.allow.classes.has('primary'),false);assert.equal(x.allow.hidden,false);}
 const b=await open({});
 assert.match(b.text,/^Suggested: Allow It came from your own network \(confirmed\)\./);assert.equal(b.allow.classes.has('primary'),true);
});
