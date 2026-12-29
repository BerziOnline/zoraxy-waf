import assert from 'node:assert/strict';
import test from 'node:test';
import {beyond,canWiden,duplicates,fieldParts,joinField,pathProblem,pathWords,ruleName,scopeSentence,validPath,widerField,widerPath} from '../internal/admin/web/exception-scope.js';
import {rank} from '../internal/admin/web/suggest.js';

const field='json.form.pages.first.answers.*.text',path='/feedback/northwind/submit';
test('a path is widened by whole parts, and every widened part is named',()=>{
 for(const p of ['/','/a','/a/*/b','/a/*','/a*','/a/*/b/*'])assert.ok(validPath(p),p);
 for(const p of ['','a','/a*/b','/a/x*/*','/a?q=1','/a b','/a#x'])assert.ok(!validPath(p),p);
 assert.match(pathProblem('/a?q=1'),/nothing from \?/);assert.match(pathProblem('a'),/start with/);assert.equal(pathProblem(path),'');
 assert.equal(pathWords(path),'Matches exactly '+path);assert.equal(pathWords('/feedback/*/submit'),'Matches /feedback/(any one part)/submit');
 assert.equal(pathWords('/feedback/northwind/*'),'Matches every address that starts with /feedback/northwind/');
 assert.deepEqual(widerPath(path,path),[]);assert.deepEqual(widerPath('/feedback/*/submit',path),['any name in place of “northwind”']);
 assert.deepEqual(widerPath('/feedback/*',path),['every address that starts with /feedback/']);assert.equal(widerPath('/contact/northwind/submit',path),null);assert.equal(widerPath('/other/*',path),null);
});
test('a field is widened like the server allows it',()=>{
 for(const f of ['q','a.b','a[b].c',field])assert.equal(joinField(fieldParts(f)),f);
 for(const f of ['','a..b','a[b','.a'])assert.deepEqual(fieldParts(f),[],f);
 const p=fieldParts(field);assert.deepEqual(p.map((x,i)=>canWiden(p,i)),[false,true,true,true,true,false,true]);
 const last=fieldParts('json.*.rows.*');assert.equal(canWiden(last,2),false,'one name after the first part must stay');assert.equal(canWiden(fieldParts('a.b c'),1),false);
 // A number is one list entry: only the number itself can become "*" then.
 const entry=fieldParts('json.rows.0.note');assert.deepEqual(entry.map((x,i)=>canWiden(entry,i)),[false,false,true,false]);
 assert.deepEqual(widerField('json.form.pages.first.answers.*.*',field),['every field there instead of “text”']);assert.deepEqual(widerField('',field),['the whole request instead of one field']);
 assert.deepEqual(widerField(field,field),[]);assert.equal(widerField('json.other',field),null);
});
test('the sentence above Save says what, where, until when, and what became wider',()=>{
 const base={items:[{rule_id:941160,argument:'json.form.pages.first.answers.*.*'}],host:'forms.example',exact:true,reach:'',method:'POST',path:'/feedback/*/submit',expires:1,never:false,keeps:true,name:()=>'HTML Injection',dateText:()=>'15 Jun 2027'};
 assert.equal(scopeSentence({...base,wider:['any name in place of “northwind”','every field there instead of “text”']}),'Saving stops rule 941160 (HTML Injection) from checking every field directly in every entry of the list “answers” (inside form › pages › first, JSON data) (json.form.pages.first.answers.*.*) on POST forms.example/feedback/*/submit, to be reviewed by 15 Jun 2027. Wider than the recorded request: any name in place of “northwind”; every field there instead of “text”. Past that date the exception keeps applying and is marked for review. Applies only to the host name forms.example. All other rules keep checking.');
 assert.match(scopeSentence({...base,keeps:false}),/ until 15 Jun 2027\..* After that date the rule checks again\./);
 assert.match(scopeSentence({...base,host:'*.example',exact:false,reach:'*.example',method:'',never:true}),/ on any method \*\.example.*, with no review date\. Applies to every host name of the route \*\.example\./);
 assert.match(scopeSentence({...base,items:[{rule_id:941160,argument:''}]}),/from checking the whole request on/);
 const two=scopeSentence({...base,items:[{rule_id:942151,argument:'q'},{rule_id:942100,argument:'q'},{rule_id:932250,argument:'note'}]});assert.match(two,/^Saving stops 3 checks on POST .*Field “q” \(q\): rules 942151, 942100\. Field “note” \(note\): rule 932250\./);
 assert.match(scopeSentence({...base,items:[{rule_id:920420,argument:'',protocol:'body-form'}]}),/^Saving changes rule 920420 .*: content-type label accepted; the content is still checked\./);
 assert.match(scopeSentence({...base,items:[{rule_id:200005,argument:''}],limit:2500}),/^Saving disables field-overflow rejection in the body on POST .*\(2500 fields per source\); other rules and body limits still apply\./);
 const score=scopeSentence({...base,items:[{rule_id:949110,argument:''}]});assert.match(score,/^Saving removes rule 949110 .*may no longer be blocked.*cannot be checked here\./);assert.doesNotMatch(score,/All other rules keep checking/);
 assert.match(scopeSentence({...base,exact:false,reach:'*.example'}),/Applies to forms\.example and, if that is a Zoraxy route/,'an old exception on an alias covers no more than its own name');
 assert.equal(scopeSentence({...base,items:[]}),'');
 // The safe variant is named only when its rule is among the chosen ones.
 const other={rule_id:932370,argument:'json.title'};assert.doesNotMatch(scopeSentence({...base,items:[other]}),/content-type label/);assert.match(scopeSentence({...base,items:[other,{rule_id:920420,argument:'',protocol:'body-form'}]}),/Rule 920420 .*: content-type label accepted; the content is still checked\./);
});
test('beyond names everything wider than its origin, and tells when it is about something else',()=>{
 const from={host:'forms.example',method:'POST',path,checks:[{rule_id:941160,argument:field},{rule_id:942100,argument:''}]},x={host:'forms.example',exact:true,method:'POST',path,items:[{rule_id:941160,argument:field}]};
 assert.deepEqual(beyond(x,from),[]);assert.deepEqual(beyond({...x,method:''},from),['any method instead of POST']);assert.deepEqual(beyond({...x,exact:false},from),['every host name of its route']);
 assert.deepEqual(beyond({...x,path:'/feedback/*/submit',items:[{rule_id:941160,argument:'json.form.pages.first.answers.*.*'}]},from),['any name in place of “northwind”','every field there instead of “text”']);
 assert.deepEqual(beyond({...x,items:[{rule_id:941160,argument:'json.form.*.first.answers.*.text'}]},from),['any name in place of “pages”'],'a part in the middle counts too');
 for(const change of [{host:'other.example'},{method:'PUT'},{path:'/other'},{items:[{rule_id:949110,argument:''}]},{items:[{rule_id:941160,argument:'json.other'}]}])assert.equal(beyond({...x,...change},from),null,JSON.stringify(change));
});
test('the same exception is found, a different scope is not',()=>{
 const x={id:'new',rule_id:941160,host:'forms.example',exact_host:true,method:'POST',path,argument:field},saved=[{...x,id:'a'}];
 assert.equal(duplicates([x],saved)[0].id,'a');assert.equal(duplicates([{...x,id:'a'}],saved),null,'editing itself is no duplicate');
 for(const change of [{method:''},{path:'/x'},{argument:''},{exact_host:false},{protocol:'body-form'}])assert.equal(duplicates([{...x,...change}],saved),null);
});
test('suggestions: every word counts, numbers match from their start first',()=>{
 const rules=[{value:'942100',title:'942100 · SQL Injection Attack Detected via libinjection'},{value:'942151',title:'942151 · SQL function name detected'},{value:'194215',title:'194215 · Other'}];
 assert.deepEqual(rank(rules,'sql func').map(o=>o.value),['942151']);assert.deepEqual(rank(rules,'9421').map(o=>o.value),['942100','942151','194215']);assert.equal(rank(rules,'').length,3);assert.equal(rank(rules,'nothing').length,0);
 assert.equal(ruleName('SQL Injection Attack: SQL function name detected'),'SQL function name detected');assert.equal(ruleName('Method is not allowed by policy'),'Method is not allowed by policy');
});
