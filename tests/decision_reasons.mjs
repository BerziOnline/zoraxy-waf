// Every suggestion states why, and the reasons follow the same rule as the
// suggested button: verdict() and suggestion() never disagree.
import test from 'node:test';
import assert from 'node:assert/strict';
import {verdict,suggestion,checkLines} from '../internal/admin/web/learning-scope.js';
const part=(over={})=>({rule_id:932125,method:'POST',host:'mm.example',exact_host:true,path:'/api/v4/posts',path_syntax:2,argument:'json.message',...over});
const s=(over={})=>({trusted:false,source:'From the internet',kind:null,safe:true,review:null,...over});
const f=(over={})=>({count:6,client_count:2,rules:[{id:932125,argument:'json.message'},{id:942151,argument:'json.message'}],...over});
const cases=[
 ['own network',f(),s({trusted:true,source:'From your network (confirmed)'}),[part()],null,true,/^All 6 requests came from your own network/],
 ['app profile',f({app_context:'mattermost'}),s({source:'Source not confirmed'}),[part()],null,true,/^Mattermost uses this address: the Mattermost profile on this host covers it\.$/],
 ['two attack types in one field, own network',f({mixed:['Cross-site scripting (XSS)','SQL injection']}),s({trusted:true,source:'From your network (confirmed)'}),[part()],null,false,/^One request showed Script injection and SQL injection in the same field\./],
 ['two attack types in one field, app profile',f({app_context:'mattermost',mixed:['Command injection (RCE)','SQL injection']}),s(),[part()],null,false,/^One request showed Command injection \(RCE\) and SQL injection/],
 ['several checks agree on one field, own network',f({strong:{type:'SQL injection',checks:3}}),s({trusted:true,source:'From your network (confirmed)'}),[part()],null,false,/^3 SQL injection checks of one request hit the same field\./],
 ['internet, no profile',f(),s(),[part()],null,false,/^The requests came from the internet, not from your network\.$/],
 ['scanner',f({scanner:true,app_context:'mattermost'}),s(),[part()],null,false,/^Only scanner rules matched/],
 ['broad: whole request',f(),s({trusted:true,source:'From your network (confirmed)'}),[part({argument:''})],null,false,/^An exception here would be broad: the check would stop for the whole request\.$/],
 ['nothing to allow',f(),s(),[],null,false,/^Nothing here can be excepted narrowly/],
 ['no safe limit',f(),s({safe:false}),[part()],null,false,/^No narrow exception is possible/],
 ['large app data from outside',f({app_context:'mattermost'}),s({kind:'structured'}),[],{host:'mm.example',method:'POST',path:'/api/v4/posts',kind:'structured',n:0},false,/broad: large app requests would pass partly unchecked/],
];
for(const [name,fi,si,parts,a,allow,first] of cases)test(name,()=>{
 const v=verdict(fi,si,parts,a);
 assert.equal(v.allow,allow);assert.equal(v.label,allow?'Allow':'Keep blocking');
 assert.equal(suggestion(fi,si,parts,a).startsWith('Allow'),v.allow,'reasons and suggested button agree');
 assert.match(v.reasons[0],first);assert.ok(v.reasons.length>=1&&v.reasons.length<=3,'one to three reasons');
 assert.equal(new Set(v.reasons).size,v.reasons.length,'no reason twice');
});
test('a profile variant that already handles the check says so',()=>{
 const v=verdict(f({handled_variant:'body-form',handled_by:'Mattermost'}),s(),[part({argument:'',protocol:'body-form'})],null);
 assert.equal(v.allow,false);assert.match(v.reasons[0],/^The Mattermost profile already accepts this check/);
});
test('checks are grouped per field',()=>{
 assert.deepEqual(checkLines(f()),['Command injection, SQL injection · field “message” (JSON data)']);
});
