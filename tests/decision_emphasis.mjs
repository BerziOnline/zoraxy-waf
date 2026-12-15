import test from 'node:test';
import assert from 'node:assert/strict';
import {suggestAllow,waitingHosts} from '../internal/admin/web/host-decisions.js';
import {broadScope,scopeFor,suggestion} from '../internal/admin/web/learning-scope.js';
import {addressReview,addAddressPart} from '../internal/admin/web/large-request-decisions.js';

test('only learning hosts actually waiting for decisions are next',()=>{
 const host={protected:true,learning:{state:'held'},mode:'learn',findings:[{status:'open'}]};
 assert.deepEqual(waitingHosts([host,{...host,disabled:true},{...host,mode:'report'},{...host,protected:false}]),[host]);
});
const leaf={argument:'json.payload.groups.rows.*.value',path:'/api/import/northwind/batch',exact_host:true};
for(const [name,change,broad] of [
 ['a named list field on one address is exact',{},false],
 ['every field of an object is broad',{argument:'json.payload.*'},true],
 ['a trailing bracket placeholder is broad',{argument:'json.payload[*]'},true],
 ['two list levels before a named leaf are one field',{argument:'json.payload.*.*.value'},false],
 ['a bracket list index before a named leaf is one field',{argument:'json.payload[*].value'},false],
 ['a dynamic address is broad',{path:'/api/{id}'},true],
 ['a scope across host names is broad',{exact_host:false},true],
])test(name,()=>assert.equal(broadScope([{...leaf,...change}],null),broad));

for (const [name,kind,f,expected] of [
 ['one public upload','upload',{with_login:1},false],
 ['an upload on two recorded days is not a verified source','upload',{evidence:{days:2}},false],
 ['upload matches applied app','upload',{app_context:'calendar'},true],
 ['detection matches applied app',null,{app_context:'calendar'},true],
 ['public app data stays unticked','structured',{app_context:'calendar',evidence:{days:2}},false],
 ['a mixed detection is not a scanner',null,{app_context:'calendar',rules:[{id:913100},{id:942100}]},true],
 ['a scanner is not an app recommendation',null,{app_context:'calendar',scanner:true,rules:[{id:913100}]},false]
]) test(name,()=>assert.equal(suggestAllow(kind,f,false),expected));

test('a missing client count is unknown, not zero observed IPs',()=>{
 const f={count:9},s={safe:true,trusted:false};
 assert.equal(suggestion(f,s,[{argument:'note',exact_host:true,path:'/forms'}],null),'Keep blocking — origin not confirmed · IP count not recorded');
});

test('field limit preview matches the larger limit retained on an existing address',()=>{
 const location={host:'photos.example',method:'POST',path:'/forms'},r={host:location.host};
 const before={...location,id:'old',body_max_fields:700,url_max_fields:600,expires_at:'2027-01-02T00:00:00Z'};
 const c={path_budgets:[before]},now=new Date('2026-12-12T00:00:00Z');
 const {address}=scopeFor(r,{...location,limit_kind:'fields',count:1,max_body_fields:200},{field_budgets:[{...location,n:250}]},true,a=>addressReview(c,a,now));
 addAddressPart(c,address,'fields',address.n,now);
 assert.equal(address.n,c.path_budgets[0].body_max_fields);assert.equal(address.n,c.path_budgets[0].url_max_fields);
});
