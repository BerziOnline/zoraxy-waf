import test from 'node:test';
import assert from 'node:assert/strict';
import {inventory,matchesView,changeRows} from '../internal/admin/web/exception-inventory.js';
const now=new Date('2027-01-01Z'), due='2026-01-01Z';
function fixture(){const host='forms.example';return {hosts:{[host]:{methods:['PATCH']}},exceptions:Array.from({length:300},(_,i)=>({id:`rule-${i}`,host,method:'POST',path:`/form/${i}`,rule_id:933210,argument:i%5?'note':'',exact_host:true,source:i%4?'':'profile:notes@1',reason:'Note',expires_at:i%2?due:'2028-01-01Z'})),path_budgets:[{id:'one',host,method:'POST',path:'/files',upload_oversize:'prefix',structured_oversize:'prefix',body_max_fields:1500,url_max_fields:1500,expires_at:due}]};}
test('removing a larger checked prefix can leave fields unchecked',()=>{const c=fixture(),p=c.path_budgets[0];c.max_fields=1000;c.field_overflow='prefix_notify';c.url_field_overflow='prefix';const risk=()=>inventory(c,{},now).find(r=>r.part==='fields').removalLoosens;assert.equal(risk(),true);p.url_max_fields=p.body_max_fields=500;assert.equal(risk(),false);c.field_overflow='block_notify';c.url_field_overflow='block';assert.equal(risk(),true);});
test('Group a profile once and count each address part and stored method',()=>{const c=fixture(),before=structuredClone(c),rows=inventory(c,{exceptions:{'rule-1':'2026-12-30Z'},addresses:{}},now);assert.deepEqual(c,before);const count=f=>rows.filter(r=>matchesView(r,f,'')).length;assert.equal(rows.length,230);assert.equal(count('profile'),1);assert.equal(count('own'),229);assert.equal(count('unused'),229);assert.equal(count('due'),153);assert.equal(count('risk'),48);assert.equal(rows.find(r=>r.ids?.includes('rule-1')).usage,'Last matched 2 days ago');});
for(const policy of ['keep','disable'])test(`extension recommendation explains broad scope and reactivation under ${policy}`,()=>{
 const c=fixture();c.expired_exceptions=policy;const rows=inventory(c,{exceptions:{'rule-1':due,'rule-5':due}},now);
 const broad=rows.find(r=>r.ids?.includes('rule-5')),exact=rows.find(r=>r.ids?.includes('rule-1'));
 assert.match(broad.suggestion,/^Review individually — covers more than one address/);
 assert.equal(exact.suggestion,policy==='keep'?'Suggested: Extend':'Review individually — extending switches it on again.');
 assert.match(exact.extendEffect,policy==='keep'?/^If you extend: applies until 1 Jan 2028\.$/:/^If you extend: applies again until 1 Jan 2028\.$/);
 if(policy==='disable')assert.match(broad.extendEffect,/applies again until/);
});
test('removal effects remain visible alongside extension and identify route aliases',()=>{
 const c=fixture();c.expired_exceptions='keep';c.exceptions[5].exact_host=false;const rows=inventory(c,{exceptions:{'rule-1':due}},now);
 assert.match(rows.find(r=>r.ids?.includes('rule-1')).effect,/^If you remove: .* apply again at POST forms.example\/form\/1\.$/);
 assert.match(rows.find(r=>r.ids?.includes('rule-5')).effect,/and its route aliases\.$/);
});
test('stricter address parts warn before removal',()=>{const c=fixture(),p=c.path_budgets[0];p.structured_oversize='reject';p.field_overflow='block_notify';c.field_overflow='prefix_notify';c.structured_oversize='prefix';const rows=inventory(c,{},now);for(const part of ['structured','fields'])assert.equal(rows.find(r=>r.part===part).removalLoosens,true);assert.ok(!rows.find(r=>r.part==='upload').removalLoosens);});
test('Bulk extension cannot extend a risky sibling through the shared address date',()=>{const c=fixture(),rows=inventory(c,{},now);const upload=rows.find(r=>r.part==='upload'),safe=rows.find(r=>r.ids?.includes('rule-1')),risky=rows.find(r=>r.ids?.includes('rule-5'));const original=structuredClone(c);assert.throws(()=>changeRows(c,[safe,upload,risky],'bulkExtend',now));assert.deepEqual(c,original);changeRows(c,[safe],'bulkExtend',now);assert.equal(c.exceptions[1].expires_at,'2028-01-01T00:00:00.000Z');assert.deepEqual(c.path_budgets,original.path_budgets);changeRows(c,[upload],'remove',now);assert.equal(c.path_budgets[0].upload_oversize,undefined);assert.equal(c.path_budgets[0].body_max_fields,1500);});
