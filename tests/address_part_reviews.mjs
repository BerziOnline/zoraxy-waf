import assert from 'node:assert/strict';
import test from 'node:test';
import {addAddressPart} from '../internal/admin/web/large-request-decisions.js';
import {removeAddressPart, needsExpiry, effectiveLimits, defaultExpiry} from '../internal/admin/web/limit-policy.js';
const now=new Date('2026-12-11T12:00:00Z'), scope={host:'photos.example',method:'POST',path:'/album/12'};
for(const expired of [false,true])test(expired?'expired parts are not revived':'undated fields get a review without changing other addresses',()=>{
 const row={...scope,id:'photos',created_at:'2025-01-01T00:00:00Z',url_max_fields:2000,body_max_fields:2000,...expired?{expires_at:'2026-01-01T00:00:00Z'}:{no_expiry:true}};
 const neighbours=[{...row,path:'/other'},{...row,method:'PUT'},{...row,host:'other.example'}].map((r,i)=>({...r,id:'other'+i}));
 const c={expired_exceptions:'disable',path_budgets:[row,...structuredClone(neighbours)]},effective=()=>neighbours.map(n=>effectiveLimits(c,n.host,c.path_budgets.find(p=>p.id===n.id)));
 const before=effective();addAddressPart(c,scope,'upload',0,now);assert.deepEqual(effective(),before);assert.deepEqual(c.path_budgets.slice(1),neighbours);assert.equal(c.path_budgets.length,4);
 const p=c.path_budgets[0];assert.equal(p.expires_at,defaultExpiry(now));assert.ok(!p.no_expiry);assert.equal(p.upload_oversize,'prefix');assert.equal(p.body_max_fields,expired?undefined:2000);
});
test('a passed date under keep is still active, so its restrictions survive review',()=>{
 const c={expired_exceptions:'keep',path_budgets:[{...scope,id:'active',created_at:'2025-01-01T00:00:00Z',expires_at:'2026-01-01T00:00:00Z',structured_oversize:'reject'}]};
 addAddressPart(c,scope,'upload',0,now);assert.equal(c.path_budgets.length,1);const [row]=c.path_budgets;assert.equal(row.structured_oversize,'reject');assert.equal(row.upload_oversize,'prefix');assert.equal(row.expires_at,defaultExpiry(now));
});
test('removing the only loose part clears its review metadata',()=>{for(const date of [{expires_at:defaultExpiry(now)},{no_expiry:true}]){const p={...scope,id:'mixed',structured_oversize:'reject',upload_oversize:'prefix',...date};removeAddressPart({path_budgets:[p]},p.id,'upload');assert.equal(p.structured_oversize,'reject');assert.equal(p.expires_at,undefined);assert.equal(p.no_expiry,undefined);}});
test('field-only rows retain a deliberate no-expiry setting',()=>assert.equal(needsExpiry({body_max_fields:2000,no_expiry:true}),true));
test('pattern conflict leaves every address untouched',()=>{const c={path_budgets:[{...scope,path:'/album/{id}'}]},before=structuredClone(c);assert.throws(()=>addAddressPart(c,scope,'upload',0,now),/Already covered by an address pattern/);assert.deepEqual(c,before);});
