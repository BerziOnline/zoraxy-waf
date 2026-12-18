import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {canonical} from '../src/contract.mjs';
import {harness,freshMinute} from './worker.test.mjs';
import {publishers} from './publishers.mjs';
const keys=generateKeyPairSync('ed25519');
const pub=keys.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
const sample={schema:'waf-profile-proposal/v2',service:'mattermost',profile_version:3,kind:'exception',rules:[942100],target_class:'sqli',argument:'json.message',method:'POST',path:'/api/v4/posts'};
function signed(version=1){
 const now=Math.floor(Date.now()/1000);
 const payload=canonical({schema:'waf-profile-catalogue/v2',version,issued_at:now-5,profiles:[],publishers:publishers({'cache-test':pub})});
 return {payload,key_id:'cache-test',signature:sign(null,Buffer.from('waf-profile-catalogue/v2\n'+payload),keys.privateKey).toString('base64')};
}
const setup=t=>harness(t,{PUBLISHER_LIST:JSON.stringify(publishers({'cache-test':pub}))});
test('cache miss then hits preserve exact bytes and headers without DO admission',async t=>{
 const h=await setup(t),one=signed();
 await freshMinute();
 assert.equal((await h.request('/v1/catalogue',one)).status,201);
 const storage=await h.storage();
 assert.equal(await storage.get('limits'),null,'catalogue POST consumed proposal budget');
 const first=await h.request('/v1/catalogue');assert.equal(first.status,200);assert.equal(await first.text(),one.payload);
 const ledger=await storage.get('catalogue-read-limits');assert.equal(ledger.total,1);
 const preserved=['content-type','cache-control','x-content-type-options','x-waf-catalogue-key','x-waf-catalogue-signature'];
 const headers=Object.fromEntries(preserved.map(k=>[k,first.headers.get(k)]));
 for(let i=0;i<12;i++){
  const hit=await h.request('/v1/catalogue',undefined,{ip:'198.51.100.199'});
  assert.equal(hit.status,200);assert.equal(await hit.text(),one.payload);assert.deepEqual(Object.fromEntries(preserved.map(k=>[k,hit.headers.get(k)])),headers); // Cache API adds Date/Age/CF-Cache-Status.
 }
 assert.deepEqual(await storage.get('catalogue-read-limits'),ledger,'cache hit reached DO');
 assert.equal(await storage.get('limits'),null);
 // Proposal quota remains fully available to the same source.
 for(let i=0;i<8;i++)assert.equal((await h.request('/v1/proposals',sample,{ip:'198.51.100.199'})).status,202);
 assert.equal((await h.request('/v1/proposals',sample,{ip:'198.51.100.199'})).status,429);
 // A new local publication invalidates the local cache; failure never replaces it.
 const two=signed(2);assert.equal((await h.request('/v1/catalogue',two)).status,201);
 const updated=await h.request('/v1/catalogue');assert.equal(await updated.text(),two.payload);assert.equal(updated.headers.get('X-WAF-Catalogue-Signature'),two.signature);
 assert.equal((await h.request('/v1/catalogue',one)).status,409);
 assert.equal(await (await h.request('/v1/catalogue')).text(),two.payload);
});
test('missing catalogue is not cached, read/write budgets independent and durable',async t=>{
 const h=await setup(t),storage=await h.storage(),ip='198.51.100.200';
 await freshMinute();
 for(let i=0;i<30;i++)assert.equal((await h.request('/v1/catalogue',undefined,{ip})).status,404);
 assert.equal((await h.request('/v1/catalogue',undefined,{ip})).status,429);
 assert.equal(await storage.get('limits'),null);
 assert.equal((await h.request('/v1/proposals',sample,{ip})).status,202);
 for(let i=0;i<4;i++)assert.equal((await h.request('/v1/catalogue',{}, {ip})).status,400);
 assert.equal((await h.request('/v1/catalogue',{}, {ip})).status,429);
 await h.restart();
 assert.equal((await h.request('/v1/catalogue',undefined,{ip})).status,429);
 assert.equal((await h.request('/v1/catalogue',{}, {ip})).status,429);
});
test('separate global catalogue ceilings leave proposal ledger intact',async t=>{
 const h=await setup(t),storage=await h.storage();
 assert.equal((await h.request('/v1/catalogue')).status,404);
 const ledger=await storage.get('catalogue-read-limits');assert.ok(ledger);
 for(const patch of [{total:6000},{minuteTotal:600},{clients:Object.fromEntries(Array.from({length:512},(_,i)=>[String(i),{}]))}]){
  // The Worker resets its per-minute/per-day counters when the window changes
  // (worker.mjs admit). Pin the patched ledger to the current window and repeat
  // when the wall clock crossed a minute boundary during the request.
  for(let attempt=0;;attempt++){
   const now=Date.now(),minute=Math.floor(now/60000);
   await storage.put('catalogue-read-limits',{...ledger,day:Math.floor(now/86400000),minute,...patch});
   const r=await h.request('/v1/catalogue');
   if(Math.floor(Date.now()/60000)!==minute&&attempt<2)continue;
   assert.equal(r.status,429);assert.ok(Number(r.headers.get('Retry-After'))>0);break;
  }
 }
 assert.equal(await storage.get('limits'),null);
 assert.equal((await h.request('/v1/proposals',sample)).status,202);
});
test('cache lifetime is the short fixed TTL: a catalogue has no expiry',async t=>{
 const h=await setup(t),e=signed(1);
 assert.equal((await h.request('/v1/catalogue',e)).status,201);
 const r=await h.request('/v1/catalogue');assert.equal(r.status,200);
 assert.equal(r.headers.get('Cache-Control'),'public, max-age=60');
});

test('refuted empty nonprotocol proposal is refused by actual Worker without intake writes',async t=>{
 const h=await setup(t);
 assert.equal((await h.request('/v1/proposals',{...sample,argument:''})).status,400);
 assert.equal(h.calls.length,0);
});
