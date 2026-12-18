import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {canonical} from '../src/contract.mjs';
import {harness} from './worker.test.mjs';
import {publishers} from './publishers.mjs';
const keys=generateKeyPairSync('ed25519');
const pub=keys.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
const now=Math.floor(Date.now()/1000);
const cat=(version=1)=>({schema:'waf-profile-catalogue/v2',version,issued_at:now-5,profiles:[],publishers:publishers({'test-key':pub})});
const signed=p=>{const payload=typeof p==='string'?p:canonical(p);return {payload,key_id:'test-key',signature:sign(null,Buffer.from('waf-profile-catalogue/v2\n'+payload),keys.privateKey).toString('base64')};};
test('full 256 KiB signed catalogue survives SQLite restart byte for byte',async t=>{
 const h=await harness(t,{PUBLISHER_LIST:JSON.stringify(publishers({'test-key':pub}))});
 const c=cat();
 for(let i=0;i<36;i++)c.profiles.push({schema_version:1,id:'service-'+String(i).padStart(2,'0'),name:'Test Service',homepage:'https://example.invalid',version:1,detect:{paths:[]},methods:'website',exceptions:Array.from({length:16},(_,j)=>({rules:[942100],method:'POST',path:'/api/item-'+j,argument:'json.message',target_class:'sqli',reason:'Reviewed service exception.'}))});
 let remaining=262144-Buffer.byteLength(canonical(c));assert.ok(remaining>0);
 for(const p of c.profiles)for(const e of p.exceptions){const add=Math.min(350-e.reason.length,remaining);e.reason=e.reason.slice(0,-1)+'x'.repeat(add)+'.';remaining-=add;}
 assert.equal(remaining,0);const envelope=signed(c);assert.equal(Buffer.byteLength(envelope.payload),262144);
 const r=await h.request('/v1/catalogue',envelope);assert.equal(r.status,201,await r.text());
 await h.restart();const got=await h.request('/v1/catalogue');assert.equal(got.status,200);assert.equal(await got.text(),envelope.payload);
 assert.equal((await h.request('/v1/catalogue',signed(envelope.payload+' '))).status,413);
 assert.equal(await (await h.request('/v1/catalogue')).text(),envelope.payload);
});

test('catalogue durable publication: signature, exact bytes, monotonic version, publisher list, size and rate limit',async t=>{
 const h=await harness(t,{PUBLISHER_LIST:JSON.stringify(publishers({'test-key':pub}))});
 assert.equal((await h.request('/v1/catalogue')).status,404);
 const one=signed(cat());
 assert.equal((await h.request('/v1/catalogue',{...one,signature:'A'.repeat(86)+'=='})).status,403);
 assert.equal((await h.request('/v1/catalogue')).status,404);
 assert.equal((await h.request('/v1/catalogue',one)).status,201);
 await h.restart();
 let r=await h.request('/v1/catalogue');assert.equal(r.status,200);assert.equal(await r.text(),one.payload);
 assert.equal(r.headers.get('X-WAF-Catalogue-Key'),'test-key');assert.equal(r.headers.get('X-WAF-Catalogue-Signature'),one.signature);
 assert.equal(r.headers.get('X-Content-Type-Options'),'nosniff');assert.match(r.headers.get('Cache-Control'),/max-age=60/);
 assert.equal((await h.request('/v1/catalogue',one)).status,409);
 assert.equal((await h.request('/v1/catalogue',signed({...cat(2),expires_at:now+3600}))).status,400); // no expiry in the format
 let r2=await h.request('/v1/catalogue',signed({...cat(2),publishers:publishers({'other-key':pub})}));assert.equal(r2.status,400);assert.equal((await r2.json()).error,'publishers_not_deployed');
 r2=await h.request('/v1/catalogue',signed({...cat(2),publishers:publishers({'test-key':pub},2)}));assert.equal(r2.status,400);assert.equal((await r2.json()).error,'publishers_not_deployed');
 assert.equal((await h.request('/v1/catalogue',signed({...cat(2),publishers:{...publishers({'test-key':pub}),root_key:'Root'}}))).status,400);
 const {publishers:_,...bare}=cat(2);assert.equal((await h.request('/v1/catalogue',signed(bare))).status,400);
 assert.equal((await h.request('/v1/catalogue',signed({...cat(2),schema:'wrong'}))).status,400);
 assert.equal((await h.request('/v1/catalogue',signed(' '.repeat(262145)))).status,413);
 assert.equal(await (await h.request('/v1/catalogue')).text(),one.payload);
 const two=signed(cat(2));assert.equal((await h.request('/v1/catalogue',two)).status,201);
 assert.equal((await h.request('/v1/catalogue',one)).status,409);
 for(let i=0;i<8;i++)assert.equal((await h.request('/v1/catalogue',undefined,{ip:'198.51.100.199'})).status,200);
 assert.equal((await h.request('/v1/catalogue',undefined,{ip:'198.51.100.199'})).status,200); // cache hits do not use the proposal limit
 assert.equal(h.calls.length,0);
});
// A leaked publisher key signed the highest version. Deploying the newer list
// (without that key) stops serving its catalogue at once, and a catalogue with
// the newer list replaces it whatever the version.
test('catalogue: a newer deployed publisher list outranks any catalogue version',async t=>{
 const leaked=generateKeyPairSync('ed25519'),leakedPub=leaked.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
 const v1=publishers({'test-key':pub,'leaked-key':leakedPub}),v2=publishers({'test-key':pub},2);
 const h=await harness(t,{PUBLISHER_LIST:JSON.stringify(v1)});
 const bySigner=(c,key,id)=>{const payload=canonical(c);return {payload,key_id:id,signature:sign(null,Buffer.from('waf-profile-catalogue/v2\n'+payload),key).toString('base64')};};
 assert.equal((await h.request('/v1/catalogue',bySigner({...cat(1e9),publishers:v1},leaked.privateKey,'leaked-key'))).status,201);
 assert.equal((await h.request('/v1/catalogue')).status,200);
 await h.redeploy({PUBLISHER_LIST:JSON.stringify(v2)});
 assert.equal((await h.request('/v1/catalogue')).status,404); // nothing from the old list is served
 let r=await h.request('/v1/catalogue',bySigner({...cat(1e9),publishers:v1},leaked.privateKey,'leaked-key'));assert.equal(r.status,403);
 r=await h.request('/v1/catalogue',bySigner({...cat(8),publishers:v2},keys.privateKey,'test-key'));assert.equal(r.status,201);
 r=await h.request('/v1/catalogue');assert.equal(r.status,200);assert.equal(JSON.parse(await r.text()).version,8);
 r=await h.request('/v1/catalogue',bySigner({...cat(8),publishers:v2},keys.privateKey,'test-key'));assert.equal(r.status,409); // same list: version only goes up
 r=await h.request('/v1/catalogue',bySigner({...cat(9),publishers:v1},keys.privateKey,'test-key'));assert.equal(r.status,400);assert.equal((await r.json()).error,'publishers_not_deployed');
 await h.restart();r=await h.request('/v1/catalogue');assert.equal(r.status,200);assert.equal(JSON.parse(await r.text()).version,8);
 // Deploying an older list again (or another list under version 2) changes nothing.
 for(const back of [v1,publishers({'test-key':pub,'leaked-key':leakedPub},2)]){
  await h.redeploy({PUBLISHER_LIST:JSON.stringify(back)});
  r=await h.request('/v1/catalogue',bySigner({...cat(1e9),publishers:back},leaked.privateKey,'leaked-key'));assert.equal(r.status,409);assert.equal((await r.json()).error,'publishers_rollback');
  assert.equal((await h.request('/v1/catalogue')).status,404);
 }
});
// A catalogue stored before publisher lists (schema v1) is not served and is
// replaced by the first catalogue with the deployed list, whatever its version.
test('catalogue: a row from before publisher lists is not served and is replaced',async t=>{
 const h=await harness(t,{PUBLISHER_LIST:JSON.stringify(publishers({'test-key':pub}))});
 const payload=canonical({schema:'waf-profile-catalogue/v1',version:50,issued_at:now-5,expires_at:now+3600,profiles:[]});
 await (await h.storage()).fixture('seed-catalogue',null,{version:50,expires:now+3600,payload,key_id:'test-key',signature:sign(null,Buffer.from('waf-profile-catalogue/v1\n'+payload),keys.privateKey).toString('base64')});
 assert.equal((await h.request('/v1/catalogue')).status,404);
 assert.equal((await h.request('/v1/catalogue',signed(cat(1)))).status,201);
 const r=await h.request('/v1/catalogue');assert.equal(r.status,200);assert.equal(JSON.parse(await r.text()).version,1);
});
// The service remembers the newest list it was deployed with, also before any
// catalogue carries it: deploying the older list again changes nothing.
test('catalogue: deploying an older list again is refused before any upload',async t=>{
 const leaked=generateKeyPairSync('ed25519'),leakedPub=leaked.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
 const v1=publishers({'test-key':pub,'leaked-key':leakedPub}),v2=publishers({'test-key':pub},2);
 const h=await harness(t,{PUBLISHER_LIST:JSON.stringify(v2)});
 assert.equal((await h.request('/v1/catalogue')).status,404);
 await h.redeploy({PUBLISHER_LIST:JSON.stringify(v1)});
 const payload=canonical({...cat(1e9),publishers:v1});
 const r=await h.request('/v1/catalogue',{payload,key_id:'leaked-key',signature:sign(null,Buffer.from('waf-profile-catalogue/v2\n'+payload),leaked.privateKey).toString('base64')});
 assert.equal(r.status,409);assert.equal((await r.json()).error,'publishers_rollback');
 // Another signature over the same list content is the same list.
 await h.redeploy({PUBLISHER_LIST:JSON.stringify({...v2,signature:'A'.repeat(85)+'Q=='})});
 assert.equal((await h.request('/v1/catalogue',signed({...cat(1),publishers:v2}))).status,201);
 assert.equal((await h.request('/v1/catalogue')).status,200);
});
