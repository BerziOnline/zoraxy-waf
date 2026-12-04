import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {canonical} from '../src/contract.mjs';
import {harness} from './worker.test.mjs';
const keys=generateKeyPairSync('ed25519');
const pub=keys.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
const now=Math.floor(Date.now()/1000);
const cat=(version=1)=>({schema:'waf-profile-catalogue/v1',version,issued_at:now-5,expires_at:now+3600,profiles:[]});
const signed=p=>{const payload=typeof p==='string'?p:canonical(p);return {payload,key_id:'test-key',signature:sign(null,Buffer.from('waf-profile-catalogue/v1\n'+payload),keys.privateKey).toString('base64')};};
test('full 256 KiB signed catalogue survives SQLite restart byte for byte',async t=>{
 const h=await harness(t,{CATALOGUE_PUBLIC_KEYS:JSON.stringify({'test-key':pub})});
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

test('catalogue durable publication: signature, exact bytes, monotonic version, expiry, size and rate limit',async t=>{
 const h=await harness(t,{CATALOGUE_PUBLIC_KEYS:JSON.stringify({'test-key':pub})});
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
 assert.equal((await h.request('/v1/catalogue',signed({...cat(2),expires_at:now-1}))).status,400);
 assert.equal((await h.request('/v1/catalogue',signed({...cat(2),schema:'wrong'}))).status,400);
 assert.equal((await h.request('/v1/catalogue',signed(' '.repeat(262145)))).status,413);
 assert.equal(await (await h.request('/v1/catalogue')).text(),one.payload);
 const two=signed(cat(2));assert.equal((await h.request('/v1/catalogue',two)).status,201);
 assert.equal((await h.request('/v1/catalogue',one)).status,409);
 for(let i=0;i<8;i++)assert.equal((await h.request('/v1/catalogue',undefined,{ip:'198.51.100.199'})).status,200);
 assert.equal((await h.request('/v1/catalogue',undefined,{ip:'198.51.100.199'})).status,200); // cache hits do not use the proposal limit
 assert.equal(h.calls.length,0);
});
