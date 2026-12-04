import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {canonical,sanitize,parseProposal} from '../src/contract.mjs';
const vectors=JSON.parse(readFileSync(new URL('../../community/testdata/privacy.json',import.meta.url),'utf8'));
for(const v of vectors)test('privacy parity: '+v.name,()=>{
 if(v.error)assert.throws(()=>sanitize(v.input),e=>e.message===v.error);
 else {const wire=canonical(sanitize(v.input));assert.equal(wire,v.output);assert.equal(canonical(parseProposal(wire)),wire);}
});
test('UTF-8 raw path bound is identical to Go',()=>{
 const p={...vectors[0].input,path:'/api/'+'é'.repeat(5000)+'/view'};
 assert.throws(()=>sanitize(p),e=>e.message==='This exception is not safe to publish; it must stay local.');
});
test('v1 and unsanitized wire rejected',()=>{
 const p=vectors[0].input;
 assert.throws(()=>parseProposal(canonical({...p,schema:'waf-profile-proposal/v1'})));
 assert.throws(()=>parseProposal(canonical({...p,path:'/api/123/view'})));
});
