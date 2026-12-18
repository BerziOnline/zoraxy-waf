import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {canonical} from '../src/contract.mjs';
import {publishers as list} from './publishers.mjs';
const publishers=list({'publisher-1':'A'.repeat(43)+'='});
import {validateCatalogue} from '../src/catalogue.mjs';
// Same vectors as the plugin (internal/community/withdraw_vectors_test.go).
const vectors=JSON.parse(await readFile(new URL('../../community/testdata/withdrawals.json',import.meta.url),'utf8'));
assert.ok(vectors.length>=10);
for(const v of vectors)test('withdrawal golden: '+v.name,()=>{
 const now=1800000000,c={schema:'waf-profile-catalogue/v2',version:1,issued_at:now-10,publishers,profiles:[],withdrawn:[v.withdrawal]};
 if(v.valid)assert.doesNotThrow(()=>validateCatalogue(canonical(c),now));
 // Refused by the withdrawal check itself (unknown keys: by the shared schema check), not by anything else.
 else assert.throws(()=>validateCatalogue(canonical(c),now),/^Error: (withdrawn|schema)$/);
});
test('withdrawn list: absent is fine, empty or over 64 is refused',()=>{
 const now=1800000000,base={schema:'waf-profile-catalogue/v2',version:1,issued_at:now-10,publishers,profiles:[]};
 assert.doesNotThrow(()=>validateCatalogue(canonical(base),now));
 assert.throws(()=>validateCatalogue(canonical({...base,withdrawn:[]}),now),/withdrawn/);
 const w=vectors.find(v=>v.valid).withdrawal;
 assert.throws(()=>validateCatalogue(canonical({...base,withdrawn:Array.from({length:65},()=>w)}),now),/withdrawn/);
 assert.throws(()=>validateCatalogue(canonical({...base,withdrawn:null}),now),/withdrawn/);
 assert.throws(()=>validateCatalogue(canonical({...base,withdrawn:[w,w]}),now),/withdrawn/);
 assert.throws(()=>validateCatalogue(canonical({...base,withdrawn:[w,{...w,reason:'Another reason for the same line.'}]}),now),/withdrawn/);
});
