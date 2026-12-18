import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {canonical} from '../src/contract.mjs';
import {validateCatalogue} from '../src/catalogue.mjs';
// Same vectors as the plugin (internal/community/publishers_vectors_test.go):
// the shape of the publisher list a catalogue carries.
const vectors=JSON.parse(await readFile(new URL('../../community/testdata/publishers.json',import.meta.url),'utf8'));
assert.ok(vectors.length>=15);
for(const v of vectors)test('publisher list golden: '+v.name,()=>{
 const now=1800000000,c={schema:'waf-profile-catalogue/v2',version:1,issued_at:now-10,profiles:[],publishers:v.publishers};
 if(v.valid)assert.doesNotThrow(()=>validateCatalogue(canonical(c),now));
 else assert.throws(()=>validateCatalogue(canonical(c),now),new RegExp('^Error: '+v.error+'$'));
});
