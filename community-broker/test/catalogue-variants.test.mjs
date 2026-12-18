import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {canonical} from '../src/contract.mjs';
import {publishers as list} from './publishers.mjs';
const publishers=list({'publisher-1':'A'.repeat(43)+'='});
import {validateCatalogue} from '../src/catalogue.mjs';
const vectors=JSON.parse(await readFile(new URL('../../community/testdata/catalogue-variants.json',import.meta.url),'utf8'));
for(const v of vectors)test('catalogue variant golden: '+v.name,()=>{
 const now=1800000000;
 const c={schema:'waf-profile-catalogue/v2',version:1,issued_at:now-10,publishers,profiles:[{schema_version:1,id:'mattermost',name:'Mattermost',version:1,homepage:'https://mattermost.com',detect:{paths:[]},methods:'website',exceptions:v.variants.map(variant=>({rules:[920420],method:'GET',path:'/api/view',argument:'',target_class:'protocol',reason:'Reviewed service exception.',...variant}))}]};
 if(v.valid)assert.doesNotThrow(()=>validateCatalogue(canonical(c),now));
 else assert.throws(()=>validateCatalogue(canonical(c),now),new RegExp(v.error||'duplicate'));
});
