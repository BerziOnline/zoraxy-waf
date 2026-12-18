import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {canonical} from '../src/contract.mjs';
import {harness} from './worker.test.mjs';
import {publishers} from './publishers.mjs';
import {pack,send} from '../tools/maintainer-package.mjs';

// The maintainer's one-step flow as the preparer runs it: pack the package from the
// community service, then send the signed answer (here signed in the test the
// way catalogue-tool does) and read the catalogue back.
const keys=generateKeyPairSync('ed25519'),pub=keys.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
const list=publishers({'publisher-1':pub});
const signed=(domain,grant)=>canonical({grant,signature:sign(null,Buffer.from(domain+'\n'+canonical(grant)),keys.privateKey).toString('base64')});
const proposal=argument=>({schema:'waf-profile-proposal/v2',service:'mattermost',profile_version:3,kind:'exception',rules:[942100],target_class:'sqli',argument,method:'POST',path:'/api/v4/posts'});
const parts=(h,n)=>{const p=h.issues.get(n).body.split('```json\n');return {artifact:JSON.parse(p[1].split('\n```')[0]),challenge:JSON.parse(p[2].split('\n```')[0])};};

test('review package: pack from the service, send the signed answer, read the catalogue back',async t=>{
 const h=await harness(t,{PUBLISHER_LIST:JSON.stringify(list)});
 const call=(method,path,body)=>h.request(path,method==='GET'?undefined:body);
 assert.equal((await h.request('/v1/proposals',proposal('json.message'))).status,202);
 assert.equal((await h.request('/v1/proposals',proposal('json.props'))).status,202);
 const one=parts(h,1),two=parts(h,2);
 const items=[{issue:1,...one,recommend:'approve',note:'reproduced'},{issue:2,...two,recommend:'reject',note:''}];
 const p=await pack(call,list,items,1800000000000);
 assert.deepEqual(p,{schema:'waf-review-package/v1',created:1800000000,publishers:list,published:null,items});
 await assert.rejects(pack(call,list,[{issue:1,artifact:one.artifact}]),/item/);
 const now=Math.floor(Date.now()/1000);
 const payload=canonical({schema:'waf-profile-catalogue/v2',version:1,issued_at:now-5,profiles:[],publishers:list});
 const answer={schema:'waf-review-answer/v1',
  approvals:[signed('waf-profile-approval/v1',{...one.challenge,issue_number:1})],
  rejections:[signed('waf-profile-rejection/v1',{...two.challenge,schema:'waf-profile-rejection/v1',issue_number:2})],
  catalogue:{payload,key_id:'publisher-1',signature:sign(null,Buffer.from('waf-profile-catalogue/v2\n'+payload),keys.privateKey).toString('base64')}};
 const results=await send(call,answer);
 assert.deepEqual(results.map(r=>[r.label,r.status,r.ok]),[['approval of issue #1',200,true],['catalogue v1',201,true],['catalogue v1 read back',200,true],['rejection of issue #2',200,true]]);
 assert.equal(h.issues.get(2).body,'');
 assert.equal((await h.request('/v1/approved/'+one.challenge.fingerprint)).status,200);
 const again=await pack(call,list,items);
 assert.deepEqual(again.published,answer.catalogue);
 // Sending the same answer again (e.g. after a failed catalogue upload) is
 // safe: approved stays approved, the catalogue counts once it is served.
 const twice=await send(call,{...answer,rejections:[]});
 assert.deepEqual(twice.map(r=>[r.label,r.status,r.ok,r.detail]),[['approval of issue #1',409,true,'already approved'],['catalogue v1',409,true,'already published'],['catalogue v1 read back',200,true,'']]);
 await assert.rejects(send(call,{schema:'other'}),/not a review answer/);
 // An approval the service refuses keeps the catalogue back.
 const v2=canonical({schema:'waf-profile-catalogue/v2',version:2,issued_at:now-5,profiles:[],publishers:list});
 const refused=await send(call,{schema:'waf-review-answer/v1',approvals:[signed('waf-profile-approval/v1',{...two.challenge,issue_number:2})],rejections:[],
  catalogue:{payload:v2,key_id:'publisher-1',signature:sign(null,Buffer.from('waf-profile-catalogue/v2\n'+v2),keys.privateKey).toString('base64')}});
 assert.deepEqual(refused.map(r=>[r.label,r.ok]),[['approval of issue #2',false],['catalogue v2',false]]);
 assert.equal(JSON.parse(await (await h.request('/v1/catalogue')).text()).version,1);
});
