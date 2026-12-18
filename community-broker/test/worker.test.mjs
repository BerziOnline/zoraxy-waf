import test from 'node:test';
import assert from 'node:assert/strict';
import { Miniflare } from 'miniflare';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { canonical, fingerprint, changeFor, diffHash } from '../src/contract.mjs';
import { publishers } from './publishers.mjs';

const sample={schema:'waf-profile-proposal/v2',service:'mattermost',profile_version:3,kind:'exception',rules:[942100],target_class:'sqli',argument:'json.message',method:'POST',path:'/api/v4/posts'};
const keys=generateKeyPairSync('ed25519');
const publicKey=keys.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
const bindings={ENABLED:'true',GITHUB_REPO:'example/private-intake',GITHUB_TOKEN:'synthetic-test-token',RATE_KEY:'synthetic-test-rate-key-at-least-32-characters',AUDIENCE:'test-broker-instance',PUBLISHER_LIST:JSON.stringify(publishers({approver:publicKey}))};
// The Worker counts per minute and per day and resets a counter when its window
// changes (src/worker.mjs admit). Budget tests that need several requests in one
// window start right after a minute boundary when less than `need` ms remain.
export async function freshMinute(need=20000){const left=60000-Date.now()%60000;if(left<need)await new Promise(r=>setTimeout(r,left+100));}
export async function harness(t,overrides={}) {
  const dir=await mkdtemp(join(tmpdir(),'community-broker-'));
  const issues=new Map();const calls=[];let mode='ok',seq=0,instance;
  const outbound=async req=>{
    const u=new URL(req.url);assert.equal(u.origin,'https://api.github.com');assert.equal(req.headers.get('Authorization'),'Bearer synthetic-test-token');
    assert.equal(req.headers.get('Cookie'),null);assert.equal(req.headers.get('CF-Connecting-IP'),null);
    calls.push([req.method,u.pathname]);
    if(u.pathname==='/repos/example/private-intake')return Response.json({private:mode!=='public',full_name:'example/private-intake'});
    if(u.pathname==='/repos/example/private-intake/issues' && req.method==='POST'){
      const body=await req.json();assert.deepEqual(body.labels,[]);const issue={number:issues.size+1,...body};issues.set(issue.number,issue);
      if(mode==='lost')return new Response('synthetic failure',{status:503});
      return Response.json(issue,{status:201});
    }
    const i=issues.get(Number(u.pathname.split('/').pop()));
    if(!i)return new Response(null,{status:404});
    if(req.method==='PATCH'){const patch=await req.json();if(mode==='patch-fail')return new Response(null,{status:503});Object.assign(i,patch);}
    return Response.json(mode==='tamper'?{...i,body:i.body+'edited'}:mode==='null-body'&&i.body===''?{...i,body:null}:i);
  };
  const create=()=>new Miniflare({modules:true,modulesRules:[{type:'ESModule',include:['**/*.js'],fallthrough:true}],scriptPath:resolve('test/entry.mjs'),compatibilityDate:'2026-07-30',
    bindings:{...bindings,...overrides},durableObjects:{INTAKE:{className:'TestIntake',useSQLite:true}},durableObjectsPersist:dir,outboundService:outbound});
  instance=create();
  t.after(async()=>{await instance.dispose();await rm(dir,{recursive:true,force:true});});
  return {
    issues,calls,setMode:m=>{mode=m},
    async restart(){await instance.dispose();instance=create()},
    // Deploy again with other bindings (e.g. a new publisher list), same storage.
    async redeploy(changed){await instance.dispose();overrides={...overrides,...changed};instance=create()},
    async storage(){
      const ns=await instance.getDurableObjectNamespace('INTAKE');const stub=ns.get(ns.idFromName('intake-v1'));
      const run=async(op,key,value)=>(await stub.fetch('https://test.invalid/__fixture-storage',{method:'POST',body:JSON.stringify({op,key,value})})).json();
      return {get:key=>run('get',key),put:(key,value)=>run('put',key,value),fixture:(op,key,value)=>run(op,key,value)};
    },
    async request(path,body,options={}){
      const headers={'CF-Connecting-IP':options.ip||'192.0.2.'+(++seq),'Content-Type':'application/json',...options.headers};
      return instance.dispatchFetch('https://broker.invalid'+path,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:typeof body==='string'?body:canonical(body)});
    },
    challenge(){const body=issues.values().next().value.body;return JSON.parse(body.split('```json\n')[2].split('\n```')[0]);}
  };
}
test('IPv6 /64, independent fetch budget, distinct day codes, signed reject deletion',async t=>{
 const h=await harness(t);await freshMinute();const id=await fingerprint(sample);
 for(let i=1;i<=8;i++)assert.equal((await h.request('/v1/proposals',sample,{ip:'2001:db8:1::'+i})).status,202);
 assert.equal((await h.request('/v1/proposals',sample,{ip:'2001:db8:1::99'})).status,429,'one /64 budget');
 assert.equal((await h.request('/v1/approved/'+id,undefined,{ip:'2001:db8:1::99'})).status,404,'fetch has its own budget');
 assert.match(h.issues.get(1).body,/Distinct day codes: 1/);
 assert.equal((await h.request('/v1/proposals',sample,{ip:'2001:db8:2::1'})).status,202);
 assert.match(h.issues.get(1).body,/Distinct day codes: 2/);
 const challenge=h.challenge();
 const grant={...challenge,schema:'waf-profile-rejection/v1',issue_number:1};
 const envelope={grant,signature:sign(null,Buffer.from('waf-profile-rejection/v1\n'+canonical(grant)),keys.privateKey).toString('base64')};
 assert.equal((await h.request('/v1/reject',approval(challenge))).status,403,'approval cannot authorize deletion');
 h.setMode('patch-fail');assert.equal((await h.request('/v1/reject',envelope)).status,503);
 const storage=await h.storage();assert.ok(await storage.get('p:'+id),'do not free slot before GitHub readback');
 // A publisher removed from the deployed list can no longer answer.
 const other=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
 h.setMode('ok');await h.redeploy({PUBLISHER_LIST:JSON.stringify(publishers({other},2))});assert.equal((await h.request('/v1/reject',envelope)).status,403,'removed publisher');
 // Deploying the older list again is a rollback: no answer counts until a newer list is deployed.
 await h.redeploy({PUBLISHER_LIST:JSON.stringify(publishers({approver:publicKey}))});let back=await h.request('/v1/reject',envelope);assert.equal(back.status,409);assert.equal((await back.json()).error,'publishers_rollback');
 await h.redeploy({PUBLISHER_LIST:JSON.stringify(publishers({approver:publicKey},3))});assert.equal((await h.request('/v1/reject',envelope)).status,200);
 assert.equal(h.issues.get(1).state,'closed');assert.equal(h.issues.get(1).body,'');assert.equal(await (await h.storage()).get('p:'+id),null);
 assert.equal((await h.request('/v1/approved/'+id)).status,404);
});

function rejection(challenge){const grant={...challenge,schema:'waf-profile-rejection/v1',issue_number:1};return {grant,signature:sign(null,Buffer.from('waf-profile-rejection/v1\n'+canonical(grant)),keys.privateKey).toString('base64')}}
test('approved cannot be rejected',async t=>{const h=await harness(t);await h.request('/v1/proposals',sample);const ch=h.challenge();assert.equal((await h.request('/v1/approve',approval(ch))).status,200);assert.equal((await h.request('/v1/reject',rejection(ch))).status,409);assert.notEqual(h.issues.get(1).body,'');});
test('null body deletion readback',async t=>{const h=await harness(t);await h.request('/v1/proposals',sample);const ch=h.challenge();h.setMode('null-body');assert.equal((await h.request('/v1/reject',rejection(ch))).status,200);assert.equal(await (await h.storage()).get('p:'+await fingerprint(sample)),null);});
test('approved slots and expired uncertain slots',async t=>{
 const h=await harness(t);await h.request('/v1/proposals',sample);const st=await h.storage(),fp=await fingerprint(sample),r=await st.get('p:'+fp);
 for(let i=0;i<256;i++)await st.put('p:'+String(i).padStart(64,'0'),{...r,status:'approved'});
 assert.equal((await h.request('/v1/proposals',{...sample,profile_version:4})).status,202,'approved records must not consume pending capacity');
 const fresh={...sample,profile_version:5},id=await fingerprint(fresh);await st.put('p:'+id,{...r,status:'uncertain',issue:0,created:Date.now()-8*86400000});
 assert.equal((await h.request('/v1/proposals',fresh)).status,202,'expired issue-less uncertain record must not lock fingerprint');
});
test('unsigned flood cannot exhaust maintainer access',async t=>{
 const h=await harness(t);await h.request('/v1/proposals',sample);const ch=h.challenge(),st=await h.storage(),now=Date.now();
 await st.put('maintainer-limits',{day:Math.floor(now/86400000),minute:Math.floor(now/60000),total:100,minuteTotal:20,issues:0,clients:{}});
 for(let i=0;i<10;i++)assert.ok([403,429].includes((await h.request('/v1/reject',{}, {ip:'198.51.100.1'})).status));
 assert.equal((await h.request('/v1/approve',approval(ch),{ip:'198.51.100.1'})).status,200,'valid signature bypasses unsigned source budget');
});
test('only today codes and distinct-day count',async t=>{
 const h=await harness(t);await h.request('/v1/proposals',sample);const fp=await fingerprint(sample),st=await h.storage(),r=await st.get('p:'+fp),day=Math.floor(Date.now()/86400000);
 await st.put('p:'+fp,{...r,signalDay:day-1,distinctDays:1,dayCodes:['legacy-private-code']});await st.fixture('seed-signals',fp,{day:day-1,count:2});
 assert.equal((await h.request('/v1/proposals',sample)).status,202);const updated=await st.get('p:'+fp);
 assert.equal(updated.dayCodes,undefined);assert.equal(updated.distinctDays,2);assert.ok((await st.fixture('signals')).every(r=>r.day===day));assert.match(h.issues.get(1).body,/distinct days: 2/);
 await st.fixture('seed-signals',fp,{day:day-1,count:1});await st.fixture('alarm');assert.ok((await st.fixture('signals')).every(r=>r.day===day),'idle expiry alarm removes yesterday');
});
test('saturation acknowledges and signal repair precedes review',async t=>{
 const h=await harness(t);await h.request('/v1/proposals',sample);const ch=h.challenge(),fp=await fingerprint(sample),st=await h.storage(),r=await st.get('p:'+fp),day=Math.floor(Date.now()/86400000);
 await st.fixture('seed-signals',fp,{day,count:1024});await st.put('p:'+fp,{...r,signalDay:day,distinctDays:1,dayCodes:Array.from({length:1024},(_,i)=>String(i).padStart(64,'0'))});
 assert.equal((await h.request('/v1/proposals',sample)).status,202,'saturation must not pause the whole plugin');
 const pending=await st.get('p:'+fp);pending.body=pending.body.trimEnd()+'\nPending signal update\n';pending.signalPending=true;await st.put('p:'+fp,pending);
 assert.equal((await h.request('/v1/approve',approval(ch))).status,200,'pending count update repaired before exact issue validation');
});
test('repair before rejection without another duplicate',async t=>{const h=await harness(t);await h.request('/v1/proposals',sample);const ch=h.challenge(),st=await h.storage(),fp=await fingerprint(sample),r=await st.get('p:'+fp);r.body=r.body.trimEnd()+'\nPending daily count\n';r.signalPending=true;await st.put('p:'+fp,r);assert.equal((await h.request('/v1/reject',rejection(ch))).status,200);assert.equal(h.issues.get(1).body,'');});
test('duplicate issue formatting is stable',async t=>{const h=await harness(t);await h.request('/v1/proposals',sample);const before=h.issues.get(1).body.split('\n\n').length;for(let i=0;i<3;i++)assert.equal((await h.request('/v1/proposals',sample)).status,202);assert.equal(h.issues.get(1).body.split('\n\n').length,before);});

function approval(challenge,patch={},key=keys.privateKey){const grant={...challenge,issue_number:1,...patch};const signature=sign(null,Buffer.from('waf-profile-approval/v1\n'+canonical(grant)),key).toString('base64');return {grant,signature};}

test('real Worker + SQLite DO: private intake, exact readback, persistent dedup, manual publication and replay',async t=>{
  const h=await harness(t);const id=await fingerprint(sample);
  let r=await h.request('/v1/proposals',sample);assert.equal(r.status,202,canonical({response:await r.clone().text(),calls:h.calls}));assert.deepEqual(await r.json(),{schema:'waf-profile-receipt/v1',fingerprint:id});
  assert.equal((await h.request('/v1/approved/'+id)).status,404);
  await h.restart();assert.equal((await h.request('/v1/proposals',sample)).status,202);
  assert.equal(h.calls.filter(c=>c[0]==='POST').length,1);
  const grant=approval(h.challenge());
  assert.equal((await h.request('/v1/approve',grant)).status,200);
  const published=await h.request('/v1/approved/'+id);assert.equal(published.status,200);
  assert.equal(await published.text(),canonical({proposal:sample,diff:changeFor(sample)}));
  await h.restart();assert.equal((await h.request('/v1/approve',grant)).status,409);
  assert.equal(h.calls.filter(c=>c[0]==='POST').length,1);
});
test('tampering, wrong key, issue edits, different deployment and expired challenge cannot publish',async t=>{
  const h=await harness(t);const id=await fingerprint(sample);assert.equal((await h.request('/v1/proposals',sample)).status,202);
  const challenge=h.challenge();assert.equal(challenge.diff_hash,await diffHash(changeFor(sample)));
  for(const patch of [{fingerprint:'a'.repeat(64)},{diff_hash:'b'.repeat(64)},{nonce:'c'.repeat(32)},{audience:'another-instance'},{expires:1}]){
    assert.equal((await h.request('/v1/approve',approval(challenge,patch))).status,403);
  }
  const tampered=approval(challenge);tampered.grant.issue_number=2;
  assert.equal((await h.request('/v1/approve',tampered)).status,403);
  assert.equal((await h.request('/v1/approve',approval(challenge,{},generateKeyPairSync('ed25519').privateKey))).status,403);
  h.setMode('tamper');assert.equal((await h.request('/v1/approve',approval(challenge))).status,503);
  assert.equal((await h.request('/v1/approved/'+id)).status,404);
});
test('public repository refused; lost delivery response cannot generate duplicate issues; exact manual reconciliation',async t=>{
  const h=await harness(t);h.setMode('public');assert.equal((await h.request('/v1/proposals',sample)).status,503);
  assert.equal(h.calls.filter(c=>c[0]==='POST').length,0);
  h.setMode('lost');const p={...sample,profile_version:4};assert.equal((await h.request('/v1/proposals',p)).status,503);
  await h.restart();h.setMode('ok');assert.equal((await h.request('/v1/proposals',p)).status,503);
  assert.equal(h.calls.filter(c=>c[0]==='POST').length,1);
  assert.equal((await h.request('/v1/approve',approval(h.challenge()))).status,200);
  assert.equal((await h.request('/v1/proposals',p)).status,202);
});
test('durable rate limits survive restart and daily issue cap is reserved before GitHub',async t=>{
  const h=await harness(t);
  await freshMinute();
  for(let i=0;i<8;i++)assert.equal((await h.request('/v1/proposals',sample,{ip:'198.51.100.1'})).status,202);
  await h.restart();const rate=await h.request('/v1/proposals',sample,{ip:'198.51.100.1'});assert.equal(rate.status,429);assert.ok(Number(rate.headers.get('Retry-After'))>0);
  const storage=await h.storage();const ledger=await storage.get('limits');ledger.issues=100;await storage.put('limits',ledger);
  const cap=await h.request('/v1/proposals',{...sample,profile_version:4});assert.equal(cap.status,429);assert.equal((await cap.json()).error,'daily_cap');
  assert.equal(h.calls.filter(c=>c[0]==='POST').length,1);
  const raw=JSON.stringify(await storage.get('limits'));assert.equal(raw.includes('198.51.100.1'),false);
});
test('parallel duplicates create one issue, storage/cost stays bounded',async t=>{
  const h=await harness(t);
  const responses=await Promise.all(Array.from({length:6},()=>h.request('/v1/proposals',sample)));
  assert.ok(responses.every(r=>r.status===202));assert.equal(h.calls.filter(c=>c[0]==='POST').length,1);
  const storage=await h.storage();const id=await fingerprint(sample);const r=await storage.get('p:'+id);
  for(let i=0;i<255;i++)await storage.put('p:'+String(i).padStart(64,'0'),r);
  const cap=await h.request('/v1/proposals',{...sample,profile_version:5});assert.equal(cap.status,503);assert.equal((await cap.json()).error,'capacity');
});
test('actual expired grants and post-intake artifact tampering fail closed',async t=>{
  const h=await harness(t);const id=await fingerprint(sample);assert.equal((await h.request('/v1/proposals',sample)).status,202);
  const challenge=h.challenge();const storage=await h.storage();const r=await storage.get('p:'+id);
  r.artifact=canonical({proposal:{...sample,profile_version:99},diff:changeFor({...sample,profile_version:99})});await storage.put('p:'+id,r);
  assert.equal((await h.request('/v1/approve',approval(challenge))).status,403);
  r.artifact=canonical({proposal:sample,diff:changeFor(sample)});r.challenge={...challenge,audience:'copied-deployment'};await storage.put('p:'+id,r);
  assert.equal((await h.request('/v1/approve',approval(r.challenge))).status,403);
  r.challenge={...challenge,expires:1};await storage.put('p:'+id,r);
  assert.equal((await h.request('/v1/approve',approval(r.challenge))).status,403);
});
test('default off, strict body/schema, no unsupported scopes or raw values leave the Worker',async t=>{
  const off=await harness(t,{ENABLED:'false'});assert.equal((await off.request('/v1/proposals',sample)).status,503);assert.equal(off.calls.length,0);
  const h=await harness(t);
  for(const body of [canonical({...sample,host:'private.invalid'}),canonical({...sample,path:'/api/v4/posts/123'}),canonical({...sample,rules:[949110]}),canonical(sample)+'{}'])assert.equal((await h.request('/v1/proposals',body)).status,400);
  assert.equal((await h.request('/v1/proposals','x'.repeat(2049))).status,413);
  assert.equal((await h.request('/v1/proposals',sample,{headers:{'Content-Type':'text/plain'}})).status,415);
  assert.equal((await h.request('/v1/proposals?raw=secret',sample)).status,404);
  assert.equal((await h.request('/__fixture-storage',{op:'get',key:'limits'})).status,404);
  assert.equal((await readFile('.dry-run/worker.js','utf8')).includes('__fixture-storage'),false);
  assert.equal(h.calls.length,0);
  const golden=JSON.parse(await readFile('../community/testdata/privacy.json','utf8'))[0];
  assert.equal(canonical(golden.input),golden.output);assert.equal(await fingerprint(golden.input),golden.fingerprint);
});
// A rejection is valid as long as the proposal's challenge, like an approval:
// it is bound to the challenge (nonce, expiry), not to a few minutes.
test('rejection is valid until the challenge expires, not only for minutes',async t=>{
 const h=await harness(t);await h.request('/v1/proposals',sample);const challenge=h.challenge();
 const signed=grant=>({grant,signature:sign(null,Buffer.from('waf-profile-rejection/v1\n'+canonical(grant)),keys.privateKey).toString('base64')});
 for(const expires of [Math.floor(Date.now()/1000)-1,Math.max(challenge.expires,Math.floor(Date.now()/1000)+7*86400+600)+5])assert.equal((await h.request('/v1/reject',signed({...challenge,schema:'waf-profile-rejection/v1',expires,issue_number:1}))).status,403,String(expires));
 assert.equal((await h.request('/v1/reject',signed({...challenge,schema:'waf-profile-rejection/v1',issue_number:1}))).status,200);
});
// A proposal past its deadline can still be removed with a short rejection.
test('a proposal whose challenge expired can still be rejected for seven days',async t=>{
 const h=await harness(t);await h.request('/v1/proposals',sample);const challenge=h.challenge();
 const st=await h.storage(),r=await st.get('p:'+challenge.fingerprint);await st.put('p:'+challenge.fingerprint,{...r,challenge:{...r.challenge,expires:Math.floor(Date.now()/1000)-10}});
 const signed=grant=>({grant,signature:sign(null,Buffer.from('waf-profile-rejection/v1\n'+canonical(grant)),keys.privateKey).toString('base64')});
 assert.equal((await h.request('/v1/reject',signed({...challenge,schema:'waf-profile-rejection/v1',expires:Math.floor(Date.now()/1000)+7*86400,issue_number:1}))).status,200);
 assert.equal(h.issues.get(1).body,'');
});
