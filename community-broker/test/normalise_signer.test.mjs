import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,verify} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {sourceBudgetKey} from '../src/worker.mjs';
import {canonical} from '../src/contract.mjs';

test('source identity normalizes IPv6 /64 and mapped IPv4',()=>{
 assert.equal(sourceBudgetKey('2001:db8:1::1'),sourceBudgetKey('2001:0db8:0001:0000:ffff:1:2:3'));
 assert.notEqual(sourceBudgetKey('2001:db8:1::1'),sourceBudgetKey('2001:db8:2::1'));
 assert.equal(sourceBudgetKey('::ffff:192.0.2.1'),'192.0.2.1');
 for(const s of ['','host.example','192.0.2.999','01.2.3.4','fe80::1%eth0','2001:db8::x'])assert.throws(()=>sourceBudgetKey(s));
});
test('offline rejection signer binds exact fingerprint and rejection domain',()=>{
 const dir=mkdtempSync(join(tmpdir(),'rejection-test-'));try{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const challenge={schema:'waf-profile-approval/v1',audience:'test-broker-instance',fingerprint:'a'.repeat(64),diff_hash:'b'.repeat(64),nonce:'c'.repeat(32),expires:Math.floor(Date.now()/1000)+3600};
  const path=join(dir,'challenge.json'),key=join(dir,'key.pem');writeFileSync(path,canonical(challenge));writeFileSync(key,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  const args=['tools/sign-rejection.mjs',path,'1',key,'--reject-fingerprint',challenge.fingerprint];
  const r=spawnSync(process.execPath,args,{encoding:'utf8'});assert.equal(r.status,0,r.stderr);
  const e=JSON.parse(r.stdout);assert.equal(canonical(e),r.stdout);assert.equal(e.grant.schema,'waf-profile-rejection/v1');assert.ok(Math.abs(e.grant.expires-Math.max(challenge.expires,Date.now()/1000+7*86400))<10,String(e.grant.expires)); // as long as the challenge, at least seven days
  assert.ok(verify(null,Buffer.from('waf-profile-rejection/v1\n'+canonical(e.grant)),publicKey,Buffer.from(e.signature,'base64')));
  assert.equal(verify(null,Buffer.from('waf-profile-approval/v1\n'+canonical(e.grant)),publicKey,Buffer.from(e.signature,'base64')),false);
  args[args.length-1]='d'.repeat(64);assert.notEqual(spawnSync(process.execPath,args,{encoding:'utf8'}).status,0);
  // A challenge past its deadline still gets a rejection valid for seven days.
  writeFileSync(path,canonical({...challenge,expires:Math.floor(Date.now()/1000)-1}));args[args.length-1]=challenge.fingerprint;const late=spawnSync(process.execPath,args,{encoding:'utf8'});assert.equal(late.status,0,late.stderr);const g=JSON.parse(late.stdout).grant;assert.ok(Math.abs(g.expires-(Date.now()/1000+7*86400))<10,String(g.expires));
 }finally{rmSync(dir,{recursive:true,force:true})}
});
