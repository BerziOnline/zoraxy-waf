import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { canonical, fingerprint, changeFor, diffHash } from '../src/contract.mjs';

test('offline signer requires explicit exact diff approval and emits usable canonical wire',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'community-approval-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const p={schema:'waf-profile-proposal/v2',service:'immich',profile_version:2,kind:'exception',rules:[920420],target_class:'protocol',argument:'',method:'GET',path:'/api/server/version'};
 const artifact={proposal:p,diff:changeFor(p)};const hash=await diffHash(artifact.diff);
 const challenge={schema:'waf-profile-approval/v1',audience:'test-instance',fingerprint:await fingerprint(p),diff_hash:hash,nonce:'a'.repeat(32),expires:Math.floor(Date.now()/1000)+3600};
 const keys=generateKeyPairSync('ed25519');
 await writeFile(join(dir,'artifact.json'),canonical(artifact));await writeFile(join(dir,'challenge.json'),canonical(challenge));
 await writeFile(join(dir,'key.pem'),keys.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
 const args=[resolve('tools/sign-approval.mjs'),join(dir,'artifact.json'),join(dir,'challenge.json'),'1',join(dir,'key.pem'),'--approve-diff'];
 const run=spawnSync(process.execPath,[...args,hash],{encoding:'utf8'});assert.equal(run.status,0,run.stderr);
 const envelope=JSON.parse(run.stdout);assert.equal(run.stdout,canonical(envelope));
 assert.equal(verify(null,Buffer.from('waf-profile-approval/v1\n'+canonical(envelope.grant)),keys.publicKey,Buffer.from(envelope.signature,'base64')),true);
 assert.notEqual(spawnSync(process.execPath,[...args,'b'.repeat(64)]).status,0);
 artifact.diff.next_version=999;await writeFile(join(dir,'artifact.json'),canonical(artifact));
 assert.notEqual(spawnSync(process.execPath,[...args,hash]).status,0);
});
