import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
// The offline helpers still write the pinned bytes; catalogue-tool approve and
// reject write the same (internal/community/maintainer_test.go).
const pemFromSeed=seed=>['-----BEGIN','PRIVATE KEY-----\n'].join(' ')+Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]).toString('base64')+'\n'+['-----END','PRIVATE KEY-----\n'].join(' ');
const v=JSON.parse(readFileSync(new URL('../../community/testdata/maintainer-signatures.json',import.meta.url),'utf8'));
const broker=new URL('..',import.meta.url).pathname;
test('approval and rejection helpers write the pinned bytes',()=>{
 const dir=mkdtempSync(join(tmpdir(),'maintainer-'));
 try{
  const put=(n,b)=>{const f=join(dir,n);writeFileSync(f,b,{mode:0o600});return f;};
  const a=put('artifact.json',v.artifact),c=put('challenge.json',v.challenge),k=put('key.pem',pemFromSeed(Buffer.from(v.key_seed_hex,'hex')));
  assert.equal(execFileSync('node',['tools/sign-approval.mjs',a,c,String(v.issue),k,'--approve-diff',v.approve_diff],{cwd:broker,encoding:'utf8'}),v.approval);
  const clock=`data:text/javascript,Date.now=()=>${v.rejection_now*1000}`;
  assert.equal(execFileSync('node',['--import',clock,'tools/sign-rejection.mjs',c,String(v.issue),k,'--reject-fingerprint',v.rejection_fingerprint],{cwd:broker,encoding:'utf8'}),v.rejection);
 }finally{rmSync(dir,{recursive:true,force:true});}
});
