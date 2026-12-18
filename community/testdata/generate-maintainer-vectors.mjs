// Regenerates maintainer-signatures.json: the bytes the broker's offline
// helpers (community-broker/tools/sign-approval.mjs, sign-rejection.mjs) write
// for one fixed key and proposal. catalogue-tool approve/reject must write the
// same bytes (internal/community/maintainer_test.go); the broker test checks
// that the helpers still do (community-broker/test/maintainer.test.mjs).
// Run from the repository root: node community/testdata/generate-maintainer-vectors.mjs
import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {canonical,parseProposal,changeFor,fingerprint,diffHash} from '../../community-broker/src/contract.mjs';
export const pemFromSeed=seed=>['-----BEGIN','PRIVATE KEY-----\n'].join(' ')+Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]).toString('base64')+'\n'+['-----END','PRIVATE KEY-----\n'].join(' ');

const broker=resolve('community-broker');
// Test key only: seed 0..31 (the file stores the seed, never a PEM key).
const seed=Buffer.from(Array.from({length:32},(_,i)=>i));
const keyPem=pemFromSeed(seed);
const p=parseProposal(canonical({schema:'waf-profile-proposal/v2',service:'new-service',kind:'exception',rules:[942100],target_class:'sqli',argument:'json.message',method:'POST',path:'/api/*/posts',profile_version:0}));
const diff=changeFor(p);
const artifact=canonical({proposal:p,diff});
const fp=await fingerprint(p),dh=await diffHash(diff);
const challenge=canonical({schema:'waf-profile-approval/v1',audience:'test-instance',fingerprint:fp,diff_hash:dh,nonce:'1234567890abcdef1234567890abcdef',expires:4102444800});
const dir=mkdtempSync(join(tmpdir(),'maintainer-'));
try{
 const put=(n,b)=>{const f=join(dir,n);writeFileSync(f,b,{mode:0o600});return f;};
 const a=put('artifact.json',artifact),c=put('challenge.json',challenge),k=put('key.pem',keyPem);
 const approval=execFileSync('node',['tools/sign-approval.mjs',a,c,'7',k,'--approve-diff',dh],{cwd:broker,encoding:'utf8'});
 // The rejection carries its own expiry (now + 300 s): fix the clock.
 const clock='data:text/javascript,Date.now=()=>1800000000000';
 const rejection=execFileSync('node',['--import',clock,'tools/sign-rejection.mjs',c,'7',k,'--reject-fingerprint',fp],{cwd:broker,encoding:'utf8'});
 writeFileSync('community/testdata/maintainer-signatures.json',JSON.stringify({key_seed_hex:seed.toString('hex'),artifact,challenge,issue:7,approve_diff:dh,approval,rejection_now:1800000000,rejection_fingerprint:fp,rejection},null,1)+'\n');
}finally{rmSync(dir,{recursive:true,force:true});}
