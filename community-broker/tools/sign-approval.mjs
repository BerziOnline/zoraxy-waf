import { readFileSync, statSync } from 'node:fs';
import { createPrivateKey, sign, createPublicKey } from 'node:crypto';
import { canonical, exactKeys, parseProposal, fingerprint, diffHash, changeFor } from '../src/contract.mjs';

// Offline only: emit one request, never fetch or publish. The explicit hash
// argument is the operator's approval of the complete locally reviewed change.
const [artifactPath,challengePath,issue,privateKeyPath,flag,approvedHash]=process.argv.slice(2);
if(!artifactPath||!challengePath||!privateKeyPath||flag!=='--approve-diff'||!/^\d+$/.test(issue||'')||!/^[a-f0-9]{64}$/.test(approvedHash||''))throw Error('Usage: sign-approval.mjs artifact.json challenge.json issue-number private-key.pem --approve-diff <reviewed-hash>');
for(const path of [artifactPath,challengePath,privateKeyPath])if(statSync(path).size>16384)throw Error('oversize input');
const artifact=JSON.parse(readFileSync(artifactPath,'utf8'));
exactKeys(artifact,['proposal','diff']);
const p=parseProposal(canonical(artifact.proposal));
if(canonical(artifact.diff)!==canonical(changeFor(p)))throw Error('unexpected diff');
const challenge=JSON.parse(readFileSync(challengePath,'utf8'));
exactKeys(challenge,['schema','audience','fingerprint','diff_hash','nonce','expires']);
if(challenge.schema!=='waf-profile-approval/v1'||!Number.isSafeInteger(challenge.expires)||challenge.expires<=Date.now()/1000||!/^[a-z0-9-]{8,64}$/.test(challenge.audience)||!/^[a-f0-9]{32}$/.test(challenge.nonce))throw Error('invalid or expired challenge');
if(challenge.fingerprint!==await fingerprint(p)||challenge.diff_hash!==await diffHash(artifact.diff)||challenge.diff_hash!==approvedHash)throw Error('approval does not match reviewed artifact');
const grant={...challenge,issue_number:Number(issue)};
if(!Number.isSafeInteger(grant.issue_number)||grant.issue_number<1)throw Error('invalid issue');
const key=createPrivateKey(readFileSync(privateKeyPath));
if(createPublicKey(key).asymmetricKeyType!=='ed25519')throw Error('Ed25519 key required');
const signature=sign(null,Buffer.from('waf-profile-approval/v1\n'+canonical(grant)),key).toString('base64');
process.stdout.write(canonical({grant,signature}));
