// Offline only. No network, no implicit submission.
import {readFileSync,statSync} from 'node:fs';
import {createPrivateKey,sign} from 'node:crypto';
import {canonical,exactKeys} from '../src/contract.mjs';
const [challengePath,issue,keyPath,flag,fp]=process.argv.slice(2);
if(!challengePath||!keyPath||flag!=='--reject-fingerprint'||!/^\d+$/.test(issue||'')||!/^[a-f0-9]{64}$/.test(fp||''))throw Error('Usage: sign-rejection.mjs challenge.json issue-number private-key.pem --reject-fingerprint <reviewed-fingerprint>');
for(const p of [challengePath,keyPath])if(statSync(p).size>16384)throw Error('oversize');
const challenge=JSON.parse(readFileSync(challengePath,'utf8'));exactKeys(challenge,['schema','audience','fingerprint','diff_hash','nonce','expires']);
if(challenge.schema!=='waf-profile-approval/v1'||challenge.fingerprint!==fp||!Number.isSafeInteger(challenge.expires)||!/^[a-z0-9-]{8,64}$/.test(challenge.audience)||!/^[a-f0-9]{64}$/.test(challenge.diff_hash)||!/^[a-f0-9]{32}$/.test(challenge.nonce))throw Error('invalid challenge');
// Valid as long as the challenge, and at least seven days from signing.
const grant={...challenge,schema:'waf-profile-rejection/v1',issue_number:Number(issue),expires:Math.max(challenge.expires,Math.floor(Date.now()/1000)+7*86400)};
if(!Number.isSafeInteger(grant.issue_number)||grant.issue_number<1)throw Error('invalid issue');
const key=createPrivateKey(readFileSync(keyPath));if(key.asymmetricKeyType!=='ed25519')throw Error('Ed25519 required');
const signature=sign(null,Buffer.from('waf-profile-rejection/v1\n'+canonical(grant)),key).toString('base64');
process.stdout.write(canonical({grant,signature}));
