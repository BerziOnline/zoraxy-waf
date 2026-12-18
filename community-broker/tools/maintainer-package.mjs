// Preparer side of the maintainer's one-step flow (catalogue-tool <package>.json).
//   pack: writes the review package: the current signed publisher list, the
//         catalogue exactly as the community service serves it (or null) and
//         the items to decide (proposals from the intake, withdrawals).
//   send: sends the maintainer's signed answer: approvals, rejections, then the
//         new catalogue, which is read back byte for byte.
// No key is involved here; everything this sends was signed on the
// maintainer's device.
import {readFileSync,writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {canonical} from '../src/contract.mjs';

export async function pack(call,publishers,items,now=Date.now()) {
 if(!Array.isArray(items)||items.length<1||items.length>64)throw Error('items: 1 to 64');
 for(const it of items){
  const proposal=Number.isSafeInteger(it.issue)&&it.issue>0&&it.artifact&&it.challenge&&!it.withdraw;
  const withdrawal=it.withdraw&&!it.artifact&&!it.challenge&&it.issue===undefined;
  if(!proposal&&!withdrawal)throw Error('item: a proposal (issue, artifact, challenge) or a withdrawal');
 }
 if(publishers?.list?.schema!=='waf-profile-publishers/v1')throw Error('publishers: the signed publisher list');
 const r=await call('GET','/v1/catalogue');
 let published=null;
 if(r.status===200)published={payload:await r.text(),key_id:r.headers.get('X-WAF-Catalogue-Key'),signature:r.headers.get('X-WAF-Catalogue-Signature')};
 else if(r.status!==404)throw Error('catalogue: HTTP '+r.status);
 return {schema:'waf-review-package/v1',created:Math.floor(now/1000),publishers,published,items};
}

export async function send(call,answer) {
 if(answer?.schema!=='waf-review-answer/v1'||!Array.isArray(answer.approvals)||!Array.isArray(answer.rejections))throw Error('not a review answer');
 const results=[];
 const post=async(path,body,want,label)=>{const r=await call('POST',path,body);results.push({label,status:r.status,ok:r.status===want,detail:r.status===want?'':await r.text()});};
 for(const a of answer.approvals){
  // Sent before (e.g. the catalogue failed last time): already approved is fine.
  const g=JSON.parse(a).grant;await post('/v1/approve',a,200,'approval of issue #'+g.issue_number);
  const r=results.at(-1);
  if(r.status===409&&(await call('GET','/v1/approved/'+g.fingerprint)).status===200)Object.assign(r,{ok:true,detail:'already approved'});
 }
 // The catalogue goes out only when every approval behind it was accepted.
 if(answer.catalogue&&results.some(r=>r.label.startsWith('approval')&&!r.ok)){
  results.push({label:'catalogue v'+JSON.parse(answer.catalogue.payload).version,status:0,ok:false,detail:'not sent: an approval was refused'});
 } else if(answer.catalogue){
  const c=answer.catalogue,label='catalogue v'+JSON.parse(c.payload).version;
  await post('/v1/catalogue',canonical({key_id:c.key_id,payload:c.payload,signature:c.signature}),201,label);
  const r=await call('GET','/v1/catalogue'),body=Buffer.from(await r.arrayBuffer());
  const same=r.status===200&&body.equals(Buffer.from(c.payload,'utf8'))&&r.headers.get('X-WAF-Catalogue-Key')===c.key_id&&r.headers.get('X-WAF-Catalogue-Signature')===c.signature;
  results.push({label:label+' read back',status:r.status,ok:same,detail:same?'':'the service serves other bytes'});
  const posted=results.at(-2);
  if(posted.status===409&&same)Object.assign(posted,{ok:true,detail:'already published'});
 }
 // Rejections last: when an answer is sent again, a rejection already applied
 // is refused (its record is gone) and must not hold up the catalogue.
 for(const a of answer.rejections)await post('/v1/reject',a,200,'rejection of issue #'+JSON.parse(a).grant.issue_number);
 return results;
}

const http=base=>{
 if(!/^https:\/\/[^/]+\/?$/.test(base))throw Error('--broker: https://<host> only');
 return (method,path,body)=>fetch(base.replace(/\/$/,'')+path,{method,redirect:'manual',headers:body===undefined?{}:{'Content-Type':'application/json'},body});
};
if(process.argv[1]===fileURLToPath(import.meta.url)){
 const [cmd,...rest]=process.argv.slice(2);
 const opt=name=>{const i=rest.indexOf('--'+name);if(i<0||!rest[i+1])throw Error('--'+name+' required');return rest[i+1];};
 if(cmd==='pack'){
  const p=await pack(http(opt('broker')),JSON.parse(readFileSync(opt('publishers'),'utf8')),JSON.parse(readFileSync(opt('items'),'utf8')));
  writeFileSync(opt('out'),JSON.stringify(p,null,1)+'\n',{flag:'wx',mode:0o644});
  console.log(`Package written: ${opt('out')} (${p.items.length} item(s); ${p.published?'catalogue v'+JSON.parse(p.published.payload).version+' published':'nothing published yet'}).`);
 } else if(cmd==='send'){
  const results=await send(http(opt('broker')),JSON.parse(readFileSync(opt('answer'),'utf8')));
  for(const r of results)console.log(`${r.ok?'ok  ':'FAIL'} ${r.label}: HTTP ${r.status}${r.detail?' – '+r.detail.slice(0,200):''}`);
  process.exitCode=results.length&&results.every(r=>r.ok)?0:1;
 } else throw Error('usage: maintainer-package.mjs pack --broker <url> --publishers <file> --items <file> --out <file> | send --broker <url> --answer <file>');
}
