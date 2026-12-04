import {canonical,exactKeys} from './contract.mjs';
const dayMS=86400000;
export function initSignals(sql){
 sql.exec('CREATE TABLE IF NOT EXISTS daily_codes (fingerprint TEXT, day INTEGER, code TEXT, PRIMARY KEY(fingerprint,day,code))');
 sql.exec('CREATE TABLE IF NOT EXISTS invalid_maintainer (client TEXT PRIMARY KEY, day INTEGER, minute INTEGER, total INTEGER, hits INTEGER)');
}
export async function purgeSignals(storage,now){
 const day=Math.floor(now/dayMS);
 storage.sql.exec('DELETE FROM daily_codes WHERE day < ?',day);
 storage.sql.exec('DELETE FROM invalid_maintainer WHERE day < ?',day);
 // Expire even idle fingerprints; no daily source code is kept across nights.
 await storage.setAlarm((day+1)*dayMS);
}
export function observeSignal(sql,r,fp,code,now){
 const day=Math.floor(now/dayMS);
 if(r.signalDay>day)return false; // a backwards clock cannot create a new day
 if(r.signalDay!==day){r.distinctDays=(r.distinctDays||0)+1;r.signalDay=day;}
 const seen=[...sql.exec('SELECT 1 FROM daily_codes WHERE fingerprint=? AND day=? AND code=?',fp,day,code)].length>0;
 let count=[...sql.exec('SELECT COUNT(*) AS n FROM daily_codes WHERE fingerprint=? AND day=?',fp,day)][0].n;
 const saturated=!seen&&count>=1024;
 if(!seen&&!saturated){sql.exec('INSERT INTO daily_codes VALUES (?,?,?)',fp,day,code);count++;}
 r.todayCount=count;
 const date=new Date(day*dayMS).toISOString().slice(0,10);
 const line=`Distinct day codes: ${count} on ${date} (capped at 1024); distinct days: ${r.distinctDays} (not unique people or installations).`;
 const body=r.body.replace(/\nDistinct day codes:[^\n]*(?:\n|$)/g,'\n').trimEnd()+'\n\n'+line+'\n';
 if(body!==r.body){r.body=body;r.signalPending=true;}
 return saturated;
}
// Only invalid signatures/requests enter this per-source budget. There is no
// shared invalid-request ceiling which could lock out a real signed maintainer.
export function invalidSourceRetry(sql,client,now){
 if(!/^[0-9a-f]{64}$/.test(client||''))return 60;
 const day=Math.floor(now/dayMS),minute=Math.floor(now/60000);
 const row=[...sql.exec('SELECT * FROM invalid_maintainer WHERE client=?',client)][0];
 const total=row?.day===day?row.total:0,hits=row?.minute===minute?row.hits:0;
 if(total>=40)return Math.ceil(((day+1)*dayMS-now)/1000);
 if(hits>=8)return Math.ceil(((minute+1)*60000-now)/1000);
 sql.exec('INSERT OR REPLACE INTO invalid_maintainer VALUES (?,?,?,?,?)',client,day,minute,total+1,hits+1);
 return 0;
}
export async function verifyMaintainerSignature(wire,path,env,now){
 const envelope=JSON.parse(wire);exactKeys(envelope,['grant','signature']);if(canonical(envelope)!==wire)throw Error('canonical');
 const g=envelope.grant;exactKeys(g,['schema','audience','fingerprint','diff_hash','nonce','expires','issue_number']);
 const domain=path==='/v1/reject'?'waf-profile-rejection/v1':'waf-profile-approval/v1';
 if(g.schema!==domain||g.audience!==env.AUDIENCE||!/^[0-9a-f]{64}$/.test(g.fingerprint)||!/^[0-9a-f]{64}$/.test(g.diff_hash)||!/^[0-9a-f]{32}$/.test(g.nonce)||!Number.isSafeInteger(g.issue_number)||g.issue_number<1||!Number.isSafeInteger(g.expires)||g.expires<=Math.floor(now/1000)||typeof envelope.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature))throw Error('grant');
 const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(env.APPROVAL_PUBLIC_KEY),c=>c.charCodeAt(0)),{name:'Ed25519'},false,['verify']);
 if(!await crypto.subtle.verify('Ed25519',key,Uint8Array.from(atob(envelope.signature),c=>c.charCodeAt(0)),new TextEncoder().encode(domain+'\n'+canonical(g))))throw Error('signature');
}
