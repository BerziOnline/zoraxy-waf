import {canonical,exactKeys,parseProposal,policy,privateComponent} from './contract.mjs';
export const MAX_CATALOGUE=256*1024;
export const MAX_ENVELOPE=2*MAX_CATALOGUE+1024;
const utf8=new TextEncoder();
const json=(value,status)=>new Response(canonical(value),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const fail=(status,error)=>json({error},status);
const integer=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
const bytes=s=>typeof s==='string'?utf8.encode(s).length:Infinity;
function keysWithOptional(o,required,optional=[]) {
 exactKeys(o,[...required,...optional.filter(k=>Object.hasOwn(o,k))]);
}
function reason(s) {return bytes(s)>=10&&bytes(s)<=350&&!/[\r\n!?]/.test(s)&&s.endsWith('.')&&!s.slice(0,-1).includes('. ');}
export function validateCatalogue(payload,now) {
 if(typeof payload!=='string'||bytes(payload)>MAX_CATALOGUE)throw Error('size');
 const c=JSON.parse(payload);exactKeys(c,['schema','version','issued_at','expires_at','profiles']);
 if(canonical(c)!==payload||c.schema!=='waf-profile-catalogue/v1'||!integer(c.version,1,1e9)||!integer(c.issued_at,1,now)||!integer(c.expires_at,now+1,c.issued_at+30*86400)||!Array.isArray(c.profiles)||c.profiles.length>64)throw Error('schema');
 let prev='';
 for(const p of c.profiles){
  keysWithOptional(p,['schema_version','id','name','version','homepage','detect','methods','exceptions'],['crs_plugin']);
  if(p.schema_version!==1||typeof p.id!=='string'||p.id<=prev||!/^[a-z0-9][a-z0-9-]{1,39}$/.test(p.id)||privateComponent(p.id)||!integer(p.version,1,1e6)||bytes(p.name)<1||bytes(p.name)>80||p.methods!=='website'||p.crs_plugin)throw Error('profile');
  const u=new URL(p.homepage);if(u.protocol!=='https:'||!u.hostname||u.username||u.password)throw Error('homepage');
  keysWithOptional(p.detect,['paths'],['upstream_ports']);if(!Array.isArray(p.detect.paths)||p.detect.paths.length||p.detect.upstream_ports&&(!Array.isArray(p.detect.upstream_ports)||p.detect.upstream_ports.length))throw Error('detection');
  if(!Array.isArray(p.exceptions)||p.exceptions.length>32)throw Error('exceptions');
  const seen=new Set();
  for(const e of p.exceptions){
   keysWithOptional(e,['rules','method','path','argument','reason','target_class'],['accepted_blind_spot','protocol']);
   if(!reason(e.reason))throw Error('reason');
   const {reason:why,accepted_blind_spot:blind,...scope}=e;
   parseProposal(canonical({schema:policy.proposal_schema,service:p.id,profile_version:p.version-1,kind:'exception',...scope}));
   let stored=p.name+' v'+p.version+': '+why;
   if(blind!==undefined){if(!blind||typeof blind!=='object'||Array.isArray(blind))throw Error('blind');for(const k of Object.keys(blind).sort()){if(!Object.hasOwn(policy.classes,k)||typeof blind[k]!=='string'||bytes(blind[k].trim())<10)throw Error('blind');stored+=' '+blind[k].trim();}}
   if(bytes(stored)>500)throw Error('reason');
   for(const id of e.rules){const k=canonical([id,e.method,e.path,e.argument,e.protocol||'']);if(seen.has(k))throw Error('duplicate');seen.add(k);}
  }
  prev=p.id;
 }
 return c;
}
export function publicKeys(raw) {
 const keys=JSON.parse(raw);if(!keys||typeof keys!=='object'||Array.isArray(keys)||Object.keys(keys).length<1||Object.keys(keys).length>2)throw Error('keys');
 for(const [id,key] of Object.entries(keys))if(!/^[a-z0-9][a-z0-9-]{0,47}$/.test(id)||typeof key!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(key)||btoa(atob(key))!==key)throw Error('keys');
 return keys;
}
export async function verifySignature(payload,key,signature) {
 if(typeof signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(signature)||btoa(atob(signature))!==signature)return false;
 const pub=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),c=>c.charCodeAt(0)),{name:'Ed25519'},false,['verify']);
 return crypto.subtle.verify('Ed25519',pub,Uint8Array.from(atob(signature),c=>c.charCodeAt(0)),utf8.encode('waf-profile-catalogue/v1\n'+payload));
}
// SQLite TEXT rows hold bounded payload bytes, not the legacy 128 KiB KV API.
// The documented SQLite row limit is 8 MB; this row stays below 257 KiB.
export function initCatalogue(sql){sql.exec('CREATE TABLE IF NOT EXISTS catalogue (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL, key_id TEXT NOT NULL, signature TEXT NOT NULL)');}
export function getCatalogue(sql,now) {
 const row=sql.exec('SELECT * FROM catalogue WHERE id=1').toArray()[0];
 if(!row||row.expires<=now)return fail(404,'not_found');
 return new Response(row.payload,{headers:{'Content-Type':'application/json','X-WAF-Catalogue-Key':row.key_id,'X-WAF-Catalogue-Signature':row.signature,'Cache-Control':'public, max-age='+Math.min(60,row.expires-now),'X-Content-Type-Options':'nosniff'}});
}
export async function postCatalogue(sql,raw,env,now) {
 let e,keys;
 try{e=JSON.parse(raw);exactKeys(e,['payload','key_id','signature']);if(typeof e.payload!=='string')throw Error();}catch{return fail(400,'invalid_envelope');}
 if(bytes(e.payload)>MAX_CATALOGUE)return fail(413,'size');
 try{keys=publicKeys(env.CATALOGUE_PUBLIC_KEYS);}catch{return fail(503,'catalogue_unconfigured');}
 try{if(!Object.hasOwn(keys,e.key_id)||!await verifySignature(e.payload,keys[e.key_id],e.signature))return fail(403,'invalid_signature');}catch{return fail(403,'invalid_signature');}
 let c;try{c=validateCatalogue(e.payload,now);}catch{return fail(400,'invalid_catalogue');}
 const old=sql.exec('SELECT version FROM catalogue WHERE id=1').toArray()[0];
 if(old&&c.version<=old.version)return fail(409,'catalogue_rollback');
 // One atomic statement; Intake serializes requests through blockConcurrencyWhile.
 sql.exec('INSERT INTO catalogue VALUES (1,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version, expires=excluded.expires, payload=excluded.payload, key_id=excluded.key_id, signature=excluded.signature',c.version,c.expires_at,e.payload,e.key_id,e.signature);
 return json({version:c.version},201);
}
