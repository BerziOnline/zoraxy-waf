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
// A withdrawal reason is shown to every admin: no control characters either.
function withdrawalReason(s) {return reason(s)&&!/[\x00-\x1f\x7f]/.test(s);}
// A catalogue stays valid until a newer one replaces it. It carries the list
// of publisher keys, signed by the maintainer's root key; plugins check that
// signature (they pin the root key), this service checks the list's shape and
// that the uploading key is on it. Shared vectors: community/testdata/publishers.json.
export function validateCatalogue(payload,now) {
 if(typeof payload!=='string'||bytes(payload)>MAX_CATALOGUE)throw Error('size');
 const c=JSON.parse(payload);keysWithOptional(c,['schema','version','issued_at','profiles','publishers'],['withdrawn']);
 if(canonical(c)!==payload||c.schema!=='waf-profile-catalogue/v2'||!integer(c.version,1,1e9)||!integer(c.issued_at,1,now)||!Array.isArray(c.profiles)||c.profiles.length>64)throw Error('schema');
 publisherList(c.publishers);
 let prev='';
 for(const p of c.profiles){
  keysWithOptional(p,['schema_version','id','name','version','homepage','detect','methods','exceptions'],['crs_plugin']);
  if(p.schema_version!==1||typeof p.id!=='string'||p.id<=prev||!/^[a-z0-9][a-z0-9-]{1,39}$/.test(p.id)||privateComponent(p.id)||!integer(p.version,1,1e6)||bytes(p.name)<1||bytes(p.name)>80||p.methods!=='website'||Object.hasOwn(p,'crs_plugin'))throw Error('profile');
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
 // Withdrawn lines (plugin: catalogue.go Withdrawal.valid; shared vectors in
 // community/testdata/withdrawals.json). Present only when not empty.
 if(Object.hasOwn(c,'withdrawn')){if(!Array.isArray(c.withdrawn)||c.withdrawn.length<1||c.withdrawn.length>64)throw Error('withdrawn');const once=new Set();for(const w of c.withdrawn){withdrawal(w);const k=canonical({...w,reason:''});if(once.has(k))throw Error('withdrawn');once.add(k);}}
 return c;
}
// Visible ASCII only, as catalogue.go printable().
const spaceless=(s,max)=>typeof s==='string'&&s.length>0&&bytes(s)<=max&&/^[\x21-\x7e]+$/.test(s);
function withdrawal(w) {
 if(!w||typeof w!=='object'||Array.isArray(w))throw Error('withdrawn');
 keysWithOptional(w,['service','method','path','rules','reason'],['argument','protocol']);
 if(typeof w.service!=='string'||!/^[a-z0-9][a-z0-9-]{1,39}$/.test(w.service)||privateComponent(w.service)||typeof w.method!=='string'||!/^[A-Z]{1,16}$/.test(w.method)||!spaceless(w.path,512)||!w.path.startsWith('/')
  ||(Object.hasOwn(w,'argument')&&!spaceless(w.argument,256))||(Object.hasOwn(w,'protocol')&&!spaceless(w.protocol,32))
  ||!Array.isArray(w.rules)||w.rules.length<1||w.rules.length>64||w.rules.some((id,i)=>!integer(id,1,999999)||(i>0&&id<=w.rules[i-1]))||typeof w.reason!=='string'||!withdrawalReason(w.reason))throw Error('withdrawn');
}
const keyID=id=>typeof id==='string'&&/^[a-z0-9][a-z0-9-]{0,47}$/.test(id);
const publicKey=k=>typeof k==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(k)&&btoa(atob(k))===k;
const signatureText=s=>typeof s==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(s)&&btoa(atob(s))===s;
// Publisher keys: id -> base64 raw Ed25519 public key, 1 to 8 (plugin:
// publishers.go).
function publisherMap(keys) {
 if(!keys||typeof keys!=='object'||Array.isArray(keys)||Object.keys(keys).length<1||Object.keys(keys).length>8)throw Error('publishers');
 for(const [id,key] of Object.entries(keys))if(!keyID(id)||!publicKey(key))throw Error('publishers');
 return keys;
}
function publisherList(e) {
 if(!e||typeof e!=='object'||Array.isArray(e))throw Error('publishers');
 exactKeys(e,['list','root_key','signature']);exactKeys(e.list,['publishers','schema','version']);
 if(e.list.schema!=='waf-profile-publishers/v1'||!integer(e.list.version,1,1e9)||!keyID(e.root_key)||!signatureText(e.signature))throw Error('publishers');
 publisherMap(e.list.publishers);
}
// PUBLISHER_LIST is the maintainer's current signed publisher list
// (publishers.json), deployed as it is. The service checks its shape, not the
// root signature: plugins check that, and deploy access is not signing power.
// It serves and accepts only catalogues that carry exactly this list, so
// deploying a newer list stops serving catalogues of removed publishers at
// once, and a catalogue with the newer list replaces any older-list catalogue
// whatever its version (plugins order by the list first, too).
export function deployedList(env) {
 try{const e=JSON.parse(env.PUBLISHER_LIST);publisherList(e);return e;}catch{throw Error('keys');}
}
export const publicKeys=env=>deployedList(env).list.publishers;
function listOf(payload) {
 try{return JSON.parse(payload).publishers;}catch{return undefined;}
}
// Lists are compared by content (as plugins do), not by their signature.
function carriesList(payload,list) {
 const p=listOf(payload);return p!==undefined&&canonical(p.list)===canonical(list.list);
}
// The service remembers the newest list it was deployed with. A deployment
// with an older list, or another list under that version, is a rollback:
// catalogue uploads and intake answers stop (409) and nothing is served until
// the newer list is deployed again.
export function currentList(sql,env) {
 const list=deployedList(env),text=canonical(list.list);
 const row=sql.exec('SELECT version,list FROM publishers WHERE id=1').toArray()[0];
 if(row&&(row.version>list.list.version||row.version===list.list.version&&row.list!==text))throw Error('rollback');
 if(!row||row.version<list.list.version)sql.exec('INSERT INTO publishers VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version, list=excluded.list',list.list.version,text);
 return list;
}
async function verifyWith(key,message,signature) {
 if(!signatureText(signature))return false;
 const pub=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),c=>c.charCodeAt(0)),{name:'Ed25519'},false,['verify']);
 return crypto.subtle.verify('Ed25519',pub,Uint8Array.from(atob(signature),c=>c.charCodeAt(0)),utf8.encode(message));
}
export async function verifySignature(payload,key,signature) {
 return verifyWith(key,'waf-profile-catalogue/v2\n'+payload,signature);
}
// An intake answer (approval or rejection) counts when any publisher key
// signed it.
export async function signedByPublisher(env,message,signature) {
 for(const key of Object.values(publicKeys(env)))if(await verifyWith(key,message,signature))return true;
 return false;
}
// SQLite TEXT rows hold bounded payload bytes, not the legacy 128 KiB KV API.
// The documented SQLite row limit is 8 MB; this row stays below 257 KiB.
// The expires column dates from catalogues that expired (v1); v2 rows store 0.
export function initCatalogue(sql){
 sql.exec('CREATE TABLE IF NOT EXISTS catalogue (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL, key_id TEXT NOT NULL, signature TEXT NOT NULL)');
 sql.exec('CREATE TABLE IF NOT EXISTS publishers (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, list TEXT NOT NULL)');
}
export function getCatalogue(sql,env) {
 const row=sql.exec('SELECT * FROM catalogue WHERE id=1').toArray()[0];
 let list;try{list=currentList(sql,env);}catch{return fail(404,'not_found');}
 if(!row||!carriesList(row.payload,list))return fail(404,'not_found');
 return new Response(row.payload,{headers:{'Content-Type':'application/json','X-WAF-Catalogue-Key':row.key_id,'X-WAF-Catalogue-Signature':row.signature,'Cache-Control':'public, max-age=60','X-Content-Type-Options':'nosniff'}});
}
export async function postCatalogue(sql,raw,env,now) {
 let e,keys;
 try{e=JSON.parse(raw);exactKeys(e,['payload','key_id','signature']);if(typeof e.payload!=='string')throw Error();}catch{return fail(400,'invalid_envelope');}
 if(bytes(e.payload)>MAX_CATALOGUE)return fail(413,'size');
 let list;try{list=currentList(sql,env);keys=list.list.publishers;}catch(err){return err.message==='rollback'?fail(409,'publishers_rollback'):fail(503,'catalogue_unconfigured');}
 try{if(!Object.hasOwn(keys,e.key_id)||!await verifySignature(e.payload,keys[e.key_id],e.signature))return fail(403,'invalid_signature');}catch{return fail(403,'invalid_signature');}
 let c;try{c=validateCatalogue(e.payload,now);}catch{return fail(400,'invalid_catalogue');}
 if(!carriesList(e.payload,list))return fail(400,'publishers_not_deployed');
 // Under the same list the version only goes up; a catalogue with an older
 // list (or none, from before lists) is simply replaced.
 const old=sql.exec('SELECT version,payload FROM catalogue WHERE id=1').toArray()[0];
 if(old&&carriesList(old.payload,list)&&c.version<=old.version)return fail(409,'catalogue_rollback');
 // One atomic statement; Intake serializes requests through blockConcurrencyWhile.
 sql.exec('INSERT INTO catalogue VALUES (1,?,0,?,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version, expires=excluded.expires, payload=excluded.payload, key_id=excluded.key_id, signature=excluded.signature',c.version,e.payload,e.key_id,e.signature);
 return json({version:c.version},201);
}
