import {initSignals,purgeSignals,observeSignal,invalidSourceRetry,verifyMaintainerSignature} from './signals.mjs';
import {initCatalogue,getCatalogue,postCatalogue,publicKeys,deployedList,currentList,signedByPublisher,MAX_ENVELOPE} from './catalogue.mjs';
import { canonical, parseProposal, fingerprint, changeFor, diffHash, exactKeys } from './contract.mjs';

// These are hard ceilings, not attacker-controlled deployment knobs.
export const LIMITS = Object.freeze({dailyRequests:2000,minuteRequests:120,clientDaily:40,clientMinute:8,dailyIssues:100,records:256,clients:512});
export const CATALOGUE_READ_LIMITS = Object.freeze({dailyRequests:6000,minuteRequests:600,clientDaily:120,clientMinute:30,clients:512});
export const CATALOGUE_WRITE_LIMITS = Object.freeze({dailyRequests:100,minuteRequests:20,clientDaily:20,clientMinute:4,clients:64});
const utf8 = new TextEncoder();
const reply = (status, code, retry) => new Response(canonical({error:code}), {status,headers:{'Content-Type':'application/json','Cache-Control':'no-store',...(retry?{'Retry-After':String(retry)}:{})}});
const json = (value,status=200) => new Response(canonical(value),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const validRepo = r => typeof r==='string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(r);
const validNumber = n => Number.isSafeInteger(n) && n>0;

export async function boundedText(stream,max,ms=2000) {
  if (!stream) throw Error('body');
  const reader=stream.getReader();let size=0;const chunks=[];
  let timer;
  try {
    return await Promise.race([(async()=>{
      for (;;) {const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max)throw Error('size');chunks.push(value);}
      const all=new Uint8Array(size);let offset=0;for(const c of chunks){all.set(c,offset);offset+=c.byteLength;}
      return new TextDecoder('utf-8',{fatal:true}).decode(all);
    })(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('timeout')),ms);})]);
  } finally {clearTimeout(timer);void reader.cancel().catch(()=>{});}
}
export function sourceBudgetKey(raw) {
 if (/^\d+\.\d+\.\d+\.\d+$/.test(raw)) {
  const parts=raw.split('.');if(parts.some(p=>Number(p)>255||String(Number(p))!==p))throw Error('source');return raw;
 }
 if(!/^[0-9a-fA-F:.]+$/.test(raw)||!raw.includes(':'))throw Error('source');
 const normalized=new URL('https://['+raw+']/').hostname.slice(1,-1);
 const halves=normalized.split('::'),left=halves[0]?halves[0].split(':'):[],right=halves[1]?halves[1].split(':'):[];
 const words=halves.length===2?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
 if(words.length!==8)throw Error('source');
 const nums=words.map(x=>parseInt(x,16));
 if(nums.slice(0,5).every(n=>n===0)&&nums[5]===65535)return [nums[6]>>8,nums[6]&255,nums[7]>>8,nums[7]&255].join('.');
 return nums.slice(0,4).map(n=>n.toString(16)).join(':')+'::/64';
}
async function clientHash(ip,secret,day) {
 ip=sourceBudgetKey(ip);
  const key=await crypto.subtle.importKey('raw',utf8.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const value=new Uint8Array(await crypto.subtle.sign('HMAC',key,utf8.encode(day+'\n'+ip)));
  return [...value].map(x=>x.toString(16).padStart(2,'0')).join('');
}
function configured(env) {
  return validRepo(env.GITHUB_REPO) && typeof env.GITHUB_TOKEN==='string' && env.GITHUB_TOKEN.length>0 &&
    typeof env.RATE_KEY==='string' && env.RATE_KEY.length>=32 && typeof env.AUDIENCE==='string' && /^[a-z0-9-]{8,64}$/.test(env.AUDIENCE) &&
    publishersConfigured(env);
}
function publishersConfigured(env) {
  try{publicKeys(env);return true;}catch{return false;}
}
export default {
  async fetch(request,env) {
    // No request/response/error logging, and never forward inbound headers to GitHub.
    try {
      if(env.ENABLED!=='true')return reply(503,'disabled',3600);
      if(!configured(env))return reply(503,'unconfigured',3600);
      const url=new URL(request.url);
      if(url.search || !((url.pathname==='/v1/catalogue'&&['GET','POST'].includes(request.method)) || (request.method==='POST' && ['/v1/proposals','/v1/approve','/v1/reject'].includes(url.pathname)) ||
        (request.method==='GET' && /^\/v1\/approved\/[0-9a-f]{64}$/.test(url.pathname))))return reply(404,'not_found');
      if(request.method==='POST' && (request.headers.get('Content-Type')!=='application/json' || request.headers.has('Content-Encoding')))return reply(415,'content_type');
      const max=url.pathname==='/v1/catalogue'?MAX_ENVELOPE:2048;
      const length=request.headers.get('Content-Length');
      if(length!==null && (!/^\d+$/.test(length) || Number(length)>max))return reply(413,'size');
      // Cloudflare sets this header at its edge. No trusting X-Forwarded-For.
      const ip=request.headers.get('CF-Connecting-IP');
      if(!ip || ip.length>64)return reply(400,'source_required');
      const catalogue=url.pathname==='/v1/catalogue';
      // The deployed list is part of the cache key: deploying another list
      // stops serving cached catalogues of the old one at once.
      let listKey='none';try{listKey=[...new Uint8Array(await crypto.subtle.digest('SHA-256',utf8.encode(canonical(deployedList(env).list))))].slice(0,8).map(b=>b.toString(16).padStart(2,'0')).join('');}catch{}
      const cacheKey=new Request(url.origin+'/v1/catalogue?list='+listKey,{method:'GET'});
      if(catalogue&&request.method==='GET') {
        try { const hit=await caches.default.match(cacheKey); if(hit)return hit; } catch { /* A cache outage falls back to bounded durable reads. */ }
      }
      const day=Math.floor(Date.now()/86400000);
      const client=await clientHash(ip,env.RATE_KEY,day);
      const headers={'Content-Type':'application/json','X-Client-Hash':client};
      const response=await env.INTAKE.get(env.INTAKE.idFromName('intake-v1')).fetch(new Request('https://intake.invalid'+url.pathname,
        {method:request.method,headers,body:request.method==='POST'?request.body:undefined}));
      if(catalogue) {
        try {
          if(request.method==='GET'&&response.status===200)await caches.default.put(cacheKey,response.clone());
          if(request.method==='POST'&&response.status===201)await caches.default.delete(cacheKey);
        } catch { /* Cache is an optimization; the signed durable response remains authoritative. */ }
      }
      return response;
    } catch {return reply(503,'unavailable',60);}
  }
};

// One strongly consistent coordinator. Nothing authoritative lives in isolate
// memory. The gate serializes the small, bounded network operation as well.
export class Intake {
  constructor(ctx,env){
    this.ctx=ctx;this.env=env;initCatalogue(ctx.storage.sql);initSignals(ctx.storage.sql);
    ctx.blockConcurrencyWhile(()=>this.maintain(Date.now()));
  }
  async maintain(now){
    await purgeSignals(this.ctx.storage,now);
    await this.ctx.storage.delete('maintainer-limits'); // retired pre-signature global budget
    for(const key of ['limits','approved-read-limits','catalogue-read-limits','catalogue-write-limits']){
      const budget=await this.ctx.storage.get(key);
      if(budget&&budget.day<Math.floor(now/86400000))await this.ctx.storage.delete(key);
    }
    // The old intake had at most 256 records. New approved artifacts use a
    // separate namespace, so only unresolved proposals occupy intake slots.
    const records=await this.ctx.storage.list({prefix:'p:',limit:LIMITS.records+1});
    for(const [key,r] of records){
      if(r.status==='uncertain'&&!r.issue&&r.created<=now-7*86400000){
        await this.ctx.storage.delete(key);this.ctx.storage.sql.exec('DELETE FROM daily_codes WHERE fingerprint=?',key.slice(2));continue;
      }
      const legacy=Object.hasOwn(r,'dayCodes');if(legacy)delete r.dayCodes;
      if(r.status==='approved'){await this.ctx.storage.put('a:'+key.slice(2),r);await this.ctx.storage.delete(key);}
      else if(legacy)await this.ctx.storage.put(key,r);
    }
  }
  async alarm(){await this.ctx.blockConcurrencyWhile(()=>this.maintain(Date.now()));}
  recordKey(fp,r){return (r.status==='approved'?'a:':'p:')+fp;}
  async getRecord(fp){return await this.ctx.storage.get('a:'+fp)||await this.ctx.storage.get('p:'+fp);}
  async syncSignal(fp,r){
    if(!r.signalPending||!r.issue)return;
    await this.privateRepo();await this.github('/issues/'+r.issue,'PATCH',{body:r.body},200);await this.checkIssue(r.issue,r);
    r.signalPending=false;await this.ctx.storage.put(this.recordKey(fp,r),r);
  }
  async invalidMaintainer(client,now,code){
    await purgeSignals(this.ctx.storage,now);
    const retry=invalidSourceRetry(this.ctx.storage.sql,client,now);
    return retry?reply(429,'rate_limited',retry):reply(403,code);
  }
  async fetch(request){
    try {return await this.ctx.blockConcurrencyWhile(()=>this.handle(request));}
    catch {return reply(503,'unavailable',60);}
  }
  async admit(client,now,key='limits',limits=LIMITS) {
    if(!/^[0-9a-f]{64}$/.test(client||''))return 3600;
    const day=Math.floor(now/86400000),minute=Math.floor(now/60000);
    return this.ctx.storage.transaction(async tx=>{
      let l=await tx.get(key);
      if(!l || l.day!==day)l={day,minute,total:0,minuteTotal:0,issues:0,clients:{}};
      if(l.minute!==minute){l.minute=minute;l.minuteTotal=0;}
      if(!l.clients[client] && Object.keys(l.clients).length>=limits.clients)return Math.ceil(((day+1)*86400000-now)/1000);
      const c=l.clients[client]||{total:0,minute,count:0};if(c.minute!==minute){c.minute=minute;c.count=0;}
      if(l.total>=limits.dailyRequests || c.total>=limits.clientDaily)return Math.ceil(((day+1)*86400000-now)/1000);
      if(l.minuteTotal>=limits.minuteRequests || c.count>=limits.clientMinute)return Math.ceil(((minute+1)*60000-now)/1000);
      l.total++;l.minuteTotal++;c.total++;c.count++;l.clients[client]=c;
      await tx.put(key,l);return 0;
    });
  }
  async handle(request) {
    const now=Date.now(),path=new URL(request.url).pathname;
    if(path==='/v1/catalogue') {
     const read=request.method==='GET';
     const retry=await this.admit(request.headers.get('X-Client-Hash'),now,read?'catalogue-read-limits':'catalogue-write-limits',read?CATALOGUE_READ_LIMITS:CATALOGUE_WRITE_LIMITS);
     if(retry)return reply(429,'rate_limited',retry);
     if(request.method==='GET')return getCatalogue(this.ctx.storage.sql,this.env);
     let raw;try{raw=await boundedText(request.body,MAX_ENVELOPE);}catch{return reply(413,'invalid_body');}
     return postCatalogue(this.ctx.storage.sql,raw,this.env,Math.floor(now/1000));
    }
    const read=request.method==='GET',maintainer=path==='/v1/approve'||path==='/v1/reject';
    const retry=maintainer?0:await this.admit(request.headers.get('X-Client-Hash'),now,read?'approved-read-limits':'limits',read?CATALOGUE_READ_LIMITS:LIMITS);
    if(retry)return reply(429,'rate_limited',retry);
    if(request.method==='GET') {
      const r=await this.getRecord(path.split('/').pop());
      return r?.status==='approved'?new Response(r.artifact,{headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}}):reply(404,'not_found');
    }
    let wire;try{wire=await boundedText(request.body,2048);}catch{return reply(413,'invalid_body');}
    if(maintainer){
      try{currentList(this.ctx.storage.sql,this.env);}catch(err){return err.message==='rollback'?reply(409,'publishers_rollback'):reply(503,'unavailable',60);}
      const invalid=path==='/v1/reject'?'invalid_rejection':'invalid_approval';
      try{await verifyMaintainerSignature(wire,path,this.env,now);}catch{return this.invalidMaintainer(request.headers.get('X-Client-Hash'),now,invalid);}
      const result=path==='/v1/approve'?await this.approve(wire,now):await this.reject(wire,now);
      return result.status===403?this.invalidMaintainer(request.headers.get('X-Client-Hash'),now,invalid):result;
    }
    await this.maintain(now);
    let p;try{p=parseProposal(wire);}catch{return reply(400,'invalid_proposal');}
    const fp=await fingerprint(p);
    let r=await this.getRecord(fp);
    const dayCode=request.headers.get('X-Client-Hash');
    if(r){
      if(!['delivered','approved'].includes(r.status))return reply(503,'delivery_uncertain',3600);
      const saturated=observeSignal(this.ctx.storage.sql,r,fp,dayCode,now);
      await this.ctx.storage.put(this.recordKey(fp,r),r);
      try{await this.syncSignal(fp,r);}catch{if(!saturated)return reply(503,'signal_unavailable',60);}
      return json({schema:'waf-profile-receipt/v1',fingerprint:fp},202);
    }
    const records=await this.ctx.storage.list({prefix:'p:',limit:LIMITS.records+1});
    if(records.size>=LIMITS.records)return reply(503,'capacity',86400);
    // Reserve BEFORE calling GitHub, including failed/uncertain attempts. Crashes
    // consume the slot. Retry can never create a second issue for this record.
    const reserved=await this.ctx.storage.transaction(async tx=>{
      const l=await tx.get('limits');if(l.issues>=LIMITS.dailyIssues)return false;
      l.issues++;await tx.put('limits',l);return true;
    });
    if(!reserved)return reply(429,'daily_cap',Math.ceil((86400000-now%86400000)/1000));
    const diff=changeFor(p),dh=await diffHash(diff);
    const nonce=[...crypto.getRandomValues(new Uint8Array(16))].map(x=>x.toString(16).padStart(2,'0')).join('');
    const challenge={schema:'waf-profile-approval/v1',audience:this.env.AUDIENCE,fingerprint:fp,diff_hash:dh,nonce,expires:Math.floor(now/1000)+7*86400};
    r={status:'uncertain',created:now,issue:0,challenge,artifact:canonical({proposal:p,diff}),
      title:'[community] '+fp,
      body:'Private community proposal. No label publishes it. Review the entire exact change before signing.\n\nCanonical public artifact:\n```json\n'+canonical({proposal:p,diff})+'\n```\n\nApproval challenge (add issue_number before signing):\n```json\n'+canonical(challenge)+'\n```\n'};
    observeSignal(this.ctx.storage.sql,r,fp,dayCode,now);
    await this.ctx.storage.put('p:'+fp,r);
    try {
      await this.privateRepo();
      const issue=await this.github('/issues','POST',{title:r.title,body:r.body,labels:[]},201);
      if(!validNumber(issue.number))throw Error('issue');
      r.issue=issue.number;await this.ctx.storage.put('p:'+fp,r);
      // Read back the exact write before returning a delivery receipt.
      await this.checkIssue(issue.number,r);
      r.status='delivered';r.signalPending=false;await this.ctx.storage.put('p:'+fp,r);
      return json({schema:'waf-profile-receipt/v1',fingerprint:fp},202);
    } catch {return reply(503,'delivery_uncertain',3600);}
  }
  async privateRepo(){const r=await this.github('','GET',undefined,200);if(r.private!==true || r.full_name?.toLowerCase()!==this.env.GITHUB_REPO.toLowerCase())throw Error('private_repository_required');}
  async checkIssue(number,r){const i=await this.github('/issues/'+number,'GET',undefined,200);if(i.number!==number || i.pull_request || i.title!==r.title || i.body!==r.body)throw Error('issue_readback');}
  async github(path,method,body,status) {
    const response=await fetch('https://api.github.com/repos/'+this.env.GITHUB_REPO+path,{
      method,redirect:'manual',signal:AbortSignal.timeout(5000),
      headers:{'Authorization':'Bearer '+this.env.GITHUB_TOKEN,'Accept':'application/vnd.github+json','Content-Type':'application/json','User-Agent':'waf-community-broker','X-GitHub-Api-Version':'2022-11-28'},
      body:body===undefined?undefined:JSON.stringify(body)
    });
    if(response.status!==status){void response.body?.cancel();throw Error('github');}
    return JSON.parse(await boundedText(response.body,32768,3000));
  }
  async reject(wire,now) {
    let r,grant;
    try {
      const envelope=JSON.parse(wire);exactKeys(envelope,['grant','signature']);
      if(canonical(envelope)!==wire)throw Error('canonical');
      grant=envelope.grant;exactKeys(grant,['schema','audience','fingerprint','diff_hash','nonce','expires','issue_number']);
      if(grant.schema!=='waf-profile-rejection/v1'||grant.audience!==this.env.AUDIENCE||!validNumber(grant.issue_number)||!/^[0-9a-f]{64}$/.test(grant.fingerprint)||typeof envelope.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature))throw Error('grant');
      r=await this.getRecord(grant.fingerprint);
      // A rejection is valid as long as its challenge and at least seven days
      // from signing (it travels as a file; also for a challenge past its
      // deadline). Replay is bound by the nonce; the record is deleted below.
      if(!r||r.challenge.nonce!==grant.nonce||r.challenge.diff_hash!==grant.diff_hash||r.challenge.fingerprint!==grant.fingerprint||(r.issue&&r.issue!==grant.issue_number))throw Error('binding');
      if(!Number.isSafeInteger(grant.expires)||grant.expires<=Math.floor(now/1000)||grant.expires>Math.max(r.challenge.expires,Math.floor(now/1000)+7*86400+600))throw Error('stale');
      if(!await signedByPublisher(this.env,'waf-profile-rejection/v1\n'+canonical(grant),envelope.signature))throw Error('signature');
    }catch{return reply(403,'invalid_rejection');}
    if(r.status==='approved')return reply(409,'already_consumed');
    try {
      await this.syncSignal(grant.fingerprint,r);
      await this.privateRepo();
      // Validate the exact issue once, then persist the authorized target before
      // PATCH. A lost response can be retried without re-exposing erased data.
      if(r.status!=='rejecting'){
        await this.checkIssue(grant.issue_number,r);
        r.status='rejecting';r.issue=grant.issue_number;await this.ctx.storage.put('p:'+grant.fingerprint,r);
      }
      const erased={title:'[community] Rejected',body:'',state:'closed',state_reason:'not_planned',labels:[]};
      await this.github('/issues/'+r.issue,'PATCH',erased,200);
      const actual=await this.github('/issues/'+r.issue,'GET',undefined,200);
      if(actual.number!==r.issue||actual.pull_request||(actual.body!==''&&actual.body!==null)||actual.state!=='closed'||actual.title!==erased.title)throw Error('readback');
      await this.ctx.storage.delete('p:'+grant.fingerprint);
      this.ctx.storage.sql.exec('DELETE FROM daily_codes WHERE fingerprint=?',grant.fingerprint);
      if(await this.ctx.storage.get('p:'+grant.fingerprint))throw Error('delete');
      return json({schema:'waf-profile-rejected/v1',fingerprint:grant.fingerprint});
    }catch{return reply(503,'rejection_unavailable',60);}
  }
  async approve(wire,now) {
    let envelope,r,grant;
    try {
      envelope=JSON.parse(wire);exactKeys(envelope,['grant','signature']);
      if(canonical(envelope)!==wire)throw Error('canonical');
      grant=envelope.grant;exactKeys(grant,['schema','audience','fingerprint','diff_hash','nonce','expires','issue_number']);
      if(!/^[0-9a-f]{64}$/.test(grant.fingerprint)||!validNumber(grant.issue_number)||typeof envelope.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature))throw Error('grant');
      r=await this.getRecord(grant.fingerprint);if(!r)throw Error('missing');
      const {issue_number,...challenge}=grant;
      if(canonical(challenge)!==canonical(r.challenge) || grant.audience!==this.env.AUDIENCE || !Number.isSafeInteger(grant.expires) || grant.expires<=Math.floor(now/1000))throw Error('stale');
      // Recompute both bindings from the persisted bytes: a migration/corrupt
      // record must not publish a different artifact under an old approval.
      const artifact=JSON.parse(r.artifact);exactKeys(artifact,['proposal','diff']);
      const p=parseProposal(canonical(artifact.proposal));
      if(canonical(artifact)!==r.artifact || canonical(artifact.diff)!==canonical(changeFor(p)) ||
        await fingerprint(p)!==grant.fingerprint || await diffHash(artifact.diff)!==grant.diff_hash)throw Error('artifact');
      if(!await signedByPublisher(this.env,'waf-profile-approval/v1\n'+canonical(grant),envelope.signature))throw Error('signature');
    }catch{return reply(403,'invalid_approval');}
    if(r.status==='approved'||r.status==='rejecting')return reply(409,'already_consumed');
    if(r.issue && r.issue!==grant.issue_number)return reply(403,'issue_mismatch');
    try {
      await this.syncSignal(grant.fingerprint,r);
      await this.privateRepo();await this.checkIssue(grant.issue_number,r);
      // A signed approval can reconcile a lost GitHub POST response, but only
      // by finding the exact stored body in the private repo. Never POST again.
      r.status='approved';r.issue=grant.issue_number;r.signalPending=false;
      delete r.dayCodes;
      await this.ctx.storage.transaction(async tx=>{await tx.put('a:'+grant.fingerprint,r);await tx.delete('p:'+grant.fingerprint);});
      return json({schema:'waf-profile-approved/v1',fingerprint:grant.fingerprint});
    }catch{return reply(503,'approval_unavailable',60);}
  }
}
