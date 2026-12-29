import {addressID} from './field-budget.js';
import {ANY,absorbAddresses,coversAddress,defaultExpiry,idSegment,pathError} from './limit-policy.js';
import {readable} from './learning-scope.js';
import {largeRequestPage} from './large-request-page.js';

// Where a large upload can be allowed: this address, any ID, or any name in one place.
export function addressChoices(path){
 const parts=path.split('/'),general=parts.map(s=>idSegment.test(s)?'{id}':s),out=[{path,name:''}];
 if(general.includes('{id}'))out.push({path:general.join('/'),name:''});
 for(let i=2;i<parts.length;i++)if(parts[i]&&general[i]!=='{id}')out.push({path:general.map((s,j)=>j===i?ANY:s).join('/'),name:parts[i]});
 return out.filter(c=>coversAddress(c.path,path));
}
const active=(c,p,now)=>p.no_expiry||!(Date.parse(p.expires_at)<=+now)||c.expired_exceptions==='keep';

// The preview and the write path use the same conflict and expiry checks.
export function addressReview(c,r,now=new Date()){
 const rows=(c.path_budgets||[]).filter(p=>p.host===r.host&&p.method===r.method),covering=rows.filter(p=>p.path!==r.path&&coversAddress(p.path,r.path));
 if(covering.some(p=>!p.path.includes(ANY)))return {blocked:true,note:'Already covered by an address pattern. Change it under Exceptions.'};
 const wide=covering.find(p=>p.upload_oversize==='prefix'&&active(c,p,now)),row=rows.find(p=>p.path===r.path);
 if(wide&&r.kind==='upload'&&!row)return {blocked:true,note:`Large uploads are already allowed at ${readable(wide.path)}.`};
 const own=rowReview(c,row,now),kept=row&&!own.renew&&!own.replace;
 return {...own,replaces:absorbAddresses({path_budgets:rows},{...r,upload_oversize:'prefix',expires_at:kept?row.expires_at:defaultExpiry(now)})};
}
function rowReview(c,row,now){
 if(!row)return {};
 const past=Date.parse(row.expires_at)<=+now;
 if(row.no_expiry||!row.expires_at||past&&c.expired_exceptions==='keep')return {row,renew:true,note:'The existing setting for this address will also be reviewed in 1 year.'};
 if(past)return {row,replace:true,note:'Replaces an expired setting for this address.'};
 if(Date.parse(row.expires_at)>Date.parse(defaultExpiry(now)))return {blocked:true,note:'The existing address setting has a later review date. It has not been shortened.'};
 return {row};
}

// A single address row can carry several decisions. Never extend an older
// approval or revive an expired neighbour while adding a different part.
export function addAddressPart(c,r,kind,n,now=new Date()){
 if(!r.host||!r.method||!r.path?.startsWith('/')||/[{}*?#]/.test(r.path.split('/').filter(s=>s!==ANY&&(!r.findingPattern||s!=='{id}')).join('/')))throw Error('Choose an exact address or the ID pattern recorded for this decision.');
 if(r.path.includes(ANY)&&kind!=='upload')throw Error('A setting for any name in one place is for uploads only.');
 if(r.path.includes(ANY)&&pathError(r.path,true))throw Error('Choose one place for any name.');
 const list=c.path_budgets||[],review=addressReview(c,{...r,kind},now);
 if(review.blocked)throw Error(review.note);
 const fresh=!review.row||review.replace;
 const p=fresh?{id:addressID(),host:r.host,method:r.method,path:r.path,created_at:now.toISOString()}:{...review.row};
 delete p.no_expiry;
 if(kind==='fields'){
  if(!Number.isInteger(n)||n<1||n>10000)throw Error('No safe field limit is available.');
  p.url_max_fields=p.body_max_fields=Math.max(n,p.url_max_fields||0,p.body_max_fields||0);
  p.field_overflow='block_notify';p.url_field_overflow='block';
 }else if(kind==='upload'||kind==='structured'){p[kind+'_oversize']='prefix';}else throw Error('Unknown address setting.');
 if(review.renew||!p.expires_at)p.expires_at=defaultExpiry(now);
 c.path_budgets=review.row?list.map(old=>old.id===review.row.id?p:old):[...list,p];
 return absorbAddresses(c,p);
}

const loose=(v,s,legacy)=>!!v&&v!==s&&!(v==='legacy'&&legacy);
export function gapNeeded(c,defaults){return c?.engine==='coraza'&&Object.entries(defaults||{}).some(([k,s])=>[c,...Object.values(c.hosts||{})].some(h=>loose(h[k],s,c.reject_oversize)));}
export function strictDraft(c,defaults,before=c){const d=structuredClone(c);Object.assign(d,defaults);for(const h of Object.values(d.hosts||{}))for(const [k,s] of Object.entries(defaults)){if(loose(h[k],s,before.reject_oversize))delete h[k];}return d;}
export const limitImpact=(api,next)=>api('api/global-limit-impact',{method:'POST',body:JSON.stringify(next)});
export async function reviewGap({before,draft,defaults,api,el,button,commit,show,cancel,dataPromise}){
 const allowed=new Set([...Object.keys(defaults),'reject_oversize','max_body_kb','max_fields']);
 for(const [k,v] of Object.entries(draft))if(JSON.stringify(v)!==JSON.stringify(before[k])&&(!allowed.has(k)||k==='reject_oversize'&&!v||['max_body_kb','max_fields'].includes(k)&&v>before[k]||k in defaults&&v!==defaults[k]&&!(v==='legacy'&&draft.reject_oversize)))throw Error('Save other settings separately before reviewing large requests.');
 const next=strictDraft(draft,defaults,before),data=await (dataPromise||limitImpact(api,next));if(data.revision!==before.revision)throw Error('Settings changed. Reopen this decision before saving.');
 const page=show();if(!page)return;
 largeRequestPage({page,before,next,data,el,button,cancel,commit,addressReview,addAddressPart,sizeGap:gapNeeded(before,{upload_oversize:defaults.upload_oversize,structured_oversize:defaults.structured_oversize})});
}
