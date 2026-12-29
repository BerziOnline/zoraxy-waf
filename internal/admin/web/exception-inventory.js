import {ANY,defaultExpiry,effectiveLimits,removeAddressPart} from './limit-policy.js';
import {readable} from './learning-scope.js';

export const expiredRule=c=>c.expired_exceptions==='keep'?'still applied until you decide':'not applied now';
const DAY=86400000;
const date=t=>new Date(t).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'});
const firstWildcard=p=>/[*{]/.test((p||'').split('/')[1]||'');
const broad=x=>!x.argument||x.all_rules||!x.path||x.path.endsWith('*')||firstWildcard(x.path)||!x.exact_host&&!x.source;
import {fieldWords,checkName} from './check-words.js';

// A projection only: opening a list never normalises the stored configuration.
function removalLoosens(part,p,base){
 if(part!=='fields')return p[part+'_oversize']==='reject'&&base[part+'_oversize']!=='reject';
 return [['body_max_fields','field_overflow','block_notify'],['url_max_fields','url_field_overflow','block']].some(([cap,policy,block])=>{
  const limit=p[cap]||base[cap],wasBlocking=(p[policy]||base[policy])===block,willBlock=base[policy]===block;
  return wasBlocking?(!willBlock||limit<base[cap]):(!willBlock&&limit>base[cap]);
 });
}
export function inventory(c,activity={},now=new Date(),routeFor=()=> ''){
 const groups=new Map(),rows=[];
 for(const x of c.exceptions){const profile=x.source?.startsWith('profile:')?x.source.slice(8).split('@')[0]:'';
  const key=JSON.stringify(profile?['profile',x.host,profile]:['rules',x.host,x.method,x.path,x.argument,x.exact_host,x.path_syntax,x.all_rules,x.reason,x.expires_at,x.no_expiry,x.protocol,x.media_type]);
  if(!groups.has(key))groups.set(key,{key,host:x.host,profile,items:[],ids:[],risk:false});
  const r=groups.get(key);r.items.push(x);r.ids.push(x.id);r.risk ||= !!broad(x);
 }
 for(const [host,h] of Object.entries(c.hosts||{})){
  for(const p of h.profiles||[]){const key=JSON.stringify(['profile',host,p.id]);if(!groups.has(key))groups.set(key,{key,host,profile:p.id,items:[],ids:[],risk:true});}
  for(const method of h.methods||[])rows.push({key:JSON.stringify(['method',host,method]),host,method,items:[],risk:true,text:`Extra method: ${method} · Whole host · no review date`});
 }
 for(const r of groups.values()){
  const x=r.items[0],families=[...new Set(r.items.map(i=>checkName(i.rule_id)))];r.text=r.profile?`App profile: ${r.profile}`:`${x.rule_id===911100?'Extra method':'False alarm'}: ${x.all_rules?'No rule checks':families.join(' and ')+(r.items.length===1?' check skips':' checks skip')} ${fieldWords(x.argument)} at ${x.method||'any method'} ${x.path||'any address'}.`;
  if(r.items.length&&!r.profile&&r.items.every(e=>[200004,200005].includes(e.rule_id)))r.text=`Keep requests with extra ${r.items.some(e=>e.rule_id===200004)?'URL or app':'app'} fields; other checks still apply at ${x.method||'any method'} ${x.path||'any address'}.`;
  r.last=Math.max(0,...r.ids.map(id=>Date.parse(activity.exceptions?.[id])||0));rows.push(r);
 }
 for(const p of c.path_budgets||[]){const parts=[];
  for(const [part,label] of [['upload','Large uploads'],['structured','Large app data']])if(p[part+'_oversize'])parts.push([part,`${label} (${p[part+'_oversize']==='reject'?'reject':'check the beginning'})`]);
  if(p.body_max_fields||p.url_max_fields||p.field_overflow||p.url_field_overflow){const body=p.body_max_fields,url=p.url_max_fields;parts.push(['fields',body===url&&body?`Many fields (up to ${body})`:body||url?`Many fields (app: ${body||'default'}, URL: ${url||'default'})`:'Extra field handling']);}
  for(const [part,label] of parts)rows.push({key:JSON.stringify(['address',p.id,part]),host:p.host,address:p.id,part,items:[p],risk:part==='structured'||firstWildcard(p.path)||p.path.includes(ANY),shared:parts.length>1,removalLoosens:removalLoosens(part,p,effectiveLimits(c,p.host,{},routeFor(p.host))),text:`${label} at ${p.method} ${readable(p.path)}.`,last:Date.parse(activity.addresses?.[p.id])||0});
 }
 const stamp=+now,soon=30*DAY;
 for(const r of rows){const dates=r.items.filter(x=>!x.no_expiry&&x.expires_at).map(x=>Date.parse(x.expires_at));const at=Math.min(...dates);r.due=at<=stamp;r.soon=dates.some(t=>t>stamp&&t<=stamp+soon);const mixed=r.items.some(x=>(x.expires_at||'')!==(r.items[0]?.expires_at||''));
  r.review=Number.isFinite(at)?(r.due?'Due since ':'Review on ')+date(at)+(mixed?' · earliest date':'')+(r.due?' – '+expiredRule(c):''):'No review date';
  r.at=at;r.heading=r.due?'Past review date – '+expiredRule(c):at<=stamp+30*DAY?'Next 30 days':Number.isFinite(at)?'Later':'No review date';
  const days=Math.max(0,Math.floor((stamp-r.last)/DAY));r.usage=r.last?`Last matched ${days} day${days===1?'':'s'} ago`:activity.since?'Not matched since '+date(activity.since):'No stored events to compare.';
  r.extendable=r.items.length>0&&dates.length===r.items.length&&dates.some(t=>t<Date.parse(defaultExpiry(now)));
  r.reactivates=r.due&&c.expired_exceptions==='disable';
  r.suggestion=r.risk&&!r.method?'Review individually — covers more than one address.':r.reactivates?'Review individually — extending switches it on again.':r.removalLoosens?'Review individually — removing makes this address less strict.':r.method?'Review individually — extra methods have no match history.':r.last?(r.extendable?'Suggested: Extend':'No extension needed.'):activity.since?'Suggested: Remove':'Review individually — no stored match history.';
  const first=r.items[0],where=`${first?.method||r.method||'any method'} ${r.host}${r.address?readable(first.path):first?.path||''}`,checks=r.address?({upload:'host upload limits',structured:'host app-data limits',fields:'host field limits'})[r.part]:r.profile?'checks from outside this profile':r.method?'the default method restrictions':r.items.some(i=>i.all_rules)?'all rule checks':[...new Set(r.items.map(i=>checkName(i.rule_id)))].join(' and ')+' checks';
  const aliases=r.items.some(x=>x.rule_id&&!x.exact_host&&!x.source);
  r.effect=`If you remove: ${checks} ${r.reactivates?'continue to apply':'apply again'} at ${where}${aliases?' and its route aliases':''}.`+(r.profile?' Extra methods stay unchanged.':'');
  r.extendEffect=r.reactivates||r.suggestion==='Suggested: Extend'?`If you extend: applies ${r.reactivates?'again ':''}until ${date(defaultExpiry(now))}.`:'';
 }
 return rows.sort((a,b)=>a.at-b.at||a.host.localeCompare(b.host)||a.text.localeCompare(b.text));
}
export function matchesView(r,filter,search){return (!filter||({due:r.due||r.soon,soon:r.soon&&!r.due,profile:r.profile,own:!r.profile,risk:r.risk,unused:!r.last})[filter])&&[r.host,r.text,...r.items.map(x=>[x.reason,x.path,x.argument,x.rule_id].join(' '))].join(' ').toLowerCase().includes(search.trim().toLowerCase());}

// Shared address dates affect all their parts. Do not extend one through a bulk action on another.
export function changeRows(c,rows,action,now=new Date()){
 if(!['remove','extend','bulkExtend'].includes(action)||!rows.length)throw Error('Select an exception first.');
 if(action!=='remove'&&rows.some(r=>!r.extendable||action==='bulkExtend'&&(r.risk||r.shared)))throw Error('Extend riskier exceptions one by one.');
 const ids=new Set(rows.flatMap(r=>r.ids||[])),addresses=new Set(rows.map(r=>r.address).filter(Boolean));
 if(action!=='remove'){const next=defaultExpiry(now);for(const x of [...c.exceptions.filter(x=>ids.has(x.id)),...(c.path_budgets||[]).filter(p=>addresses.has(p.id))])if(Date.parse(x.expires_at)<Date.parse(next))x.expires_at=next;return;}
 c.exceptions=c.exceptions.filter(x=>!ids.has(x.id));
 for(const r of rows){if(r.address)removeAddressPart(c,r.address,r.part);else if(r.method)c.hosts[r.host].methods=c.hosts[r.host].methods.filter(m=>m!==r.method);else if(r.profile&&c.hosts[r.host]?.profiles)c.hosts[r.host].profiles=c.hosts[r.host].profiles.filter(p=>p.id!==r.profile);}
}
