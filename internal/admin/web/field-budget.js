'use strict';
// One occurrence, one exact path. The existing config save owns CSRF,
// revision checking and validation; no request applies this automatically.
export const budgetActionLabel = v => v.n >= (v.observed_max || 0) && !v.observed_max_incomplete && !v.byte_limit ? `Check all fields here (up to ${v.n})` : `Check up to ${v.n} fields here`;
export const budgetLabel = v => v.existing >= v.n ? (v.checking===false ? `Field budget up to ${v.n} is saved here; inspection is off` : `All fields up to ${v.n} are already checked here`) : budgetActionLabel(v);
const targetBudget=(p,v)=>Math.max(v.n,p?.url_max_fields||0,p?.body_max_fields||0,v.existing||0,v.existing_url||0,v.existing_body||0);
const inactive=(c,p,now)=>c.expired_exceptions==='disable'&&p?.expires_at&&new Date(p.expires_at)<=new Date(now);
export const addressID = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), b=>b.toString(16).padStart(2,'0')).join('');
export function raiseBudget(c,v,now=new Date().toISOString()) {
 if (!v.host || !/^[A-Z-]+$/.test(v.method) || !v.path.startsWith('/') || /[{}*?#]/.test(v.path) || !Number.isInteger(v.n) || v.n<1 || v.n>10000) throw new Error('An exact host, method and path are required.');
 c.path_budgets ||= [];
 let p=c.path_budgets.find(p=>p.host===v.host&&p.method===v.method&&p.path===v.path);
 if (!p) {p={id:addressID(),host:v.host,method:v.method,path:v.path,created_at:now};c.path_budgets.push(p);}
 if (inactive(c,p,now)) {
  if(Math.max(p.url_max_fields||0,p.body_max_fields||0)>v.n)throw new Error('An expired larger budget exists here. This action will neither lower it nor activate more fields than you approved.');
  for(const k of ['url_field_overflow','field_overflow','structured_oversize','upload_oversize','expires_at','no_expiry'])delete p[k];
  p.created_at=now;
 }
 const n=targetBudget(p,v);
 p.url_max_fields=p.body_max_fields=n;
 // Numeric increases alone never expire in the existing path-budget model.
 // An existing prefix approval retains its policy and review date unchanged.
}
export function occurrenceText(v){
 if(v.cost?.source==='measured')return {cost:v.cost_line,help:v.help,warning:v.warning};
 const count=(v.observed_max_incomplete?'at least ':'')+v.observed_max;
 return {cost:'No time estimate from traffic on this device yet.',help:'A field is one URL parameter, form field or JSON value; headers, cookies and text length do not count. Any client can send that many fields to this path.',warning:v.observed_max>v.cap?`Some deliveries here have more fields than this machine should check per request (${count} fields; safe budget ${v.cap} fields). Ask the sender to split them into parts of at most ${v.n} fields.`:''};
}
export function budgetConfirmation(c,v,now=new Date()) {
 const p=c.path_budgets?.find(p=>p.host===v.host&&p.method===v.method&&p.path===v.path),expired=inactive(c,p,now),n=targetBudget(p,v);
 const expiry=expired?'The expired path approval stays inactive. Only the field limits are enabled; overflow policies inherit host/global. Expiry: none (the default for raised field limits).':p?.expires_at?`Existing expiry stays ${p.expires_at}.`:p?.no_expiry?'Existing no-expiry choice stays unchanged.':'Expiry: none (the default for raised field limits).';
 const url=p?.url_max_fields||v.existing_url||v.existing,body=p?.body_max_fields||v.existing_body||v.existing;
 const per=v.cost?.ms_per_field,ms=v.cost?.source==='measured'&&Number.isFinite(per)&&per>0?Math.round(n*per):null;
 const cost=ms===null?'No time estimate from traffic on this device yet.':`≈ ${ms} ms per request on this machine (${Number(per.toPrecision(3))} ms per field, measured from your traffic)`;
 const help=n===v.n&&ms!==null?v.help:`A field is one URL parameter, form field or JSON value; headers, cookies and text length do not count. ${ms===null?'Any':`Each request may use ≈ ${ms} ms of CPU for ${n} fields; any`} client can send that many fields to this path. URL and body each have this limit; using both, large values and load can cost more. This is not a time guarantee.`;
 return [v.host,`${v.method} ${v.path}`,`URL limit ${url} and body limit ${body} become ${n}.`,cost,expiry,occurrenceText(v).warning,v.byte_warning,help,'Nothing else changes.'].filter(Boolean).join('\n');
}
export function initFieldBudget({api,getConfig,save,ask,notice,refresh}) {
 const node=(tag,text,cls)=>{const n=document.createElement(tag);n.textContent=text||'';if(cls)n.className=cls;return n;};
 let serial=0;
 return function occurrence(initial) {
  if(!initial)return null;
  let v=initial,pending=false;
  const box=node('div','','field-budget-action'),button=node('button','','ui small button'),cost=node('p','','field-budget-cost'),help=node('div','','field-budget-help');
  button.type='button';cost.tabIndex=0;help.id='field-budget-help-'+(++serial);help.setAttribute('role','tooltip');help.hidden=true;
  for(const target of [button,cost]) {target.setAttribute('aria-describedby',help.id);target.addEventListener('mouseenter',()=>help.hidden=false);target.addEventListener('mouseleave',()=>help.hidden=true);target.addEventListener('focus',()=>help.hidden=false);target.addEventListener('blur',()=>help.hidden=true);target.addEventListener('keydown',e=>{if(e.key==='Escape')help.hidden=true});}
  const warning=node('p','','field-budget-warning'),bytes=node('p','','field-budget-bytes');
  function render(){const words=occurrenceText(v);button.classList.toggle('primary',!pending&&v.existing<v.n);button.textContent=budgetLabel(v);button.disabled=pending;button.setAttribute('aria-disabled',String(pending||v.existing>=v.n));cost.textContent=words.cost;help.textContent=words.help;warning.textContent=words.warning||'';warning.hidden=!words.warning;bytes.textContent=v.byte_warning||'';bytes.hidden=!v.byte_warning;}
  button.addEventListener('click',async()=>{
   if(pending||v.existing>=v.n)return;
   pending=true;render();
   try {
    v=await api('api/field-budget?'+new URLSearchParams({host:v.host,method:v.method,path:v.path}));render();
    if(v.existing>=v.n)return;
    if(v.revision!==getConfig().revision)throw new Error('Configuration changed. Reload this request before approving its budget.');
    const p=getConfig().path_budgets?.find(p=>p.host===v.host&&p.method===v.method&&p.path===v.path);
    const expired=inactive(getConfig(),p,new Date());
    if(expired&&Math.max(p.url_max_fields||0,p.body_max_fields||0)>v.n)throw new Error('An expired larger budget exists here. This action will neither lower it nor activate more fields than you approved.');
    if(!await ask(budgetConfirmation(getConfig(),v),budgetActionLabel({...v,n:targetBudget(p,v)})))return;
    const approved=v;
    const fresh=await save(c=>{if(c.revision!==approved.revision)throw new Error('Configuration changed during review. Review this request again.');raiseBudget(c,approved);},'Path field budget saved.',true);
    if(fresh){v=await api('api/field-budget?'+new URLSearchParams({host:v.host,method:v.method,path:v.path}));await refresh();}
   } catch(e){notice(e.message,true)} finally {pending=false;render();}
  });
  box.append(button,cost,warning,bytes,help);render();return box;
 };
}
