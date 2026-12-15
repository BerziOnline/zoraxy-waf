// App profile picker on the host page: the active profile
// sits on top, each profile shows where it comes from as a small icon, and no
// version number appears that could be read as the app's own version.

export const ORIGINS={
 plugin:{short:'This plugin',long:'built into Zoraxy WAF'},
 crs:{short:'OWASP CRS',long:'official OWASP CRS plugin'},
 'crs-community':{short:'CRS community',long:'CRS plugin by the community'},
};
const originOf=p=>ORIGINS[p?.origin]?p.origin:'plugin';

// Active profiles first (in the order they were applied), then suggested ones,
// then the rest by name.
export function profileOrder(catalogue,applied=[],suggested=[]){
 const active=new Map(applied.map(a=>[a.id,a])),hint=new Set(suggested.map(s=>s.id));
 const rows=catalogue.map(p=>({p,active:active.has(p.id),state:active.get(p.id),suggested:!active.has(p.id)&&hint.has(p.id)}));
 const rank=r=>r.active?0:r.suggested?1:2,pos=r=>applied.findIndex(a=>a.id===r.p.id);
 return rows.sort((a,b)=>rank(a)-rank(b)||(a.active?pos(a)-pos(b):0)||a.p.name.localeCompare(b.p.name,'en',{sensitivity:'base'}));
}
export function profileTag(r){
 if(r.active)return ['Active',r.state?.update_available&&'update available',r.state?.modified&&'modified',r.state?.inactive&&'inactive'].filter(Boolean).join(' · ');
 return r.suggested?'Suggested':'';
}
const icon=(el,origin)=>{const i=el('span','','origin-icon origin-'+origin);i.setAttribute('aria-hidden','true');return i;};

export function renderProfilePicker({summary,options,catalogue,applied,suggested,el,onPick}){
 const rows=profileOrder(catalogue,applied,suggested),active=rows.filter(r=>r.active);
 summary.replaceChildren();
 if(active.length){
  for(const r of active)summary.append(icon(el,originOf(r.p)),el('span',r.p.name,'profile-name'));
  summary.append(el('span',profileTag(active[0]),'profile-tag'+(active.some(r=>r.state?.update_available)?' is-update':'')));
 }else summary.append(el('span','No profile','profile-name'),el('span','Choose','profile-tag'));
 options.replaceChildren();
 const seen=new Set();
 for(const r of rows){
  const origin=originOf(r.p),b=el('button','','profile-option'+(r.active?' is-active':''));seen.add(origin);
  b.type='button';b.dataset.profile=r.p.id;
  const tag=profileTag(r);
  b.setAttribute('aria-label',`${r.p.name}, ${ORIGINS[origin].long}${tag?', '+tag.toLowerCase():''}`);
  if(r.active)b.setAttribute('aria-current','true');
  b.append(icon(el,origin),el('span',r.p.name,'profile-name'));
  if(tag)b.append(el('span',tag,'profile-tag'));
  b.onclick=()=>onPick(r.p.id);
  options.append(b);
 }
 const legend=el('p','','profile-legend');
 for(const origin of Object.keys(ORIGINS))if(seen.has(origin))legend.append(icon(el,origin),el('span',ORIGINS[origin].short));
 options.append(legend);
}
