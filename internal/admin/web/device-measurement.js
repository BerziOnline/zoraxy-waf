'use strict';
// A measurement changes no settings. Only the normal Settings save writes the selected value.
export function deviceMeasurement({api,notice}) {
 const $=id=>document.getElementById(id),box=document.createElement('div');box.id='device-measurement';$('max-body').closest('.field').append(box);
 const button=(id,label,fn)=>{const n=document.createElement('button');n.type='button';n.id=id;n.className='ui button';n.textContent=label;n.onclick=()=>fn().catch(e=>notice(e.message,true));box.append(n);return n;};
 const url='api/check-measurement';let stopping=false,recommended=0,observed=false,pending=false,timer;
 // Only while Settings › Advanced (which holds the check limit) is on screen.
 const visible=()=>!document.hidden&&!$('settings').hidden&&!$('settings-form').hidden&&!$('advanced-settings').hidden;
 async function watch(options){
  if(pending||!visible())return;clearTimeout(timer);pending=start.disabled=true;
  try{const v=await api(url,options);if(v.state==='running'||options)observed=true;
   if(observed)render(v);if(v.state==='running'&&visible())timer=setTimeout(watch,350);
   start.disabled=v.state==='running';if(!start.disabled)stopping=false;
  }catch(e){start.disabled=stopping=false;render({message:'Could not read the measurement state.'});if(options)notice(e.message,true);}
  finally{pending=false;}
 }
 const start=button('measure-start','Measure on this device',()=>watch({method:'POST',body:'{}'}));
 const summary=document.createElement('div');summary.id='measure-state';summary.setAttribute('aria-live','polite');box.append(summary);
 const cancel=button('measure-cancel','Cancel',async()=>{stopping=true;cancel.disabled=true;try{await api(url,{method:'DELETE'});}catch(e){stopping=false;cancel.disabled=false;throw e;}});
 const apply=button('measure-apply','Apply',async()=>{const n=$('max-body');if(![...n.options].some(o=>+o.value===recommended))n.add(new Option(`${recommended} KiB`,String(recommended)));n.value=recommended;n.dispatchEvent(new Event('input',{bubbles:true}));});
 function line(text){const n=document.createElement('p');n.textContent=text;summary.append(n);}
 function render(v){summary.replaceChildren();cancel.hidden=v.state!=='running';cancel.disabled=stopping;apply.hidden=true;if(v.state==='running'){summary.textContent=`Checking ${v.size_kb} KiB: run ${v.run} of 5.`;return;}if(v.state!=='done'){summary.textContent=v.state==='cancelled'?'Measurement cancelled.':v.message||'';return;}
 recommended=v.recommended_kb;line(recommended?`Recommended: ${recommended} KiB — the largest size whose slowest check stayed under 800 ms.`:'No tested size stayed under 800 ms.');for(const r of v.rows||[])line(`${r.size_kb} KiB · median ${Math.round(r.median_ms)} ms · slowest ${Math.round(r.max_ms)} ms`);line('Measured under the current load of this device.');if(recommended){apply.textContent=`Apply ${recommended} KiB`;apply.hidden=false;}}
 function visibility(){clearTimeout(timer);if(visible())watch();}
 document.addEventListener('visibilitychange',visibility);const seen=new MutationObserver(visibility);for(const id of ['settings','settings-form','advanced-settings'])seen.observe($(id),{attributes:true,attributeFilter:['hidden']});render({state:'idle'});visibility();return box;
}
