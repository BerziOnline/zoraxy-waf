'use strict';
// Call on the plugin frame, not the outer Zoraxy document. One task per counter.
exports.startActions = frame => frame.evaluate(()=>{
  const old=window.taskActions;old?.stop();const counts={clicks:0,keys:0};
  const click=e=>{if(e.isTrusted)counts.clicks++;}, key=e=>{if(e.isTrusted)counts.keys++;};
  document.addEventListener('click',click,true);document.addEventListener('keydown',key,true);
  window.taskActions={counts,stop(){document.removeEventListener('click',click,true);document.removeEventListener('keydown',key,true);}};
});
exports.endActions = frame => frame.evaluate(()=>{window.taskActions.stop();return window.taskActions.counts;});
exports.screen = root => root.evaluate(el=>{
  const excluded=n=>n.closest('[hidden], [aria-hidden="true"]')||Array.from(function*(e){for(;e;e=e.parentElement)yield e;}(n)).some(e=>e.tagName==='DETAILS'&&/^(Advanced settings|Technical details)/i.test(e.querySelector(':scope > summary')?.innerText||''));
  const visible=n=>!excluded(n)&&n.checkVisibility({visibilityProperty:true});
  const fields=[...el.querySelectorAll('input:not([type="button"]):not([type="submit"]),select,textarea')].filter(visible).length;
  const walk=document.createTreeWalker(el,NodeFilter.SHOW_TEXT);const words=[];
  for(let n; n=walk.nextNode();){const p=n.parentElement;if(!p.closest('script,style,option')&&visible(p)){const r=document.createRange();r.selectNodeContents(n);if(r.getClientRects().length)words.push(n.textContent);}}
  const plain=words.join(' ').replace(/\([^()]*\)/g,' ');
  const controls=[...el.querySelectorAll('button,summary')].filter(visible).filter(n=>n.getClientRects().length);const small=controls.filter(n=>n.getBoundingClientRect().height<44).map(n=>n.id||n.getAttribute('aria-label')||n.textContent.trim()).filter((v,i,a)=>a.indexOf(v)===i);
  // Help is prose: a panel of form fields (the event filters) is not help text.
  const helps=controls.map(n=>n.getAttribute('aria-controls')||n.getAttribute('aria-describedby')).filter(Boolean).map(id=>document.getElementById(id)).filter(n=>n&&n.tagName!=='SECTION'&&!n.querySelector('input:not([type=checkbox]),select,textarea'));
  // Measure explanatory prose; the capacity disclosure also contains a live statistics table.
  const maxHelpWords=Math.max(0,...helps.map(n=>{const copy=n.cloneNode(true);copy.querySelectorAll('table').forEach(t=>t.remove());return copy.textContent.trim().split(/\s+/).length;}));
  return {fields,shortButtons:small,maxHelpWords,forbidden:plain.match(/\b(paranoia|anomaly|prefix|legacy|oversize|overflow|budget|body|inherit|fail-open|fail-closed|regex|CRS)\b/gi)||[],horizontalOverflow:document.documentElement.scrollWidth>innerWidth};
});
