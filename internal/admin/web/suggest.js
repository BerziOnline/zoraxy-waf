// A text field with a live list of suggestions. The text in the field is what
// counts: a suggestion only fills it in, and anything else can still be typed.
const MAX=50;
let made=0;

// Every word must occur; values that start with the text come first.
export function rank(options,query){
 const q=query.trim().toLowerCase();if(!q)return options;
 const words=q.split(/\s+/),text=o=>`${o.value} ${o.title||''} ${o.detail||''} ${o.more||''}`.toLowerCase();
 const starts=o=>String(o.value).toLowerCase().startsWith(q)?0:1;
 return options.filter(o=>{const t=text(o);return words.every(w=>t.includes(w));}).map((o,i)=>[o,i]).sort(([a,i],[b,j])=>starts(a)-starts(b)||i-j).map(([o])=>o);
}

// groups() → [{title, options:[{value,title,detail,more,mono}]}], read each time the list opens;
// note() → a line below the list, e.g. when names could not be loaded.
export function suggest(input,{label,groups,empty,note=()=>''}){
 const id=`suggest-${++made}`,make=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};
 const wrap=make('div','suggest'),list=make('ul','suggest-list'),count=make('span','visually-hidden');
 input.replaceWith(wrap);wrap.append(input,list,count);
 list.id=id;list.hidden=true;list.setAttribute('role','listbox');list.setAttribute('aria-label',label);count.setAttribute('role','status');
 for(const [k,v] of Object.entries({role:'combobox','aria-autocomplete':'list','aria-expanded':'false','aria-controls':id,autocomplete:'off',autocapitalize:'none',spellcheck:'false'}))input.setAttribute(k,v);
 let shown=[],active=-1,typed=false,picking=false;
 const items=()=>[...list.querySelectorAll('[role=option]')];
 function mark(i){
  active=i;const nodes=items();nodes.forEach((n,j)=>{n.classList.toggle('active',j===i);n.setAttribute('aria-selected',String(j===i));});
  const n=nodes[i];if(!n){input.removeAttribute('aria-activedescendant');return;}
  input.setAttribute('aria-activedescendant',n.id);
  if(n.offsetTop<list.scrollTop)list.scrollTop=n.offsetTop;else if(n.offsetTop+n.offsetHeight>list.scrollTop+list.clientHeight)list.scrollTop=n.offsetTop+n.offsetHeight-list.clientHeight;
 }
 function render(){
  // A field that already holds a value shows all choices until something is typed.
  const query=typed?input.value:'',nodes=[],seen=new Set();shown=[];let total=0;
  for(const g of groups()){
   const hits=rank(g.options,query).filter(o=>!seen.has(o.value)&&seen.add(o.value));if(!hits.length)continue;
   total+=hits.length;const room=hits.slice(0,Math.max(0,MAX-shown.length));if(!room.length)continue;
   if(g.title){const h=make('li','suggest-group',g.title);h.setAttribute('role','presentation');nodes.push(h);}
   for(const o of room){
    const li=make('li','suggest-option');li.id=`${id}-${shown.length}`;li.setAttribute('role','option');li.setAttribute('aria-selected','false');li.dataset.value=o.value;
    li.append(make('span','suggest-title'+(o.mono?' mono':''),o.title??o.value));if(o.detail)li.append(make('small','',o.detail));
    li.addEventListener('click',()=>pick(o));nodes.push(li);shown.push(o);
   }
  }
  const line=text=>{const li=make('li','suggest-note',text);li.setAttribute('role','presentation');nodes.push(li);};
  if(!total)line(empty);else if(total>shown.length)line(`Showing ${shown.length} of ${total}. Type to narrow.`);
  if(note())line(note());
  list.replaceChildren(...nodes);list.scrollTop=0;count.textContent=[total?`${total} suggestion${total===1?'':'s'}`:empty,total>shown.length?'Type to narrow.':'',note()].filter(Boolean).join(' ');mark(-1);
 }
 // Bring the whole list into view, but never push the field itself out of it. After the click, so the pointer stays on the field.
 function reveal(){if(list.hidden)return;const height=window.visualViewport?.height||innerHeight,below=list.getBoundingClientRect().bottom+12-height,room=input.getBoundingClientRect().top-12;if(below>0&&room>0)scrollBy(0,Math.min(below,room));}
 function open(){if(!list.hidden)return;list.hidden=false;input.setAttribute('aria-expanded','true');render();setTimeout(reveal,200);}
 function close(){if(list.hidden)return;list.hidden=true;typed=false;active=-1;count.textContent='';input.setAttribute('aria-expanded','false');input.removeAttribute('aria-activedescendant');}
 function pick(o){picking=true;input.value=o.value;close();input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));picking=false;}
 // The field keeps the focus while the list is used, by mouse and by touch.
 list.addEventListener('mousedown',e=>e.preventDefault());
 input.addEventListener('focus',open);input.addEventListener('click',open);input.addEventListener('blur',close);
 // A tap on an empty spot does not take the focus on every phone.
 document.addEventListener('pointerdown',e=>{if(!list.hidden&&!wrap.contains(e.target))close();});
 input.addEventListener('input',()=>{if(picking)return;typed=true;if(list.hidden)open();else render();});
 input.addEventListener('keydown',e=>{
  if(e.isComposing)return;const n=shown.length;
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(list.hidden)open();if(shown.length)mark(e.key==='ArrowDown'?(active+1)%shown.length:(active<=0?shown.length:active)-1);}
  else if(e.key==='Enter'){e.preventDefault();if(!list.hidden&&active>=0&&active<n)pick(shown[active]);else close();}
  else if(e.key==='Escape'&&!list.hidden){e.preventDefault();e.stopPropagation();close();}
 });
 return {close,refresh:()=>{if(!list.hidden)render();}};
}
