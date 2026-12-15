import test from 'node:test';
import assert from 'node:assert/strict';
import {largeRequestPage} from '../internal/admin/web/large-request-page.js';
function render(){
 const nodes=[];const el=(tag,textContent='',cls='')=>{const n={tag,textContent,cls,children:[],append(...v){this.children.push(...v);},replaceChildren(...v){this.children=v;},setAttribute(){},focus(){},querySelectorAll(){return [];}};nodes.push(n);return n;};
 const page=el('section');page.dataset={};const host='app.example',r={host,method:'POST',path:'/forms',upload:true,upload_days:2,structured:true,fields:1200,n:1500};
 largeRequestPage({page,el,button:t=>el('button',t),data:{addresses:[r],looser_hosts:[host]},before:{max_body_kb:64,hosts:{[host]:{max_body_kb:48,upload_oversize:'prefix'}}},next:{hosts:{[host]:{}},mode:'block'},addressReview:()=>({note:'Existing setting.'})});return nodes;
}
test('a row without a choice is named in the sentence about changing choices',()=>{
 const nodes=[];const el=(tag,textContent='',cls='')=>{const n={tag,textContent,cls,children:[],append(...v){this.children.push(...v);},replaceChildren(...v){this.children=v;},setAttribute(){},focus(){},querySelectorAll(){return [];}};nodes.push(n);return n;};
 const page=el('section');page.dataset={};const host='app.example',r={host,method:'POST',path:'/groups/{id}',upload:true,upload_days:2,structured:true};
 largeRequestPage({page,el,button:t=>el('button',t),data:{addresses:[r],looser_hosts:[]},before:{max_body_kb:64,hosts:{}},next:{hosts:{},mode:'block'},addressReview:()=>({})});
 assert.ok(nodes.some(n=>n.textContent==='The choices below follow this suggestion. You can change each choice; addresses without a choice are blocked.'));
 assert.ok(!nodes.some(n=>n.textContent.endsWith('You can change each choice.')));
});
test('each address and kind counts even when another kind there is kept',()=>assert.equal(render().find(n=>n.textContent.startsWith('Plugin suggestion:')).textContent,'Plugin suggestion: block 2 choices, keep 1 allowed.'));
test('each selectable kind explains Keep above its toggle, with the host limit in the reset line',()=>{
 const nodes=render();for(const row of nodes.filter(n=>n.tag==='article')){const pair=row.children.findIndex(n=>n.cls==='large-choice');assert.ok(pair>=0);assert.ok(row.children.slice(0,pair).some(n=>n.textContent===(row.children[1].textContent.startsWith('Many fields')?'Keeps: all fields checked, up to 1500.':'Keeps: the start is checked, the rest passes.')));}
 assert.ok(nodes.some(n=>n.textContent==='app.example: own limit 48 KiB, large uploads pass partly unchecked → safe default: reject.'));assert.ok(nodes.some(n=>n.textContent==='The choices below follow this suggestion. You can change each choice.'));
});
