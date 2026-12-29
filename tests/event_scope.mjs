import test from 'node:test';
import assert from 'node:assert/strict';
import {allowRequest} from '../internal/admin/web/allow-request.js';

// Exercise the inline card including checkbox changes, effect and button emphasis.
async function render({path='/entry',trusted=true,address=null}={}){
 const nodes=[];
 const el=(tag,text='',cls='')=>{const children=[],classes=new Set(cls.split(' '));const n={tag,textContent:text,cls,children,isConnected:true,setAttribute(){},addEventListener(k,f){this[k]=f;},append(...items){children.push(...items);},replaceChildren(...items){children.splice(0,children.length,...items);},get childElementCount(){return children.length;},classList:{toggle(k,v){if(v)classes.add(k);else classes.delete(k);},contains:k=>classes.has(k)}};nodes.push(n);return n;};
 const ev={host:'app.example',method:'POST',path,trusted};
 const rows=address?[]:[{...ev,rule_id:933210,argument:'note',description:'Field note',widen_host:'route.example'}];
 const card=el('article');await allowRequest({card,technical:el('details'),ev,rows,address,review:{},el,button:text=>el('button',text),revision:1,api:async()=>({revision:1})});
 return {nodes,checkbox:nodes.find(n=>n.tag==='input'),suggestion:nodes.find(n=>n.cls==='decision-suggestion'),allow:nodes.find(n=>n.textContent==='Allow for 1 year')};
}
test('widening host scope names all route hosts in the effect',async()=>{const {nodes,checkbox}=await render();checkbox.checked=true;await checkbox.change();assert.ok(nodes.some(n=>n.textContent==='POST all host names of route.example/entry'));});
test('a dynamic path keeps blocking even on the verified network',async()=>{const {suggestion,allow}=await render({path:'/posts/{id}'});assert.deepEqual(suggestion.children.map(n=>n.textContent),['Suggested: Keep blocking','The exception would be broad: it would cover several addresses, not just this one.']);assert.equal(allow.classList.contains('primary'),false);});
test('internet app data is not selected by default',async()=>{const address={host:'app.example',method:'POST',path:'/entry',kind:'structured'};assert.equal((await render({trusted:false,address})).checkbox.checked,false);assert.equal((await render({trusted:true,address})).checkbox.checked,true);});
test('checks in two fields stay separate choices, checks in one field are none',async()=>{
 const nodes=[],sent=[];const el=(tag,text='',cls='')=>{const children=[],classes=new Set(cls.split(' '));const n={tag,textContent:text,cls,children,isConnected:true,setAttribute(){},addEventListener(k,f){this[k]=f;},append(...items){children.push(...items);},replaceChildren(...items){children.splice(0,children.length,...items);},get childElementCount(){return children.length;},classList:{toggle(k,v){if(v)classes.add(k);else classes.delete(k);},contains:k=>classes.has(k)}};nodes.push(n);Object.defineProperty(n,'nextElementSibling',{get:()=>nodes[nodes.indexOf(n)+1]});return n;};
 const ev={host:'app.example',method:'POST',path:'/entry',trusted:true},row=(argument,rule_id=942100)=>({...ev,rule_id,argument,description:`Field “${argument}”`,family:'SQL injection'});
 const open=async rows=>{nodes.length=sent.length=0;await allowRequest({card:el('article'),technical:el('details'),ev,rows,address:null,review:{},el,button:text=>el('button',text),revision:1,api:async(p,o)=>{sent.push(JSON.parse(o.body).parts.map(x=>x.argument));return {revision:1};}});return nodes.filter(n=>n.type==='checkbox');};
 const [first,second]=await open([row('a'),row('b')]);assert.deepEqual(sent,[['a','b']]);first.checked=false;await first.change();assert.deepEqual(sent.at(-1),['b']);second.checked=false;await second.change();assert.ok(nodes.some(n=>n.textContent==='Select a check to allow.'));
 assert.equal((await open([row('a'),row('a',942190)])).length,0);assert.deepEqual(sent,[['a','a']]);
});
