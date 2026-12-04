'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const file=__dirname+'/../internal/admin/web/field-info.js';
const load=()=>import('data:text/javascript;base64,'+Buffer.from(fs.readFileSync(file,'utf8')).toString('base64'));
class Node {
 constructor(tag){this.tagName=tag;this.children=[];this.handlers={};this.attrs={};this.hidden=false;this.style={};}
 setAttribute(k,v){this.attrs[k]=v;} append(...n){this.children.push(...n);}
 addEventListener(k,f){this.handlers[k]=f;} fire(k,e={}){this.handlers[k]?.(e);}
 contains(n){return this===n||this.children.includes(n);}
}
test('field explanation is short and exactly the approved text',async()=>{const m=await load();assert.equal(m.FIELD_HELP,'A field is one value the app receives: a URL parameter, a form field or a JSON value. Headers, cookies and text length do not count. Example: {"name":"Tom","tags":["a","b"]} = 3 fields. File-upload forms are limited by size, not by fields.');});
test('reusable non-submit info opens for hover, focus and tap; Escape closes',async()=>{
 const m=await load();const doc={createElement:tag=>new Node(tag)};
 const root=m.fieldInfo(doc);const [button,tip]=root.children;
 assert.equal(button.type,'button');assert.equal(tip.hidden,true);assert.equal(button.attrs['aria-describedby'],tip.id);
 root.fire('mouseenter');assert.equal(tip.hidden,false);root.fire('mouseleave');assert.equal(tip.hidden,true);
 button.fire('focus');assert.equal(tip.hidden,false);button.fire('keydown',{key:'Escape',preventDefault(){}});assert.equal(tip.hidden,true);
 button.fire('click',{preventDefault(){}});assert.equal(tip.hidden,false);button.fire('click',{preventDefault(){}});assert.equal(tip.hidden,true);
 button.fire('focus');root.fire('focusout',{relatedTarget:null});assert.equal(tip.hidden,true);
 assert.equal(button.attrs['aria-expanded'],'false');
});
test('independent instances have unique accessible descriptions',async()=>{const m=await load();const doc={createElement:t=>new Node(t)};assert.notEqual(m.fieldInfo(doc).children[1].id,m.fieldInfo(doc).children[1].id);});
