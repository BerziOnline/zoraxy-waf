import assert from 'node:assert/strict';
import test from 'node:test';
import {addAddressPart,addressReview,addressChoices} from '../internal/admin/web/large-request-decisions.js';
import {coversAddress,defaultExpiry,pathError} from '../internal/admin/web/limit-policy.js';
import {inventory} from '../internal/admin/web/exception-inventory.js';
import {allowRequest} from '../internal/admin/web/allow-request.js';

const now=new Date('2026-06-15T12:00:00Z'),host='studio.example',method='POST',wide='/photo/albums/{any}/upload';
const row=(path,extra={})=>({id:'row '+path,host,method,path,upload_oversize:'prefix',created_at:'2026-06-10T00:00:00Z',expires_at:'2027-06-10T00:00:00.000Z',...extra});

test('any name covers one whole segment, as on the server',()=>{
 for(const [path,want] of Object.entries({'/photo/albums/summer/upload':true,'/photo/albums/{id}/upload':true,'/photo/albums/123/upload':true,'/photo/albums/upload':false,'/photo/albums//upload':false,'/photo/albums/a/b/upload':false,'/photo/albums/../upload':false,'/photo/albums/%2E%2e/upload':false,'/photo/albums/a%2Fb/upload':false,'/photo/albums/a%5cb/upload':false}))assert.equal(coversAddress(wide,path),want,path);
 assert.equal(coversAddress('/photo/albums/{id}/upload','/photo/albums/summer/upload'),false);
});
test('the choices name each place once and keep other IDs general',()=>{
 assert.deepEqual(addressChoices('/photo/albums/winter-trip/upload').map(c=>[c.path,c.name]),[['/photo/albums/winter-trip/upload',''],['/photo/{any}/winter-trip/upload','albums'],[wide,'winter-trip'],['/photo/albums/winter-trip/{any}','upload']]);
 assert.deepEqual(addressChoices('/teams/123/files').map(c=>c.path),['/teams/123/files','/teams/{id}/files','/teams/{id}/{any}']);
 assert.deepEqual(addressChoices('/upload').map(c=>c.path),['/upload']);
});
test('one wide setting replaces the single upload addresses it covers',()=>{
 const other=[row('/photo/albums/a/stop'),row('/photo/albums/a/upload',{id:'put',method:'PUT'}),row('/photo/albums/a/upload',{id:'else',host:'other.example'})];
 const c={path_budgets:[row('/photo/albums/summer/upload'),row('/photo/albums/{id}/upload'),row('/photo/albums/old/upload',{expires_at:'2026-06-01T00:00:00Z'}),...structuredClone(other)]};
 assert.equal(addressReview(c,{host,method,path:wide},now).replaces,3);
 assert.equal(addAddressPart(c,{host,method,path:wide},'upload',0,now),3);
 assert.deepEqual(c.path_budgets.slice(0,3),other);assert.equal(c.path_budgets.length,4);
 assert.equal(c.path_budgets[3].path,wide);assert.equal(c.path_budgets[3].expires_at,defaultExpiry(now));
});
test('addresses with other settings stay as they are: the server lets the wide uploads through there too',()=>{
 const list=[row('/photo/albums/table/upload',{upload_oversize:undefined,url_max_fields:2000,body_max_fields:2000,expires_at:undefined}),row('/photo/albums/billing/upload',{upload_oversize:'reject',expires_at:undefined}),row('/photo/albums/forever/upload',{expires_at:undefined,no_expiry:true}),row('/photo/albums/long/upload',{expires_at:'2030-01-01T00:00:00Z'}),row('/photo/albums/mixed/upload',{body_max_fields:2000,url_max_fields:2000})];
 const c={path_budgets:structuredClone(list)};
 assert.equal(addAddressPart(c,{host,method,path:wide},'upload',0,now),0);
 assert.deepEqual(c.path_budgets.slice(0,5),structuredClone(list));assert.equal(c.path_budgets.length,6);
});
test('an exact setting below a wide one says nothing about its uploads',()=>{
 const c={max_fields:1000,path_budgets:[row(wide)]};
 assert.equal(addressReview(c,{host,method,path:'/photo/albums/summer/upload',kind:'upload'},now).blocked,true);
 assert.equal(addressReview({path_budgets:[row(wide,{no_expiry:true,expires_at:'2026-01-01T00:00:00Z'})]},{host,method,path:'/photo/albums/summer/upload',kind:'upload'},now).blocked,true);
 addAddressPart(c,{host,method,path:'/photo/albums/summer/upload',kind:'fields'},'fields',2000,now);
 assert.equal(c.path_budgets[1].body_max_fields,2000);assert.equal('upload_oversize' in c.path_budgets[1],false);
});
test('the preview counts what saving replaces, also when the wide setting exists with a shorter date',()=>{
 const c={path_budgets:[row(wide,{expires_at:'2027-01-20T00:00:00Z'}),row('/photo/albums/short/upload',{expires_at:'2027-01-10T00:00:00Z'}),row('/photo/albums/late/upload',{expires_at:'2027-06-01T00:00:00Z'})]};
 assert.equal(addressReview(c,{host,method,path:wide},now).replaces,1);
 assert.equal(addAddressPart(c,{host,method,path:wide},'upload',0,now),1);
 assert.deepEqual(c.path_budgets.map(p=>p.path),[wide,'/photo/albums/late/upload']);
});
test('only one place, never the first, and only names the setting really covers',()=>{
 for(const path of ['/{any}','/{any}/run','/photo/{any}/{any}/upload','/photo/{any}/../upload'])assert.throws(()=>addAddressPart({path_budgets:[]},{host,method,path},'upload',0,now),/one place/,path);
 assert.deepEqual(addressChoices('/uploads/photo%2F2026').map(c=>c.path),['/uploads/photo%2F2026']);
 assert.equal(pathError('/photo/albums/{any}/upload'),pathError('/a b'));assert.equal(pathError('/photo/albums/{any}/upload',true),'');assert.notEqual(pathError('/photo/{any}/{any}/upload',true),'');
});
test('app data and field limits stay on exact addresses',()=>{for(const kind of ['structured','fields'])assert.throws(()=>addAddressPart({path_budgets:[]},{host,method,path:wide},kind,2000,now),/uploads only/);});
test('the exceptions list reads it in words and asks for a single review',()=>{
 const [r]=inventory({exceptions:[],hosts:{},path_budgets:[row(wide)]},{},now);
 assert.equal(r.text,'Large uploads (check the beginning) at POST /photo/albums/(any name)/upload.');assert.equal(r.risk,true);
});
test('the decision offers the wider address, previews and saves exactly that',async()=>{
 const nodes=[];
 const el=(tag,text='',cls='')=>{const children=[],classes=new Set(cls.split(' '));const n={tag,textContent:text,cls,children,isConnected:true,setAttribute(){},addEventListener(k,f){this[k]=f;},append(...i){children.push(...i);},replaceChildren(...i){children.splice(0,children.length,...i);},get childElementCount(){return children.length;},classList:{toggle(k,v){v?classes.add(k):classes.delete(k);},contains:k=>classes.has(k)}};nodes.push(n);return n;};
 const c={path_budgets:[row('/photo/albums/summer/upload'),row('/photo/albums/family/upload')]},address={host,method,path:'/photo/albums/winter-trip/upload',kind:'upload'},sent=[];let saved;
 await allowRequest({card:el('article'),technical:el('details'),ev:{...address,trusted:true,action:'blocked'},rows:[],address,review:{},choices:addressChoices(address.path),reviewAddress:a=>addressReview(c,a,now),el,button:(text,fn)=>{const b=el('button',text);b.onclick=fn;return b;},revision:1,api:async(p,o)=>{sent.push(JSON.parse(o.body));return {revision:1,since:now,would_pass:4,still_blocked:0};},commit:async(parts,a)=>{saved=a;}});
 const select=nodes.find(n=>n.tag==='select'),allow=nodes.find(n=>n.textContent.startsWith('Allow for 1 year')),suggestion=nodes.find(n=>n.cls==='decision-suggestion'),text=n=>[n.textContent,...(n.children||[]).map(text)].join(' '),effect=()=>nodes.filter(n=>n.cls==='decision-facts').map(text).join(' ');
 assert.equal(sent.at(-1).address.path,address.path);assert.equal(allow.classList.contains('primary'),true);
 select.value=wide;await select.change();
 assert.equal(sent.at(-1).address.path,wide);assert.match(effect(),/POST studio\.example\/photo\/albums\/\(any name\)\/upload/);assert.match(effect(),/Replaces 2 single addresses\./);
 assert.equal(allow.classList.contains('primary'),false);assert.match(text(suggestion),/every name in this place/);
 await allow.onclick();assert.equal(saved.path,wide);
 const outside=nodes.length;await allowRequest({card:el('article'),technical:el('details'),ev:{...address,trusted:false,scanner:true,action:'blocked'},rows:[],address,review:{},choices:addressChoices(address.path),reviewAddress:a=>addressReview(c,a,now),el,button:(text,fn)=>{const b=el('button',text);b.onclick=fn;return b;},revision:1,api:async()=>({revision:1,since:now,would_pass:4,still_blocked:0}),commit:async()=>{}});
 const second=nodes.slice(outside),pick=second.find(n=>n.tag==='select'),box=second.find(n=>n.tag==='input');box.checked=true;pick.value=wide;await pick.change();
 assert.match(text(second.find(n=>n.cls==='decision-suggestion')),/Keep blocking/);assert.equal(address.path,'/photo/albums/winter-trip/upload');
});
