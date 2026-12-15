import test from 'node:test';
import assert from 'node:assert/strict';
import {strictDraft,addressReview,addAddressPart} from '../internal/admin/web/large-request-decisions.js';
import {largeRequestPage} from '../internal/admin/web/large-request-page.js';

import {largeRecommendation} from '../internal/admin/web/large-request-page.js';
const r={path:'/files',upload_days:9,trusted:false};
test('only a verified source can suggest keeping app data partially checked',()=>{
 assert.equal(largeRecommendation({...r,profile_match:true},'structured',{})[0],'block');
 assert.deepEqual(largeRecommendation({...r,trusted:true},'structured',{}),['keep','from your network (confirmed)']);
 assert.deepEqual(largeRecommendation(r,'upload',{}),['keep','uploads on 9 days']);
 assert.deepEqual(largeRecommendation({...r,profile_match:true},'upload',{}),['keep','app profile matches']);
 assert.deepEqual(largeRecommendation({...r,previously_strict_upload:true},'upload',{}),['none','Already strict.']);
 assert.equal(largeRecommendation({...r,n:100,fields:250,trusted:true},'fields',{})[2],true);
});

// The server joins uploads of one endpoint with IDs in the path into one {id}
// address (Focalboard team/board): it can be kept like an
// exact upload address. App data and field counts with {id} stay too broad.
test('an upload address with {id} can be kept; app data with {id} cannot',()=>{
 const p={...r,path:'/plugins/focalboard/api/v2/teams/{id}/{id}/files'};
 assert.deepEqual(largeRecommendation(p,'upload',{}),['keep','uploads on 9 days']);
 assert.equal(largeRecommendation({...p,trusted:true},'structured',{})[0],'block');
 assert.equal(largeRecommendation({...p,path:'/a/*/b'},'upload',{})[0],'block');
});

// The Settings entry can tighten the legacy switch at the same time. The
// reset count in the impact response describes overrides on the saved state.
test('tightening the legacy switch still resets the host named in the preview',()=>{
 const defaults={upload_oversize:'reject',structured_oversize:'reject',field_overflow:'block_notify',url_field_overflow:'block'};
 const before={reject_oversize:false,hosts:{'files.example':{upload_oversize:'legacy',max_body_kb:48},'strict.example':{upload_oversize:'reject'}}};
 const after=strictDraft({...before,reject_oversize:true},defaults,before);
 assert.deepEqual(after.hosts['files.example'],{max_body_kb:48});assert.deepEqual(after.hosts['strict.example'],before.hosts['strict.example']);assert.equal(before.hosts['files.example'].upload_oversize,'legacy');
});

test('keeping an upload {id} address saves that pattern',async()=>{
 const nodes=[];const el=(tag,textContent='',cls='')=>{const n={tag,textContent,cls,children:[],dataset:{},append(...v){this.children.push(...v);},replaceChildren(...v){this.children=v;},setAttribute(){},removeAttribute(){},focus(){},classList:{toggle(){}},querySelectorAll(){return [];}};nodes.push(n);return n;};
 const page=el('section'),host='mm.example',r={host,method:'POST',path:'/plugins/focalboard/api/v2/teams/{id}/{id}/files',upload:true,upload_days:2,count:3};
 let saved=null;
 largeRequestPage({page,el,button:(t,fn)=>{const b=el('button',t);b.fn=fn;return b;},data:{addresses:[r],looser_hosts:[]},before:{max_body_kb:64,hosts:{}},next:{hosts:{},mode:'block',path_budgets:[]},addressReview,addAddressPart,commit:async c=>{saved=c;},cancel(){}});
 await nodes.find(n=>n.tag==='button'&&n.textContent.startsWith('Block oversized')).fn();
 assert.deepEqual(saved.path_budgets.map(p=>[p.path,p.upload_oversize]),[[r.path,'prefix']]);
});
