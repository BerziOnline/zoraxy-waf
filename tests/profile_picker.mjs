import test from 'node:test';
import assert from 'node:assert/strict';
import {profileOrder,profileTag,renderProfilePicker,ORIGINS} from '../internal/admin/web/profile-picker.js';

// The active profile moves to the top, origins get small
// icons instead of "· Coraza", and no version number that reads like the app's.
const catalogue=[
 {id:'wordpress',name:'WordPress',version:1,origin:'crs'},
 {id:'immich',name:'Immich',version:3,origin:'plugin'},
 {id:'authentik',name:'authentik',version:2,origin:'plugin'},
 {id:'roundcube',name:'Roundcube',version:1,origin:'crs-community'},
 {id:'mattermost',name:'Mattermost',version:5,origin:'plugin'},
];
test('active first, then suggested, then the rest by name',()=>{
 const order=profileOrder(catalogue,[{id:'immich',version:2,update_available:true}],[{id:'mattermost'}]).map(x=>x.p.id);
 assert.deepEqual(order,['immich','mattermost','authentik','roundcube','wordpress']);
});
test('tags say active, update, modified, suggested; never a version',()=>{
 assert.equal(profileTag({active:true,state:{update_available:true}}),'Active · update available');
 assert.equal(profileTag({active:true,state:{modified:true,inactive:true}}),'Active · modified · inactive');
 assert.equal(profileTag({suggested:true}),'Suggested');
 assert.equal(profileTag({}),'');
});
function dom(){
 const nodes=[];const el=(tag,text='',cls='')=>{const n={tag,textContent:text,className:cls,children:[],attrs:{},dataset:{},append(...v){for(const c of v){if(typeof c==='string')this.textContent+=c;else{this.children.push(c);}}},replaceChildren(...v){this.children=[];this.textContent='';this.append(...v);},setAttribute(k,v){this.attrs[k]=v;},get text(){return [this.textContent,...this.children.map(c=>c.text)].join('');}};nodes.push(n);return n;};
 return {el,nodes};
}
test('summary shows the active profile; options carry origin icons and a legend; no version, no "Coraza"',()=>{
 const {el,nodes}=dom(),summary=el('summary'),options=el('div');let picked=null;
 renderProfilePicker({summary,options,catalogue,applied:[{id:'immich',name:'Immich',version:2,update_available:true}],suggested:[],el,onPick:id=>{picked=id;}});
 assert.match(summary.text,/Immich/);assert.match(summary.text,/Active · update available/);
 const rows=options.children.filter(n=>n.tag==='button');
 assert.equal(rows.length,catalogue.length);
 assert.equal(rows[0].dataset.profile,'immich');assert.equal(rows[0].attrs['aria-current'],'true');
 for(const r of rows)assert.ok(r.children.some(c=>c.className.includes('origin-icon')),'each option has an origin icon');
 assert.ok(!nodes.some(n=>/\bv\d|Coraza/.test(n.textContent)),'no version number and no "Coraza" label');
 const legend=options.children.find(n=>n.className==='profile-legend');
 assert.deepEqual(legend.children.filter(c=>c.tag==='span'&&!c.className.includes('origin-icon')).map(c=>c.text),[ORIGINS.plugin.short,ORIGINS.crs.short,ORIGINS['crs-community'].short]);
 rows[3].onclick();assert.equal(picked,rows[3].dataset.profile);
});
test('without a profile the summary says so',()=>{
 const {el}=dom(),summary=el('summary'),options=el('div');
 renderProfilePicker({summary,options,catalogue:catalogue.slice(0,2),applied:[],suggested:[{id:'wordpress'}],el,onPick(){}});
 assert.match(summary.text,/No profile/);
 assert.equal(options.children.filter(n=>n.tag==='button')[0].dataset.profile,'wordpress');
});
