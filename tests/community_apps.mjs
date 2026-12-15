import test from 'node:test';
import assert from 'node:assert/strict';
import {appStatus} from '../internal/admin/web/community.js';

// Answers "do my apps share, why not, and how would I switch it on?"
// One line per host: the app and what its own exceptions do, no prose.
const config={
 hosts:{
  'immich.example':{profiles:[{id:'immich',version:3}]},
  'mm.example':{profiles:[{id:'mattermost',version:5}]},
  'dash.example':{mode:'block'},
  'plain.example':{mode:'block'},
  'two.example':{profiles:[{id:'immich',version:3},{id:'mattermost',version:5}]},
 },
 exceptions:[
  {id:'p1',host:'mm.example',source:'profile:mattermost@5'},
  {id:'m1',host:'mm.example'},{id:'m2',host:'mm.example'},{id:'m3',host:'mm.example'},
  {id:'d1',host:'dash.example'},{id:'d2',host:'dash.example'},
  {id:'t1',host:'two.example'},
 ],
};
const entries=[
 {exception_id:'m1',state:'sent',display_state:'Sent'},
 {exception_id:'m2',display_state:'Shared tonight'},
 {exception_id:'m3',excluded:true,display_state:'Stays local'},
 {exception_id:'d1',display_state:'Stays local',reason:'App not recognised'},
 {exception_id:'d2',display_state:'Stays local',reason:'App not recognised'},
 {exception_id:'t1',display_state:'Stays local',reason:'Choose which app this pattern belongs to (optional)'},
];
const name=id=>({immich:'Immich',mattermost:'Mattermost'})[id]||id;
test('one row per host with an app profile or own exceptions, sorted, with a short status',()=>{
 assert.deepEqual(appStatus(config,entries,name),[
  {host:'dash.example',app:'No app profile',tone:'local',text:'2 stay local · choose an app profile'},
  {host:'immich.example',app:'Immich',tone:'none',text:'Ready to share · no own exceptions yet'},
  {host:'mm.example',app:'Mattermost',tone:'shared',text:'1 shared · 1 queued · 1 stays local'},
  {host:'two.example',app:'Immich, Mattermost',tone:'local',text:'1 stays local · choose the app'},
 ]);
});
test('profile exceptions never count as own patterns; hosts without a profile and without own exceptions are left out',()=>{
 const rows=appStatus({hosts:{'mm.example':{profiles:[{id:'mattermost',version:5}]},'plain.example':{}},exceptions:[{id:'p1',host:'mm.example',source:'profile:mattermost@5'}]},[],name);
 assert.deepEqual(rows,[{host:'mm.example',app:'Mattermost',tone:'none',text:'Ready to share · no own exceptions yet'}]);
});
