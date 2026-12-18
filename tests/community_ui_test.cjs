const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const crypto=require('node:crypto');
const vm=require('node:vm');
test('body-form scope summary follows the selected rules only',()=>{
 const app=fs.readFileSync('internal/admin/web/app.js','utf8');
 const start=app.indexOf('function renderExceptionScope()');
 const end=app.indexOf("$('exception-form').addEventListener('input', renderExceptionScope)",start);
 assert.ok(start>=0&&end>start);
 const out={textContent:''};let chosen=['1'];
 const context={Date,Set,Map,Number,isNaN,
  $:id=>id==='exception-scope'?out:id==='exception-never'?{checked:true}:id==='exception-rule-list'?{querySelectorAll:()=>chosen.map(value=>({value}))}:{},
  val:id=>({'exception-method':'POST','exception-host':'app.example','exception-path':'/api/view'}[id]||''),
  config:{exceptions:[]},exceptionID:'',draftFinding:{},FIELD_LIMIT_RULES:[200004,200005],
  draftRules:[{id:920420,argument:''},{id:932370,argument:'json.title'}]};
 vm.runInNewContext(app.slice(start,end)+';renderExceptionScope();',context);
 assert.equal(out.textContent.toLowerCase().includes('any content-type label'),false);
 chosen=['0'];vm.runInNewContext(app.slice(start,end)+';renderExceptionScope();',context);
 assert.equal(out.textContent.toLowerCase().includes('any content-type label'),true);
});
const load=async()=>import('data:text/javascript;base64,'+Buffer.from(fs.readFileSync('internal/admin/web/community.js','utf8')).toString('base64'));
test('readable summary uses the sanitized proposal only',async()=>{
 const {proposalSummary}=await load();
 assert.deepEqual(proposalSummary({service:'mattermost',method:'POST',path:'/api/*/posts',argument:'json.message',rules:[942151],target_class:'sqli'}),{service:'mattermost',method:'POST',path:'/api/*/posts',field:'json.message',rules:'942151 · SQL injection'});
 assert.equal(proposalSummary({service:'mattermost',method:'POST',path:'/',rules:[932370],target_class:'command'}).rules,'932370 · Command injection');
 assert.equal(proposalSummary({service:'mattermost',method:'POST',path:'/',rules:[930120],target_class:'traversal'}).rules,'930120 · File access');
});
test('pretty printing changes no canonical bytes or fingerprint',async()=>{
 const {prettyProposal}=await load();const body='{"argument":"json.message","method":"POST","path":"/api/*/posts","rules":[942151]}';
 const fp=crypto.createHash('sha256').update('waf-profile-proposal/v2\n'+body).digest('hex');const preview={body,fingerprint:fp};
 const pretty=prettyProposal(preview.body);assert.ok(pretty.includes('\n  "method":'));
 assert.equal(JSON.stringify(JSON.parse(pretty)),body);assert.equal(preview.body,body);assert.equal(preview.fingerprint,fp);
});
test('path parts hide in place without leaking the hidden literal in labels',async()=>{
 const {pathParts}=await load();const parts=pathParts('/api/v4/*/posts',new Set([2]));
 assert.equal(parts[2].text,'* hidden');assert.equal(parts[2].label,'Hide part 2 of the path');assert.equal(parts[2].pressed,true);
 assert.equal(JSON.stringify(parts[2]).includes('v4'),false);assert.equal(parts[3].automatic,true);
 assert.equal(pathParts('/api/v4/*/posts',new Set())[2].text,'v4');
});
test('automatic labels and badges distinguish local, paused, tonight and sent',async()=>{
 const {shieldLabel,shieldBadge,communityDate}=await load();
 assert.equal(shieldLabel({display_state:'Stays local',reason:'app not recognised'}),'Local — app not recognised');
 assert.equal(shieldLabel({display_state:'Stays local',reason:'Already in the app profile'}),'Local — Already in the app profile');
 assert.equal(shieldBadge({display_state:'Shared tonight'}),'Queued for tonight');
 assert.equal(shieldLabel({display_state:'Shared tonight'}),'Queued for tonight');
 assert.equal(shieldBadge({display_state:'Paused'}),'Paused');
 assert.equal(shieldBadge({state:'sent'}),'Shared ✓');
 assert.match(shieldLabel({display_state:'Waiting',next:1794826380}),/^Waiting, retries /);
 assert.match(communityDate(1794826380),/^\d{1,2} Nov 2026, \d{2}:\d{2}$/);
});
test('overview remainder reads correctly for one later pattern',async()=>{
 const {overviewText}=await load();
 const text=overviewText([{display_state:'Shared tonight',schedule:'tonight (02:00–04:00)',next:100},{display_state:'Later night',schedule:'tomorrow night (02:00–04:00)',next:200}]);
 assert.equal(text,'Sharing exception patterns: on · 2 patterns queued. 1 pattern queued for tonight. 1 more to follow on later nights.');
});
test('Shield disclosure replaces the manual send/consent form',()=>{
 const html=fs.readFileSync('internal/admin/web/index.html','utf8');
 for(const old of ['community-media','community-consent','community-submit'])assert.equal(html.includes(old),false);
 assert.ok(html.includes('Share patterns'));assert.ok(html.includes('What is shared'));
});
test('sharing counts are exhaustive and receipt-first',async()=>{
 const {shieldCounts,shieldTone}=await load();
 assert.deepEqual(shieldCounts({}),{shared:0,tonight:0,local:0,updates:0});
 const entries=[{state:'sent',excluded:true},{state:'pending',display_state:'Shared tonight'},{state:'pending',display_state:'Later night'},{state:'pending',display_state:'Waiting'},{state:'local',display_state:'Stays local'},{excluded:true},{state:'failed',display_state:'Not sent'},{display_state:'Paused'}];
 assert.deepEqual(shieldCounts({entries}),{shared:1,tonight:3,local:4,updates:0});
 assert.equal(shieldTone({state:'failed',excluded:true}),'local');
 assert.equal(shieldTone({state:'failed'}),'attention');
 assert.equal(shieldTone({fingerprint:'receipt',last_sent:'receipt',excluded:true}),'shared');
});
test('Community updates count only pending host-profile pairs',async()=>{
 const {shieldCounts}=await load();
 const offer={id:'mattermost',version:14},authentik={id:'authentik',version:6};
 const s={offers:[offer,authentik],catalogue_ready:true};
 const host=(...profiles)=>({profiles});
 const current={'chat.example':host(offer),'login.example':host(authentik)};
 const older={...current,'chat.example':host({...offer,version:13})};
 const twoOlder={...older,'team.example':host({...offer,version:12})};
 assert.equal(shieldCounts(s,current).updates,0,'all hosts are current');
 assert.equal(shieldCounts(s,older).updates,1,'one host has an older version');
 assert.equal(shieldCounts(s,twoOlder).updates,2,'two hosts can apply the same offer');
 assert.equal(shieldCounts({...s,catalogue_ready:false},twoOlder).updates,0,'catalogue is not ready');
 assert.equal(shieldCounts(s,{'other.example':{}}).updates,0,'profiles for another host are not updates');
 assert.equal(shieldCounts(s,{'chat.example':host({...offer,version:15})}).updates,0,'newer versions are not updates');
 assert.equal(shieldCounts(s,{'/':older['chat.example'],'*.example':older['chat.example']}).updates,0,'only exact saved hosts can update');
 assert.equal(shieldCounts({profiles:s.offers,offers:[],catalogue_ready:true},twoOlder).updates,0,'only offered profiles can update');
});
test('one queued predicate includes retries and excludes receipts, failures and exclusions',async()=>{
 const {overviewText,shieldCounts}=await load();
 for(const display_state of ['Shared tonight','Later night','Waiting']){
  const entries=[{state:'pending',display_state,next:100},{state:'sent',display_state},{state:'failed',display_state},{state:'pending',failure:'error',display_state},{excluded:true,display_state},{fingerprint:'receipt',last_sent:'receipt',display_state}];
  assert.equal(shieldCounts({entries}).tonight,1);assert.match(overviewText(entries),/on · 1 pattern queued/);
 }
 const entries=['Shared tonight','Later night','Waiting'].map((display_state,i)=>({state:'pending',display_state,next:i+1,schedule:i?'a later night (02:00–04:00)':'tonight (02:00–04:00)'}));
 assert.equal(shieldCounts({entries}).tonight,3);assert.match(overviewText(entries),/on · 3 patterns queued\./);
});
test('upgrade keeps the tab contract and every disclosure fact reachable without inline styles',()=>{
 const html=fs.readFileSync('internal/admin/web/index.html','utf8');
 assert.match(html,/data-tab="community"><svg/);assert.match(html,/id="community-info"[^>]*aria-controls="community-privacy"/);
 assert.doesNotMatch(html,/\sstyle\s*=/i);
 for(const text of ['Default: on','IDs','Tokens','E-mail addresses','Numbers','Your own host names','Filtered field name','Rule numbers','Request bodies, field values','Cookies and query strings','Client IP addresses','Your host names',"Readable names in paths or fields aren't recognised","Before tonight: check the list, hide path parts or choose Don't share", 'at least 12 hours','Delays and retries','private GitHub repository','Cloudflare service','kept until reviewed','A person reviews every pattern','not rename it','closed and emptied','daily-changing code','IPv6 per /64','Request logging is off','Protection and available updates stay unchanged','POST /api/auth/validateToken','920180 (request without body)','profile version 2','id="community-example"','id="community-provider"','id="community-message" role="status"','/api/items/&lt;id&gt;/notes','/api/items/*/notes','Otherwise the pattern stays local','No request data, no client IPs'])assert.ok(html.includes(text),text);
});
