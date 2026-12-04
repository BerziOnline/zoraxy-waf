const assert=require('node:assert/strict');
(async()=>{
 const {assessFinding,ruleExplanation}=await import('../internal/admin/web/rule-help.js');
 const {overviewText}=await import('../internal/admin/web/community.js');
 const facts={942100:{family:'sqli'},913100:{family:'scanner'}};
 const base={host:'app.home.example',method:'GET',path:'/authorize',count:2,local:2,with_login:0,rules:[{id:942100,argument:'state'}],evidence:{samples:2,scored_samples:2,max_score:5,facts_available:true,families:['sqli'],local_samples:2,local_clients:2,clients:2,days:2,first_seen:'2026-11-20T12:00:00Z',last_seen:'2026-11-21T12:00:00Z'}};
 const cases=[['private over 24h',base,'Likely app behaviour'],['forged local in a minute',{...base,evidence:{...base.evidence,days:1,last_seen:'2026-11-20T12:01:00Z'}},'Check'],['local ignored',{...base,local_ignored:true},'Check'],['two calendar days two minutes',{...base,evidence:{...base.evidence,first_seen:'2026-11-20T23:59:00Z',last_seen:'2026-11-21T00:01:00Z'}},'Check'],['different families',{...base,evidence:{...base.evidence,families:['sqli','rce']}},'Check'],['scanner',{...base,rules:[{id:913100}],evidence:{...base.evidence,families:['scanner']}},'Check']];
 let failures=0;for(const [name,f,label]of cases){try{assert.equal(assessFinding(f,facts).label,label);console.log('PASS',name)}catch(e){failures++;console.error('FAIL',name,e.message)}}
 const internet={...base,local:0,with_login:2,evidence:{...base.evidence,local_samples:0,login_samples:2,name_only:true,plain_names:true}};
 for(const [name,f,label]of [['missing ObservePath',internet,'Check'],['recurring ObservePath',{...internet,recurring_login_path:true},'Likely app behaviour'],['mixed',{...base,local:1,evidence:{...base.evidence,unknown_multi_family:true,app_samples:1,attack_samples:1}},'Check']]){try{const a=assessFinding(f,facts);assert.equal(a.label,label);if(name==='mixed'){assert.equal(a.primary,'');assert.ok(a.reasons.some(x=>x.includes('mixed: 1 like the app, 1 like an attack')))}console.log('PASS',name)}catch(e){failures++;console.error('FAIL',name,e.message)}}
 try{assert.ok(!ruleExplanation(base).includes('random OAuth'));console.log('PASS neutral context')}catch(e){failures++;console.error('FAIL neutral context')}
 try{assert.match(overviewText([{display_state:'Shared tonight',schedule:'tonight (02:00–04:00)',next:1}]),/Sharing exception patterns: on.*1 pattern queued for tonight/);console.log('PASS overview')}catch(e){failures++;console.error('FAIL overview',e.message)}
 const ignoredAttack=assessFinding({...base,local_ignored:true,evidence:{...base.evidence,max_score:15,app_samples:0,attack_samples:2}},facts);assert.equal(ignoredAttack.label,'Looks like an attack');assert.ok(!ignoredAttack.reasons.some(r=>r.startsWith('mixed:')));console.log('PASS ignored private sources do not supply app-like mixed signals');
 process.exitCode=failures?1:0;
})();
