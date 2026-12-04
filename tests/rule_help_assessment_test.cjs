const assert=require('node:assert/strict');
(async()=>{
 const {assessFinding}=await import('../internal/admin/web/rule-help.js');
 const facts={930120:{family:'lfi'}};
 const base={recurring_login_path:true,count:5,with_login:5,local:0,client_count:1,rules:[{id:930120}],evidence:{first_seen:'2026-11-16T12:00:00Z',last_seen:'2026-11-18T12:00:00Z',samples:5,scored_samples:5,login_samples:5,local_samples:0,local_clients:0,clients:1,days:2,max_score:5,name_only:true,plain_names:true,multi_family:false,facts_available:true,families:['lfi']}};
 const two={...base,client_count:2,evidence:{...base.evidence,clients:2}};
 const cases=[['one internet client',base,'Check'],['one day',{...two,evidence:{...two.evidence,days:1}},'Check'],['two days two clients',two,'Likely app behaviour'],['outside multi-family',{...two,evidence:{...two.evidence,multi_family:true,outside_multi_family:true}},'Check'],['unsafe identifier',{...two,evidence:{...two.evidence,plain_names:false}},'Check'],['independent counters',{...two,with_login:3,local:2},'Check'],['all local two clients',{...base,with_login:0,local:5,evidence:{...base.evidence,local_samples:5,local_clients:2,clients:2}},'Likely app behaviour']];
 for(const [name,f,want]of cases){assert.equal(assessFinding(f,facts).label,want,name)}
 console.log('Assessment: '+cases.length+' passed');
})().catch(e=>{console.error(e);process.exitCode=1});
