const fs=require('node:fs'),assert=require('node:assert/strict');
(async()=>{
 const {assessFinding}=await import('../internal/admin/web/rule-help.js');
 const facts=process.env.RULE_FACTS_FILE?JSON.parse(fs.readFileSync(process.env.RULE_FACTS_FILE)):{930120:{family:'lfi'}};
 const examples=JSON.parse(fs.readFileSync('tests/app_findings.json')).findings;
 assert.equal(examples.length,16);
 const fixtures=[
 {host:'scanner.example',method:'GET',path:'/.env',count:8,with_login:0,local:0,rules:[{id:913100}],evidence:{samples:8,max_score:5,multi_family:false,locations:['URL']}},
 {host:'attack.example',method:'POST',path:'/search',count:1,with_login:0,local:0,rules:[{id:942100},{id:932235}],evidence:{samples:1,max_score:25,multi_family:true,locations:['field value']}},
 {host:'names.example',count:5,with_login:5,local:5,client_count:2,rules:[{id:930120}],evidence:{days:2,first_seen:'2026-11-16T12:00:00Z',last_seen:'2026-11-18T12:00:00Z',samples:5,scored_samples:5,local_samples:5,local_clients:2,clients:2,facts_available:true,families:['lfi'],max_score:5,multi_family:false,name_only:true,plain_names:true,locations:['field name']}},
 {host:'high.example',count:5,with_login:0,local:5,rules:[{id:942100}],evidence:{samples:5,max_score:30,multi_family:false,name_only:true,plain_names:true}},
 {host:'proxy.example',count:5,with_login:0,local:5,local_ignored:true,rules:[{id:930120}],evidence:{samples:5,max_score:5,name_only:true,plain_names:true}},
 {host:'mixed.example',count:5,with_login:4,local:4,rules:[{id:930120}],evidence:{samples:5,max_score:5,name_only:true,plain_names:true}}
 ];
 const expected=[...Array(16).fill('Check'),'Looks like an attack','Looks like an attack','Likely app behaviour','Check','Check','Check'];
 const rows=[...examples,...fixtures].map((f,i)=>{const result=assessFinding(f,facts);assert.equal(result.label,expected[i],f.host+' '+f.path);assert.ok(result.reasons.length>=2&&result.reasons.length<=4);return {...f,assessment:result}});
 console.log(JSON.stringify(rows,null,2));
})().catch(e=>{console.error(e);process.exitCode=1});
