const assert=require('node:assert/strict');
(async()=>{
 const {resolveFinding,selfTestAction,assessFinding}=await import('../internal/admin/web/rule-help.js');
 const f={key:'new-key',method:'POST',path:'/posts/*',exception_path:'/posts/*',count:6,rules:[{id:932370,argument:'json.0.title'}],exception_arguments:['json.*.title'],evidence:{samples:6}};
 const hosts=[{host:'app.example',findings:[f]}],ex={host:'app.example',method:'POST',path:'/posts/*',rule_id:932370,argument:'json.*.title'};
 assert.equal(resolveFinding(hosts,ex,{host:ex.host,key:'old-key'}),f);assert.equal(resolveFinding(hosts,ex,null),f);
 for(const bad of [{...ex,host:'other.example'},{...ex,method:'GET'},{...ex,path:'/other'},{...ex,rule_id:941100},{...ex,argument:'password'}])assert.equal(resolveFinding(hosts,bad,null),undefined);
 const c={name:'case-sqli',detected:true,action:'allow',reason:'waf-942100'};
 for(const mode of ['block','off','unknown'])assert.ok(!selfTestAction(c,mode).includes('report only'));
 assert.match(selfTestAction(c,'learn'),/blocks after learning/);assert.match(selfTestAction(c,'report'),/report only/);
 const incomplete=assessFinding({...f,count:9},{});assert.ok(incomplete.reasons.includes('Evidence incomplete: 6 of 9 occurrences still stored'));
 console.log('Finding identity (7 cases), self-test modes (5), incomplete evidence (1): passed');
})().catch(e=>{console.error(e);process.exitCode=1});
