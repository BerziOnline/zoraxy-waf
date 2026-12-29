const assert=require('node:assert/strict');
(async()=>{
 const {assessFinding,findingHelp,exceptionActionLabel}=await import('../internal/admin/web/rule-help.js');
 assert.equal(exceptionActionLabel([{id:931120,argument:'json.message'}]),'Allow this field ›');
 const facts={931120:{family:'rfi'}};
 const base={host:'chat.example',method:'POST',path:'/api/v4/posts',count:2,rules:[{id:931120,argument:'json.message'}],evidence:{samples:2,scored_samples:2,max_score:5,facts_available:true,families:['rfi'],locations:['field value · json.message']}};
 const sentence='The flagged value was a sentence (it contained spaces), not a bare link. Remote file inclusion needs a bare link to a file.';
 const bare='At least one flagged value was a bare link without spaces.';
 const old=assessFinding(base,facts);
 let count=0;
 for(const [name,value,label,primary,line] of [
  ['all sentences',true,'Likely app behaviour','exception',sentence],
  ['any bare link',false,old.label,old.primary,bare],
  ['legacy unknown',undefined,old.label,old.primary,''],
 ]){
  const f=structuredClone(base); if(value!==undefined)f.evidence.rfi_value_spaces=value;
  const result=assessFinding(f,facts);assert.equal(result.label,label,name);assert.equal(result.primary,primary,name);
  if(line)assert.ok(result.reasons.includes(line),name);else assert.deepEqual(result,old);
  assert.ok(!result.reasons.includes(line===bare?sentence:bare),name);
  const el=(tag,text='',cls='')=>({tag,text,cls,children:[],dataset:{},append(...v){this.children.push(...v)},addEventListener(){}});
  const text=n=>[n.text,...n.children.map(text)].join(' ');
  const box=findingHelp(f,facts,{el,openOutside(){},decisionActions:el('button','Allow this field')});
  if(value===true){assert.ok(text(box).includes(sentence));assert.ok(text(box).includes('rule 931120 stops checking json.message on POST /api/v4/posts for chat.example'));}
  count++;
 }
 // No empty evidence, non-boolean, field-less or other-rule exception upgrade.
 for(const change of [f=>f.evidence.samples=0,f=>f.evidence.rfi_value_spaces='true',f=>f.rules[0].argument='',f=>f.rules.push({id:942100,argument:'json.message'}),f=>f.evidence.multi_family=true]){
  const f=structuredClone(base);f.evidence.rfi_value_spaces=true;change(f);assert.notEqual(assessFinding(f,facts).primary,'exception');count++;
 }
 const repeated=structuredClone(base);repeated.evidence.rfi_value_spaces=true;repeated.evidence.max_score=10;
 assert.equal(assessFinding(repeated,facts).label,'Likely app behaviour');count++;
 console.log(`RFI decision aid: ${count} cases passed`);
})().catch(e=>{console.error(e);process.exitCode=1});
