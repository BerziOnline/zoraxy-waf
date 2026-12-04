const assert=require('node:assert/strict');
(async()=>{
 const {findingHelp}=await import('../internal/admin/web/rule-help.js');
 const el=(tag,text='',cls='')=>({tag,text,cls,children:[],dataset:{},append(...xs){this.children.push(...xs)},addEventListener(){}});
 const text=n=>[n.text,...n.children.map(text)].join(' ');
 const f={host:'generic.home.example',method:'GET',path:'/unrelated',rules:[{id:942100,argument:'state'}]};
 const actual=text(findingHelp(f,{}, {el,openOutside(){}}));
 assert.doesNotMatch(actual,/random OAuth/,'expanded rule text must also stay neutral without a matching applied profile');
 console.log('PASS expanded rule explanation neutral without app context');
})().catch(e=>{console.error(e);process.exitCode=1});
