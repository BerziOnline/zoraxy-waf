const assert=require('node:assert/strict');
const el=(tag,text='',cls='')=>({tag,text,cls,children:[],dataset:{},append(...v){this.children.push(...v)},addEventListener(){}});
const nodes=n=>typeof n==='string'?[]:[n,...n.children.flatMap(nodes)];
const text=n=>typeof n==='string'?n:[n.text,...n.children.map(text)].join(' ');
(async()=>{
 const {findingHelp}=await import('../internal/admin/web/rule-help.js');
 const opt={el,openOutside(){}};
 const unknown=findingHelp({rules:[{id:942100}]},{},opt);assert.ok(!text(unknown).includes('0 times seen'),'unknown must not claim zero observations');
 const empty=findingHelp({count:2,with_login:2,rules:[{id:942100}]},{},opt);assert.ok(!text(empty).includes('Anomaly score:')&&!text(empty).includes('Attack families in'),'no stored events means no guessed score or families');
 const crs={id:942100,msg:'SQL injection',version:'OWASP_CRS/4.25.0',file:'REQUEST-942-APPLICATION-ATTACK-SQLI.conf',line:12,source_line:46,capec:66,has_tests:true};
 const known=findingHelp({count:2,with_login:2,rules:[{id:942100}]},{942100:crs},opt);
 const links=nodes(known).filter(n=>n.tag==='a');assert.equal(links.length,4);assert.ok(links.some(n=>n.href.includes('/v'+crs.version.split('/')[1]+'/rules/')&&n.href.endsWith('#L46')));
 for(const a of links){assert.ok(['github.com','coreruleset.org','capec.mitre.org'].includes(new URL(a.href).hostname))}
 const parser=findingHelp({rules:[{id:200002}]},{200002:{id:200002,version:'Coraza / plugin',file:'plugin inspection directives',line:18,msg:'Failed to parse request body.'}},opt);assert.equal(nodes(parser).filter(n=>n.tag==='a'&&n.href.includes('github.com')).length,0);
 console.log('Rule help rendering: unknown counts, missing events, version links, hosts and parser links passed');
})().catch(e=>{console.error(e);process.exitCode=1});
