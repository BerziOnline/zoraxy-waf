// Standalone foreground harness; the operations suite calls the same cases.
module.exports=async(run)=>{
 const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright'),{spawn}=require('node:child_process'),fs=require('node:fs'),assert=require('node:assert/strict');
 const out=process.argv[2]||'build-dev/budget-browser';fs.mkdirSync(out,{recursive:true});
 const fixture=spawn('python3',['tests/ui_fixture.py'],{env:{...process.env,WAF_OPS_FIXTURE:'1'},stdio:['ignore','pipe','inherit']});
 let browser;const results=[],texts={},errors=[];
 try {
  await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('fixture timeout')),15000);fixture.stdout.on('data',d=>{if(String(d).includes('UI fixture ready')){clearTimeout(timer);resolve()}});fixture.once('exit',c=>reject(Error('fixture exited '+c)))});
  browser=await chromium.launch({headless:true,chromiumSandbox:false});const page=await browser.newPage();page.setDefaultTimeout(15000);page.on('pageerror',e=>errors.push(e.message));
  const base='http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/';await page.goto(base);await page.locator('#notice').waitFor({state:'hidden'});
  const shot=async name=>{for(const width of [390,1280]){await page.setViewportSize({width,height:900});await page.screenshot({path:`${out}/${name}-${width}.png`,fullPage:true});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'horizontal overflow')}};
  const test=async(name,fn)=>{try{await fn();results.push({name,pass:true})}catch(e){results.push({name,pass:false,error:e.message})}};
  await run({page,base,test,shot,texts});assert.equal(errors.length,0);assert.ok(results.every(r=>r.pass),JSON.stringify(results));
 } catch(e){console.error(e);process.exitCode=1}
 finally {if(browser)await browser.close();fixture.kill('SIGTERM');await new Promise(r=>fixture.exitCode!==null?r():fixture.once('exit',r));const result={results,texts,page_errors:errors};fs.writeFileSync(`${out}/results.json`,JSON.stringify(result,null,2));console.log(JSON.stringify(result));}
};
