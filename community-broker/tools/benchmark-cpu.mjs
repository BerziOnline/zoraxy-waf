// Foreground, isolated workerd benchmark. CPU comes from /proc, NOT Date.now
// (workerd freezes clocks between I/O). Report quantization and amortization.
import {Miniflare} from 'miniflare';
import {build} from 'esbuild';
import {readFileSync,readdirSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {generateKeyPairSync,sign} from 'node:crypto';
import assert from 'node:assert/strict';
const built=await build({entryPoints:['test/cpu-entry.mjs'],bundle:true,format:'esm',platform:'browser',write:false});
const mf=new Miniflare({modules:true,script:built.outputFiles[0].text,compatibilityDate:'2026-07-30',outboundService:()=>new Response(null,{status:500})});
function childCPU(){
 const rows=[];
 for(const pid of readdirSync('/proc').filter(x=>/^\d+$/.test(x))){try{const s=readFileSync('/proc/'+pid+'/stat','utf8');const end=s.lastIndexOf(')');const a=s.slice(end+2).split(' ');rows.push({pid:Number(pid),ppid:Number(a[1]),name:s.slice(s.indexOf('(')+1,end),ticks:Number(a[11])+Number(a[12])});}catch{}}
 const descendants=new Set([process.pid]);let grew=true;
 while(grew){grew=false;for(const r of rows)if(descendants.has(r.ppid)&&!descendants.has(r.pid)){descendants.add(r.pid);grew=true;}}
 const workerd=rows.filter(r=>descendants.has(r.pid)&&r.name==='workerd');assert.equal(workerd.length,1,'exact workerd child');return workerd[0];
}
try{
 assert.equal((await mf.dispatchFetch('https://benchmark.invalid/ready')).status,200);
 const keys=generateKeyPairSync('ed25519'),payload='x'.repeat(256*1024);
 const key=keys.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
 const signature=sign(null,Buffer.from('waf-profile-catalogue/v1\n'+payload),keys.privateKey).toString('base64');
 const before=childCPU(),ticksPerSecond=Number(execFileSync('getconf',['CLK_TCK'],{encoding:'utf8'}));
 const r=await mf.dispatchFetch('https://benchmark.invalid/run',{method:'POST',body:JSON.stringify({payload,key,signature,iterations:1000})});
 assert.equal(await r.text(),'verified');const after=childCPU();assert.equal(after.pid,before.pid);
 const totalCPUms=(after.ticks-before.ticks)*1000/ticksPerSecond;
 const result={runtime:'workerd',payload_bytes:Buffer.byteLength(payload),iterations:1000,total_process_cpu_ms:totalCPUms,amortized_cpu_ms:totalCPUms/1000,tick_ms:1000/ticksPerSecond,includes:'key import, Ed25519 verification, text encoding, loop and request overhead',limitation:'Amortized isolated local process CPU, not per-request provider p99 or front-door measurement'};
 console.log(JSON.stringify(result));assert.ok(result.amortized_cpu_ms<10,'signature CPU below 10 ms');
}finally{await mf.dispose();}
