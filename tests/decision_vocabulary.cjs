'use strict';
// Compare the text of literals, not property names, expressions inside templates,
// CSS classes, element IDs or API paths. Use Node's bundled JS tokenizer offline.
const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const legacy=/\b(?:findings?|protection gap|close the gap|possible false alarms|widen scope|not seen in stored events)\b|(?:Allow|Extend 1 year|Remove)…/i;
module.exports=legacy;
if(require.main===module){
 if(!process.execArgv.includes('--expose-internals')){const r=spawnSync(process.execPath,['--expose-internals',__filename],{stdio:'inherit'});process.exit(r.status??1);}
 const {tokenizer}=require('internal/deps/acorn/acorn/dist/acorn'),dir=path.join(__dirname,'../internal/admin/web'),bad=[];
 for(const name of fs.readdirSync(dir)){
  const check=(s,at)=>{if(legacy.test(s)||/^(Edit|Review)$/.test(s))bad.push(`${name}:${at}: ${s.trim()}`);};
  if(!/\.(js|html)$/.test(name))continue;
  const src=fs.readFileSync(path.join(dir,name),'utf8');
  if(name.endsWith('.html')){for(const m of src.matchAll(/>([^<>]+)<|(?:title|aria-label|placeholder)="([^"]+)"/g))check((m[1]||m[2]).trim(),src.slice(0,m.index).split('\n').length);continue;}
  for(const t of tokenizer(src,{ecmaVersion:'latest',sourceType:'module',locations:true})){
   if(!['string','template'].includes(t.type.label))continue;
   if(/^(?:api\/findings\/dismiss|findings|findings-all|findings-host-note|review-findings|finding-help|finding-stats|#learning \.findings-filter)$/.test(t.value))continue;
   check(t.value,t.loc.start.line);
  }
 }
 if(bad.length){console.error(bad.join('\n'));process.exitCode=1;}else console.log('No obsolete decision labels in UI literals');
}
