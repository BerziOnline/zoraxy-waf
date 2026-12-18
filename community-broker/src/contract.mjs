import policy from '../../community/privacy.json' with { type: 'json' };
export { policy };
const encoder = new TextEncoder();
// Go's encoder always escapes U+2028 and U+2029; the canonical bytes do too, so
// plugin, tool and community service write and expect the same bytes.
const separators=s=>s.replace(/\u2028/g,'\\u2028').replace(/\u2029/g,'\\u2029');
export function canonical(value) {
 if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
 if(value!==null&&typeof value==='object')return '{'+Object.keys(value).sort().map(k=>separators(JSON.stringify(k))+':'+canonical(value[k])).join(',')+'}';
 const out=JSON.stringify(value);
 return typeof out==='string'?separators(out):out;
}
export function exactKeys(obj,keys) {
 if(!obj||typeof obj!=='object'||Array.isArray(obj)||Object.keys(obj).sort().join(',')!==[...keys].sort().join(','))throw Error('schema');
}
const patterns=policy.patterns.map(x=>new RegExp(x));
export function privateComponent(s) {
 if(encoder.encode(s).length>policy.max_segment||patterns.some(rx=>rx.test(s)))return true;
 if(new RegExp(policy.short_hex_pattern).test(s)&&/[0-9]/.test(s)&&/[a-fA-F]/.test(s))return true;
 if(s.length>=policy.token_min_length&&new RegExp(policy.token_pattern).test(s)&&(/=/.test(s)||/[a-z]/.test(s)&&/[A-Z]/.test(s)))return true;
 return encoder.encode(s).length>=policy.entropy_min_length&&new Set(s).size>=policy.entropy_min_distinct;
}
const unsafe='This exception is not safe to publish; it must stay local.';
export function normalizeField(s) {
 const error=()=>{throw Error('This field name contains private data without a sufficiently narrow field scope.');};
 if(s==='')return '';
 if(typeof s!=='string'||encoder.encode(s).length>256)error();
 const literal=/^[A-Za-z0-9_][A-Za-z0-9_-]*$/;
 let i=s.search(/[.\[\]]/);if(i<0)i=s.length;
 const root=s.slice(0,i);if(!literal.test(root)||privateComponent(root))error();
 let out=root,anchor=false,wild=false;
 while(i<s.length) {
  const sep=s[i++],start=i;
  while(i<s.length&&!'.[]'.includes(s[i]))i++;
  if(i===start)error();
  let p=s.slice(start,i);
  if(sep==='['){if(s[i]!==']')error();i++;}else if(sep!=='.')error();
  if(p==='*'||privateComponent(p)){p='*';wild=true;}else{if(!literal.test(p))error();anchor=true;}
  out+=sep+p+(sep==='['?']':'');
 }
 if(wild&&!anchor)error();
 return out;
}
function safeVariant(p) {
 return p.argument===''&&!p.path.endsWith('*')&&p.target_class==='protocol'&&p.rules?.length===1&&
  (p.protocol==='empty-body'&&p.rules[0]===920180&&!p.media_type||p.protocol==='body-form'&&p.rules[0]===920420&&!p.media_type);
}
export function sanitize(p) {
 const keys=['schema','service','profile_version','kind','rules','target_class','argument','method','path'];
 for(const k of ['protocol'])if(Object.hasOwn(p,k)){if(typeof p[k]!=='string'||!p[k])throw Error(unsafe);keys.push(k);}
 if(Object.hasOwn(p,'media_type'))throw Error(unsafe);
 exactKeys(p,keys);
 if(typeof p.service!=='string'||!/^[a-z0-9][a-z0-9-]{1,39}$/.test(p.service)||privateComponent(p.service))throw Error('Use a public service ID, not a domain, address or token.');
 if(typeof p.path!=='string'||typeof p.argument!=='string'||typeof p.method!=='string')throw Error(unsafe);
 if(/[?#]/.test(p.path))throw Error('Remove the query string or fragment before sharing this path.');
 if(encoder.encode(p.path).length>8192)throw Error(unsafe);
 p={...p,argument:normalizeField(p.argument)};
 p={...p,path:p.path.split('/').map(s=>s!=='*'&&privateComponent(s)?'*':s).join('/')};
 const rules=Object.hasOwn(policy.classes,p.target_class)&&policy.classes[p.target_class];
 if(p.schema!==policy.proposal_schema||p.kind!=='exception'||!Number.isSafeInteger(p.profile_version)||p.profile_version<0||p.profile_version>=policy.max_version||
    !rules||!Array.isArray(p.rules)||p.rules.length<1||p.rules.length>policy.max_rules||p.rules.some((r,i)=>!rules.includes(r)||(i>0&&r<=p.rules[i-1]))||
    !/^[A-Z][A-Z-]{2,15}$/.test(p.method)||['TRACE','CONNECT'].includes(p.method)||!p.path.startsWith('/')||encoder.encode(p.path).length>1024||/[ ?#\r\n\t]/.test(p.path)||
    !p.path.split('/').some(s=>s!==''&&s!=='*')||p.path.split('/').some(s=>s.includes('*')&&s!=='*')||
    ((p.protocol||p.media_type)?!safeVariant(p):p.argument===''?(p.target_class!=='protocol'||!['GET','HEAD'].includes(p.method)||p.path.includes('*')):p.argument!==normalizeField(p.argument)))throw Error(unsafe);
 if(encoder.encode(canonical(p)).length>policy.max_proposal_bytes)throw Error(unsafe);
 return p;
}
export function parseProposal(wire) {
 if(typeof wire!=='string'||encoder.encode(wire).length>policy.max_proposal_bytes)throw Error('size');
 const p=sanitize(JSON.parse(wire));if(canonical(p)!==wire)throw Error('canonical');return p;
}
export async function hash(domain,text) {
 const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(domain+text)));
 return [...bytes].map(x=>x.toString(16).padStart(2,'0')).join('');
}
export function fingerprint(p){return hash('waf-profile-proposal/v2\n',canonical(p));}
export function changeFor(p){return {schema:'waf-profile-change/v1',service:p.service,base_version:p.profile_version,next_version:p.profile_version+1,add_exception:{...(p.protocol?{protocol:p.protocol}:{}),rules:p.rules,method:p.method,path:p.path,argument:p.argument,target_class:p.target_class,reason:'This narrowly scoped exception requires explicit administrator review.'}};}
export function diffHash(diff){return hash('waf-profile-change/v1\n',canonical(diff));}
