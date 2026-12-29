import {fieldWords} from './check-words.js';
import {PROTOCOL_WORDS} from './learning-scope.js';

// What an exception covers, in parts and in words. No DOM here: the wizard, the
// sentence above "Save" and the tests use the same functions.

const anyPart='(any one part)';
export const pathParts=p=>p?.startsWith('/')?p.slice(1).split('/'):[];
export const joinPath=parts=>'/'+parts.join('/');
// "*" stands for one whole part; only a final "*" may follow text and then means "starts with".
export const validPath=p=>!!p&&p.startsWith('/')&&!/[?#\s]/.test(p)&&(p.endsWith('*')&&p.indexOf('*')===p.lastIndexOf('*')||pathParts(p).every(s=>!s.includes('*')||s==='*'));

export const pathProblem=p=>validPath(p)?'':!p.startsWith('/')?'The path must start with /.':/[?#\s]/.test(p)?'Enter the path only: no spaces, and nothing from ? or # on.':'Use * only for a whole part of the path; a final * means everything that starts with it.';

// The same parts as fieldscope.tokens (Go): a.b[c] → a · .b · [c]; [] when it is no plain list of names.
export function fieldParts(s){
 const first=/^[^.[\]]+/.exec(s||'');if(!first)return [];
 const out=[{sep:'',text:first[0]}],next=/\.([^.[\]]+)|\[([^.[\]]+)\]/y;let at=first[0].length;
 while(at<s.length){next.lastIndex=at;const m=next.exec(s);if(!m)return [];out.push({sep:m[1]===undefined?'[':'.',text:m[1]??m[2]});at=next.lastIndex;}
 return out;
}
export const joinField=parts=>parts.map(p=>p.sep==='['?`[${p.text}]`:p.sep+p.text).join('');
const plainName=/^[A-Za-z0-9_][A-Za-z0-9_-]*$/;
// The server accepts a "*" only next to plain names (a number is one list entry), and one name after the first part must stay.
export const canWiden=(parts,i)=>i>0&&!!parts[i]&&parts[i].text!=='*'&&parts.every((p,j)=>j===i||p.text==='*'||plainName.test(p.text)&&!/^\d+$/.test(p.text))&&parts.some((p,j)=>j>0&&j!==i&&p.text!=='*');

export function pathWords(p){
 if(!validPath(p))return '';
 const prefix=p.endsWith('*'),text=pathParts(prefix?p.slice(0,-1):p).map(s=>s==='*'?anyPart:s).join('/');
 return prefix?`Matches every address that starts with /${text}`:`Matches ${text.includes(anyPart)?'':'exactly '}/${text}`;
}
export const fieldSentence=a=>fieldWords(a).replace(/^each matching field/,'every field directly');
const upper=t=>t&&t[0].toUpperCase()+t.slice(1);

// What goes beyond the recorded request, one entry per widened part. null: it is another address or field.
export function widerPath(path,recorded){
 const a=pathParts(path),b=pathParts(recorded);if(!recorded||path===recorded)return [];
 if(path.endsWith('*')){const start=path.slice(0,-1);if(!start.includes('*'))return recorded.startsWith(start)?[`every address that starts with ${start}`]:null;}
 if(a.length!==b.length&&!(path.endsWith('/*')&&a.length<b.length))return null;
 const out=[];
 for(const [i,s] of a.entries()){
  if(s==='*'&&i===a.length-1)out.push(`everything below ${joinPath(a.slice(0,-1))}/`);
  else if(s==='*'){if(b[i]!=='*')out.push(`any name in place of “${b[i]}”`);}
  else if(s!==b[i])return null;
 }
 return out;
}
export function widerField(field,recorded){
 if(field===(recorded||''))return [];if(!field)return ['the whole request instead of one field'];if(!recorded)return [];
 const a=fieldParts(field),b=fieldParts(recorded);if(a.length!==b.length||a.some((p,i)=>p.sep!==b[i].sep||p.text!=='*'&&p.text!==b[i].text))return null;
 return a.flatMap((p,i)=>p.text!=='*'||b[i].text==='*'?[]:[i===a.length-1?`every field there instead of “${b[i].text}”`:`any name in place of “${b[i].text}”`]);
}

// Everything the new exception covers beyond where it came from; null when it is about something else.
export function beyond({host,exact,method,path,items},from){
 if(host!==from.host||method&&method!==from.method)return null;
 const p=widerPath(path,from.path);if(p===null)return null;
 const out=[...(exact?[]:['every host name of its route']),...(method===from.method?[]:[`any method instead of ${from.method}`]),...p];
 for(const i of items){
  const ways=from.checks.filter(c=>Number(c.rule_id)===Number(i.rule_id)).map(c=>widerField(i.argument||'',c.argument||'')).filter(Boolean);if(!ways.length)return null;
  out.push(...ways.sort((a,b)=>a.length-b.length)[0]);
 }
 return [...new Set(out)];
}

const key=e=>JSON.stringify([Number(e.rule_id),e.host,!!e.exact_host,e.method||'',e.path,e.argument||'',e.protocol||'']);
// Saved exceptions with the same scope; null unless every new one exists already.
export function duplicates(list,saved){
 const found=list.map(x=>saved.find(e=>e.id!==x.id&&!e.all_rules&&key(e)===key(x)));
 return list.length&&found.every(Boolean)?found:null;
}

export const isScoring=id=>id>=900000&&id<911000||id>=949000&&id<950000||id>=959000&&id<960000||id>=980000&&id<981000;
export const ruleName=msg=>{const text=String(msg||'').replace(/%\{[^}]*\}/g,'').trim(),i=text.indexOf(': ');return i>0&&/attack|injection/i.test(text.slice(0,i))?text.slice(i+2):text;};

// Above Save: exactly what stops being checked, where, and until when. Lines: the effect, what is wider than recorded, the limits of it.
// items: [{rule_id, argument, protocol}] · name(id) → rule name · limit: fields checked per source on this host.
export const scopeSentence=x=>scopeLines(x).join(' ');
export function scopeLines({items,host,exact,reach,method,path,expires,never,keeps,name=()=>'',limit=0,wider=[],dateText}){
 if(!items.length)return [];
 const where=`${method||'any method'} ${host||'(host)'}${path||''}`,day=never||!expires?'':dateText(expires);
 const until=never?', with no review date':!day?'':keeps?`, to be reviewed by ${day}`:` until ${day}`;
 const later=never||!day?'':keeps?'Past that date the exception keeps applying and is marked for review.':'After that date the rule checks again.';
 const ids=items.map(i=>Number(i.rule_id));
 // The field limit is not a check of a value: say what passes instead.
 if(ids.every(i=>i===200004||i===200005))return [`Saving disables field-overflow rejection ${ids.includes(200004)?'in the URL or body':'in the body'} on ${where}${until}. It does not raise the inspection budget (${limit} fields per source); other rules and body limits still apply.${never||!day?'':keeps?` ${later}`:' After that date the selected field-overflow policy applies again.'}`,reachText(exact,host,reach)];
 if(ids.some(isScoring))return [`Saving removes ${ids.length===1?'rule':'rules'} ${ids.join(', ')} on ${where}${until}. ${ids.length===1?'It evaluates':'Some of them evaluate'} what other rules found, so attacks may no longer be blocked at this address. The effect cannot be checked here.`,`${later} ${reachText(exact,host,reach)}`.trim()];
 const rule=id=>`rule ${id}${name(id)?` (${name(id)})`:''}`,field=a=>a?`${fieldSentence(a)} (${a})`:'the whole request';
 const safe=items.filter(i=>i.protocol),off=items.filter(i=>!i.protocol),text=[];
 if(off.length===1&&!safe.length)text.push(`Saving stops ${rule(off[0].rule_id)} from checking ${field(off[0].argument)} on ${where}${until}.`);
 else if(off.length){
  const groups=new Map();for(const i of off){const k=i.argument||'';groups.set(k,[...(groups.get(k)||[]),i.rule_id]);}
  text.push(`Saving stops ${off.length===1?'one check':`${off.length} checks`} on ${where}${until}.`,...[...groups].map(([a,list])=>`${upper(field(a))}: rule${list.length===1?'':'s'} ${list.join(', ')}.`));
 }
 for(const i of safe)text.push(`${text.length?'R':'Saving changes r'}${rule(i.rule_id).slice(1)}${text.length?'':` on ${where}${until}`}: ${PROTOCOL_WORDS[i.protocol]}.`);
 return [text.join(' '),...(wider.length?[`Wider than the recorded request: ${wider.join('; ')}.`]:[]),`${later} ${reachText(exact,host,reach)} All other rules keep checking.`.trim()];
}
const reachText=(exact,host,reach)=>exact?`Applies only to the host name ${host||'(host)'}.`:reach===host?`Applies to every host name of the route ${host}.`:`Applies to ${host||'(host)'} and, if that is a Zoraxy route, to all of its host names.`;
