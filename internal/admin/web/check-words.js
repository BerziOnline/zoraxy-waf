// Names used in both the saved exceptions list and learning decisions.
const names={911:'Method',913:'Scanner',920:'Request format',921:'Request format attack',922:'Multipart data',930:'File inclusion',931:'Remote file inclusion',932:'Command injection',933:'PHP injection',934:'Server-side request',941:'Script injection',942:'SQL injection',943:'Session fixation',944:'Java attack'};
export const checkName=id=>names[Math.floor(id/1000)]||`Rule ${id}`;
export function fieldWords(argument){
 if(!argument)return 'the whole request';const parts=argument.split('.'),json=parts.length>1&&parts[0]==='json';if(json)parts.shift();
 const last=parts.pop();let text=last==='*'?'each matching field':`field “${last}”`;
 if(parts.length>=2&&parts.at(-1)==='*'){parts.pop();text+=` in every entry of the list “${parts.pop()}”`;}
 const context=[parts.length?'inside '+parts.map(p=>p==='*'?'each entry':p).join(' › '):'',json?'JSON data':''].filter(Boolean);return text+(context.length?' ('+context.join(', ')+')':'');
}
