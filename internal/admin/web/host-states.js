export const openCount=r=>(r?.findings||[]).filter(f=>f.status==='open').length;
export function hostState(r){
 if(r.disabled)return 'off';
 if(!r.protected)return 'uninspected';
 if(r.mode==='learn'&&['held','ready'].includes(r.learning?.state)&&openCount(r))return 'waiting';
 if(r.mode==='learn'&&r.learning?.state==='held')return 'restart';
 return ['block','learn','report','off'].includes(r.mode)?r.mode:'uninspected';
}
export function hostCounts(rows){
 const counts={block:0,waiting:0,restart:0,learn:0,report:0,off:0,uninspected:0,open:0,withOpen:0};
 for(const row of rows){counts[hostState(row)]++;const n=openCount(row);counts.open+=n;if(n)counts.withOpen++;}
 return counts;
}
export function countLine(c){
 return [[c.block,'blocking'],[c.waiting,'waiting for decisions'],[c.restart,c.restart===1?'needs a learning restart':'need a learning restart'],[c.learn,'learning'],[c.report,'report only'],[c.off,'off'],[c.uninspected,'not inspected']].filter(([n])=>n).map(([n,s],i)=>`${n}${i===0?(n===1?' host':' hosts'):''} ${s}`).join(' · ');
}
