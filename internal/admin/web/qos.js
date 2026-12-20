'use strict';
import {fieldInfo} from './field-info.js';
export const capacityHelp='Short and large requests wait in separate queues, so page loads do not wait behind large uploads or deliveries. Capacity adjusts itself; there is nothing to tune.';
const number=v=>Number.isFinite(Number(v))?Math.max(0,Number(v)):0;
export function capacitySummary(q={}) {
 const short=q?.light||{},large=q?.heavy||{};
 const missed=number(short.never_started)+number(short.finished_late)+number(large.never_started)+number(large.finished_late);
 return `Inspection capacity (since start): short requests ${number(short.checked)} checked · large requests ${number(large.checked)} checked`+(missed?` · ${missed} not checked in time`:'');
}
export function initQoS(){
 const box=document.createElement('div');box.id='qos-capacity';box.className='muted';
 const text=document.createElement('span');const info=fieldInfo();info.querySelector('button').setAttribute('aria-label','Inspection capacity information');
 const disclosure=info.querySelector('.field-info-text');disclosure.textContent=capacityHelp;
 const table=document.createElement('table');table.id='qos-table';table.style.cssText='width:100%;table-layout:fixed;font-size:.85em;white-space:normal;overflow-wrap:anywhere';
 const head=table.createTHead().insertRow();for(const label of ['', 'Short','Large']){const th=document.createElement('th');th.textContent=label;head.append(th)}head.cells[0].style.width='56%';
 const rows=[['Checked','checked',false],['Wait (95 % shorter than)','wait_p95_ms',true],['Check time (95 % shorter than)','inspect_p95_ms',true],['Not started in time','never_started',false],['Finished too late','finished_late',false],['Passed on by Zoraxy before the check finished','core_passed',false],['Refused: one client sent too much','client_share',false]];
 const body=table.createTBody();const cells=rows.map(([label])=>{const row=body.insertRow();const name=document.createElement('th');name.scope='row';name.textContent=label;name.style.cssText='text-align:left;white-space:normal';row.append(name);return [row.insertCell(),row.insertCell()]});
 disclosure.append(table);box.append(text,info);(document.querySelector('#activity .diag-facts')||document.querySelector('#activity')).append(box); // with the other diagnostics
 return {render(stats){const q=stats?.qos||{};text.textContent=capacitySummary(q);rows.forEach(([,key,ms],i)=>{[q.light,q.heavy].forEach((v,j)=>{const n=number(v?.[key]);cells[i][j].textContent=ms?`${n.toFixed(1)} ms`:String(n)})})}};
}
