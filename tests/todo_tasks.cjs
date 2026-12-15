'use strict';
// The To do box shows each task as one card of the same make: number, title, detail and exactly one
// button: every task gets its own clean sub-area with the same relations.
// Matched on the title only (not the number, detail or button), so anchored patterns like /^7 flagged/ work.
const card=(p,text)=>p.locator('#todo-list .task:visible').filter({has:p.locator('.task-title',{hasText:text})});
const go=(p,text)=>card(p,text).locator('.task-go');
const titles=p=>p.locator('#todo-list .task:visible .task-title').allInnerTexts();
async function read(p,text){
  const c=card(p,text);
  return {title:await c.locator('.task-title').innerText(),detail:(await c.locator('.task-detail').textContent())||'',go:await c.locator('.task-go').innerText(),hold:await c.evaluate(n=>n.classList.contains('task-hold')),fault:await c.evaluate(n=>n.classList.contains('task-fault'))};
}
module.exports={card,go,titles,read};
