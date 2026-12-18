// The questions and answers on the Community Shield page and in
// docs/COMMUNITY-SHIELD.md are one text: same questions, same order, same
// answers. Run: node tests/community_faq_test.cjs
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const root=path.join(__dirname,'..');
const html=fs.readFileSync(path.join(root,'internal/admin/web/index.html'),'utf8');
const md=fs.readFileSync(path.join(root,'docs/COMMUNITY-SHIELD.md'),'utf8');
const start=html.indexOf('id="community-faq"');assert.ok(start>0,'FAQ card missing');
const faq=html.slice(start,html.indexOf('</section>',start));
const decode=s=>s.replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&');
const words=s=>decode(s.replace(/<\/?(?:code|strong)>/g,'').replace(/<[^>]+>/g,' ')).replace(/\*\*|`/g,'').replace(/^\s*(?:-|\d+\.)\s+/gm,' ').replace(/\s+/g,' ').trim();
const ui=[...faq.matchAll(/<h4>(.*?)<\/h4>|<details><summary>(.*?)<\/summary><div>([\s\S]*?)<\/div><\/details>/g)].map(m=>m[1]?['h',m[1]]:['q',m[2],words(m[3])]);
const body=md.slice(md.indexOf('## What it does'),md.indexOf('## For maintainers'));
const doc=[];for(const block of body.split(/\n(?=##+ )/)){const [first,...rest]=block.split('\n');if(first.startsWith('### '))doc.push(['q',first.slice(4),words(rest.join('\n'))]);else if(first.startsWith('## '))doc.push(['h',first.slice(3)]);}
assert.ok(ui.filter(x=>x[0]==='q').length>=12,'expected the full FAQ');
assert.deepEqual(doc,ui);
// The answers the security question promised must stay in the text.
for(const fact of ['Nothing is applied on its own','reproduced with the real app','reports can be faked','sends attacks through every field','at most 16 rules in one field','Taking over the community service is not enough','It is withdrawn'])assert.ok(faq.includes(fact),fact);
// The guard itself: a changed answer in one place is caught.
assert.notDeepEqual(doc.map(x=>x.map(v=>v.replace('16 rules','17 rules'))),ui);
console.log('community FAQ: UI and docs identical,',ui.filter(x=>x[0]==='q').length,'questions');
