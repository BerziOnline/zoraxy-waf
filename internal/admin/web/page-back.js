// One back control on every sub-page; a bare text link looks out of place.
// The accessible name stays "‹ <parent>"; the chevron sits in its own round badge.
// make(tag, text, className) is the caller's element helper; pages that are unit-tested without a DOM pass theirs.
export function pageBack(a,label,make=(tag,text,cls)=>{const n=document.createElement(tag);n.textContent=text;n.className=cls;return n;}){a.classList?.add?.('page-back');a.replaceChildren(make('span','‹','page-back-icon'),' '+label);return a;}
