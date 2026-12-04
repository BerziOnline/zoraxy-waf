'use strict';
export const FIELD_HELP = 'A field is one value the app receives: a URL parameter, a form field or a JSON value. Headers, cookies and text length do not count. Example: {"name":"Tom","tags":["a","b"]} = 3 fields. File-upload forms are limited by size, not by fields.';
let sequence = 0;
// In-flow disclosure avoids viewport clipping, iframe escape and modal permissions.
export function fieldInfo(doc = document) {
 const root = doc.createElement('span'), button = doc.createElement('button'), tip = doc.createElement('span');
 root.className = 'field-info'; button.className = 'field-info-button'; button.type = 'button'; button.textContent = 'ⓘ';
 button.setAttribute('aria-label', 'What is a field?'); tip.id = 'field-help-' + (++sequence); tip.className = 'field-info-text'; tip.textContent = FIELD_HELP; tip.hidden = true;
 button.setAttribute('aria-describedby', tip.id); button.setAttribute('aria-expanded','false');
 let pinned = false, focused = false;
 const show = open => { tip.hidden = !open; button.setAttribute('aria-expanded', String(open)); };
 root.addEventListener('mouseenter', () => show(true));
 root.addEventListener('mouseleave', () => { if (!pinned && !focused) show(false); });
 button.addEventListener('focus', () => { focused = true; show(true); });
 root.addEventListener('focusout', e => { if (!root.contains(e.relatedTarget)) { focused = pinned = false; show(false); } });
 button.addEventListener('click', e => { e.preventDefault(); pinned = !pinned; show(pinned); });
 button.addEventListener('keydown', e => { if (e.key === 'Escape') { e.preventDefault(); pinned = focused = false; show(false); } });
 root.append(button, tip); return root;
}
export function attachFieldInfo(ids, doc = document) {
 for (const id of ids) {
  const control = doc.getElementById(id), label = doc.querySelector(`label[for="${id}"]`);
  if (control && label && !label.parentElement.querySelector('.field-info')) {
   const info=fieldInfo(doc), heading=doc.createElement('span'), button=info.querySelector('button');
   heading.className='field-info-heading'; label.replaceWith(info); heading.append(label,button); info.prepend(heading);
  }
 }
}
