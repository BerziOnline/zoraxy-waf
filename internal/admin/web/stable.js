// Live refresh without glitches or jumps.
// A refresh rebuilds a container only when what it shows changed. A counter that the
// screen does not show (requests per host change on every poll on a busy host) must not
// throw away open disclosures, the keyboard focus, the hovered button or a running check.
// When a container is rebuilt, open disclosures, the focused control and the position
// of the first visible item stay where they were.
const shown = new WeakMap();
const HANDLERS = ['onclick', 'onchange', 'oninput', 'onsubmit', 'ontoggle', 'onkeydown'];
const keyOf = n => n.closest?.('[data-key]')?.dataset.key ?? '';
const label = n => n.id || n.getAttribute?.('aria-label') || (n.textContent || '').trim().slice(0, 80);
const ident = n => `${keyOf(n)}|${n.tagName}|${label(n)}`;
const html = nodes => nodes.map(n => n.nodeType === 1 ? n.outerHTML : n.textContent).join('');
const elements = root => { const out = [], w = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT); while (w.nextNode()) out.push(w.currentNode); return out; };

// replaceStable(container, nodes, {key, swapHandlers}) → true when the container was rebuilt.
// key: data the handlers depend on but the markup does not show (e.g. the config revision).
// swapHandlers: when nothing visible changed, the kept nodes take the new handlers, so a
// click never acts on data from an older poll. Only for handlers that do not reach into
// other freshly built nodes.
export function replaceStable(container, nodes, {key = '', swapHandlers = false} = {}) {
  const next = key + '\n' + html(nodes), before = shown.get(container);
  if (before === next && container.childNodes.length === nodes.length) {
    if (swapHandlers) {
      const old = nodes.length ? [...container.childNodes].flatMap(n => n.nodeType === 1 ? [n, ...elements(n)] : []) : [];
      const fresh = nodes.flatMap(n => n.nodeType === 1 ? [n, ...elements(n)] : []);
      if (old.length === fresh.length) old.forEach((o, i) => { for (const h of HANDLERS) if (fresh[i][h]) o[h] = fresh[i][h]; });
    }
    return false;
  }
  shown.set(container, next);
  const visible = container.getClientRects().length > 0;
  const details = new Map([...container.querySelectorAll('details')].map(d => [ident(d.querySelector('summary') || d), d.open]));
  const active = document.activeElement, focus = active && active !== document.body && container.contains(active) ? ident(active) : null;
  // Keep the first visible item in place, but only when the reader scrolled into the
  // container: at its top, new items above may push the list down as usual.
  let anchor = null;
  if (visible && container.getBoundingClientRect().top < 0) {
    for (const item of container.querySelectorAll('[data-key]')) { const r = item.getBoundingClientRect(); if (r.bottom > 0) { anchor = {key: item.dataset.key, top: r.top}; break; } }
  }
  container.replaceChildren(...nodes);
  for (const d of container.querySelectorAll('details')) { const k = ident(d.querySelector('summary') || d); if (details.has(k) && d.open !== details.get(k)) d.open = details.get(k); }
  if (focus) elements(container).find(n => n.matches('a,button,input,select,summary,textarea,[tabindex]') && ident(n) === focus)?.focus({preventScroll: true});
  if (anchor) {
    const item = [...container.querySelectorAll('[data-key]')].find(n => n.dataset.key === anchor.key);
    const delta = item ? item.getBoundingClientRect().top - anchor.top : 0;
    if (Math.abs(delta) >= 1) container.ownerDocument.defaultView.scrollBy(0, delta);
  }
  return true;
}
// Forget what a container showed, so the next render rebuilds it (after a deliberate reset).
export const forgetShown = container => shown.delete(container);
