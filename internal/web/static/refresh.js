// Live pages (the overview and the world map) fetch themselves in the
// background and patch only the parts that changed, so the page does not
// flash, jump or replay its entry animations. Without JavaScript a
// <noscript> meta refresh reloads the whole page instead.
(() => {
  'use strict';
  const secs = Number(document.body.dataset.refresh);
  if (!secs) return;

  // patch makes cur look like next, replacing as deep down as it can so that
  // unchanged parts (and their running animations) stay put.
  const patch = (cur, next, depth) => {
    if (cur.isEqualNode(next)) return;
    const same = cur.tagName === next.tagName && cur.children.length === next.children.length &&
      cur.childNodes.length === next.childNodes.length;
    if (depth === 0 || !same) {
      cur.replaceWith(document.importNode(next, true));
      return;
    }
    for (const a of [...cur.attributes]) if (!next.hasAttribute(a.name)) cur.removeAttribute(a.name);
    for (const a of [...next.attributes]) if (cur.getAttribute(a.name) !== a.value) cur.setAttribute(a.name, a.value);
    const kids = [...cur.childNodes], nextKids = [...next.childNodes];
    kids.forEach((k, i) => {
      const n = nextKids[i];
      if (k.nodeType === Node.ELEMENT_NODE) patch(k, n, depth - 1);
      else if (k.nodeValue !== n.nodeValue) k.nodeValue = n.nodeValue;
    });
  };

  let busy = false;
  const tick = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try {
      const res = await fetch(location.href, { credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok || new URL(res.url).pathname !== location.pathname) {
        location.reload(); // logged out or server error: let the browser show it
        return;
      }
      const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
      const cur = document.querySelector('main'), next = doc.querySelector('main');
      if (!cur || !next) return;
      document.documentElement.classList.add('refreshed');
      patch(cur, next, 6);
    } catch (_) {
      // network hiccup: try again on the next tick
    } finally {
      busy = false;
    }
  };
  setInterval(tick, secs * 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
})();
