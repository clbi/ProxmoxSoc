// Adds "Select all" to each group of proposed WAF rules. Without JavaScript
// the rules are ticked one by one.
(() => {
  'use strict';
  const boxes = (group) => [...group.querySelectorAll('input[name=rule]')];
  for (const group of document.querySelectorAll('.waf-group')) {
    const all = group.querySelector('.waf-all');
    if (!all || boxes(group).length < 2) continue;
    all.hidden = false;
    const box = all.querySelector('input');
    box.addEventListener('change', () => { for (const b of boxes(group)) b.checked = box.checked; });
    group.addEventListener('change', () => { box.checked = boxes(group).every((b) => b.checked); });
  }
})();
