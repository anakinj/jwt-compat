// Everything here is an enhancement: without JavaScript every section is shown,
// cell details stay in their title tooltips, and the filter box stays hidden.

// Tabs: the section links above the results show one section at a time.
(() => {
  const nav = document.querySelector('nav.tabs');
  if (!nav) return;
  const track = nav.querySelector('.tabs-track');
  const tabs = [...track.querySelectorAll('a[href^="#"]')];
  const panels = tabs.map((tab) => document.getElementById(tab.hash.slice(1)));
  if (panels.some((panel) => !panel)) return;

  track.setAttribute('role', 'tablist');
  tabs.forEach((tab, index) => {
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', panels[index].id);
    panels[index].setAttribute('role', 'tabpanel');
    panels[index].setAttribute('aria-labelledby', tab.id);
  });

  const select = (index, { focus = false, hash = true } = {}) => {
    tabs.forEach((tab, i) => {
      const selected = i === index;
      tab.classList.toggle('active', selected);
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
      panels[i].classList.toggle('active', selected);
    });
    const tab = tabs[index];
    track.scrollTo({ left: tab.offsetLeft - (track.clientWidth - tab.offsetWidth) / 2, behavior: 'smooth' });
    if (focus) tab.focus();
    if (hash) history.replaceState(null, '', tab.hash);
    // When the tab bar is stuck to the top, start the new panel just below it.
    const overlap = nav.getBoundingClientRect().bottom - panels[index].getBoundingClientRect().top;
    if (overlap > 0) window.scrollBy(0, -overlap - 12);
  };

  const indexOf = (id) => {
    const target = id && document.getElementById(id);
    return target ? panels.findIndex((panel) => panel.contains(target)) : -1;
  };

  // Any link to a section, a tab or a card in the overview, opens its tab.
  document.addEventListener('click', (event) => {
    const link = event.target.closest('a[href^="#"]');
    if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const index = indexOf(decodeURIComponent(link.hash.slice(1)));
    if (index < 0) return;
    event.preventDefault();
    select(index);
    if (!tabs.includes(link)) {
      const top = nav.getBoundingClientRect().top;
      if (top > 0) window.scrollBy({ top: top - 10, behavior: 'smooth' });
    }
  });

  track.addEventListener('keydown', (event) => {
    const current = tabs.indexOf(document.activeElement);
    if (current < 0) return;
    const next = { ArrowRight: current + 1, ArrowLeft: current - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    select((next + tabs.length) % tabs.length, { focus: true });
  });

  window.addEventListener('hashchange', () => {
    const index = indexOf(decodeURIComponent(location.hash.slice(1)));
    if (index >= 0) select(index, { hash: false });
  });

  const initial = indexOf(decodeURIComponent(location.hash.slice(1)));
  select(initial >= 0 ? initial : 0, { hash: false });
})();

// Cell details: a popover that opens on hover, keyboard focus or a tap, so the
// details and errors are readable on touch screens too.
(() => {
  const cells = [...document.querySelectorAll('.table td[title]')];
  if (!cells.length) return;
  cells.forEach((cell) => {
    cell.dataset.tip = cell.title;
    cell.removeAttribute('title');
    cell.tabIndex = 0;
    cell.classList.add('has-tip');
  });

  const tip = document.createElement('div');
  tip.className = 'tip';
  tip.setAttribute('role', 'tooltip');
  tip.id = 'cell-tip';
  tip.hidden = true;
  document.body.append(tip);
  let shown = null;
  let pinned = false;

  const labelFor = (cell) => {
    const rowHeader = cell.parentElement.querySelector('th');
    const row = rowHeader ? (rowHeader.querySelector('.name') || rowHeader).textContent.trim() : '';
    const column = cell.closest('table').tHead?.rows[0]?.cells[cell.cellIndex]?.textContent.trim() || '';
    return [row, column].filter(Boolean).join(' · ');
  };

  const show = (cell) => {
    shown?.removeAttribute('aria-describedby');
    shown = cell;
    cell.setAttribute('aria-describedby', tip.id);
    tip.replaceChildren();
    const heading = document.createElement('strong');
    heading.textContent = labelFor(cell);
    tip.append(heading);
    cell.dataset.tip.split('\n').forEach((line) => {
      const p = document.createElement('p');
      p.textContent = line;
      tip.append(p);
    });
    tip.hidden = false;
    const rect = cell.getBoundingClientRect();
    const width = tip.offsetWidth;
    const height = tip.offsetHeight;
    const left = Math.min(Math.max(8, rect.left), document.documentElement.clientWidth - width - 8);
    const below = rect.bottom + 6 + height < window.innerHeight || rect.top - 6 - height < 0;
    tip.style.left = `${left + window.scrollX}px`;
    tip.style.top = `${(below ? rect.bottom + 6 : rect.top - 6 - height) + window.scrollY}px`;
  };

  const hide = () => {
    shown?.removeAttribute('aria-describedby');
    shown = null;
    pinned = false;
    tip.hidden = true;
  };

  document.addEventListener('mouseover', (event) => {
    if (pinned) return;
    const cell = event.target.closest('td.has-tip');
    if (cell && cell !== shown) show(cell);
    else if (!cell && !tip.contains(event.target)) hide();
  });
  document.addEventListener('click', (event) => {
    const cell = event.target.closest('td.has-tip');
    if (cell && !event.target.closest('a')) {
      if (pinned && shown === cell) hide();
      else {
        show(cell);
        pinned = true;
      }
    } else if (!tip.contains(event.target)) hide();
  });
  document.addEventListener('focusin', (event) => {
    const cell = event.target.closest?.('td.has-tip');
    if (cell) show(cell);
    else if (!pinned) hide();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') hide();
    if ((event.key === 'Enter' || event.key === ' ') && event.target.matches?.('td.has-tip')) {
      event.preventDefault();
      show(event.target);
      pinned = true;
    }
  });
  window.addEventListener('resize', hide);
  document.querySelectorAll('.table').forEach((table) => table.addEventListener('scroll', hide, { passive: true }));
})();

// Filter: narrows every table and the library list to the libraries that match.
(() => {
  const box = document.querySelector('.filter');
  if (!box) return;
  const input = box.querySelector('input');
  const count = box.querySelector('.filter-count');
  const items = [...document.querySelectorAll('[data-library]')].map((element) => ({
    element: element.matches('th') ? element.parentElement : element,
    id: element.dataset.library,
    text: element.dataset.search || element.dataset.library.toLowerCase()
  }));
  const total = new Set(items.map((item) => item.id)).size;
  const groups = [...document.querySelectorAll('[data-group]')];
  box.hidden = false;

  const apply = () => {
    const terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    const shown = new Set();
    items.forEach((item) => {
      const match = terms.every((term) => item.text.includes(term));
      item.element.hidden = !match;
      if (match) shown.add(item.id);
    });
    groups.forEach((group) => {
      group.hidden = !group.querySelector('[data-library]:not([hidden])');
    });
    count.textContent = terms.length ? `${shown.size} of ${total} libraries` : '';
  };
  input.addEventListener('input', apply);
  // The libraries page links to a check with ?library=<id>, to show just that library.
  const preset = new URLSearchParams(location.search).get('library');
  if (preset) input.value = preset;
  if (input.value) apply();
})();
