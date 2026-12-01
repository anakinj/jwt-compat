// Turns the section links above the results into tabs. Without JavaScript the
// links stay an in-page table of contents and every section is shown.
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

  const fromHash = () => {
    const id = decodeURIComponent(location.hash.slice(1));
    const target = id && document.getElementById(id);
    if (!target) return -1;
    return panels.findIndex((panel) => panel.contains(target));
  };

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', (event) => {
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      select(index);
    });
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
    const index = fromHash();
    if (index >= 0) select(index, { hash: false });
  });

  const initial = fromHash();
  select(initial >= 0 ? initial : 0, { hash: false });
})();
