/* NEW LOOK -- trial. The shell's behaviour (rail, "Go to"
   palette) and the card and table helpers a new-look page builds from.
   Loaded only where base.html renders the new shell; uses wall.js's helpers
   ($, $$, esc, num). Nothing here fetches data: pages own their data. */

/* Browser storage is a convenience here (rail open, density, compare basis) and
   is allowed to fail: a private window or blocked site data just means the
   defaults every time. */
const nxStore = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* not kept */ } },
};

/* ---------------------------------------------------------------- the rail */

(function rail() {
  const nav = $('#nx-rail');
  const btn = $('#nx-railbtn');
  if (!nav || !btn) return;
  const root = document.documentElement;
  const label = $('.nx-l', btn);

  /* The name beside an icon while the rail is closed. On hover AND on keyboard
     focus -- a tooltip only a mouse can raise leaves a keyboard user guessing
     which icon is which. Hidden again on scroll, since it is fixed. */
  const tip = document.createElement('div');
  tip.className = 'nx-tip';
  tip.setAttribute('aria-hidden', 'true');
  document.body.appendChild(tip);
  function showTipFor(el) {
    if (root.dataset.rail === 'open' || !el.dataset.tip) return;
    const r = el.getBoundingClientRect();
    tip.textContent = el.dataset.tip;
    tip.style.left = `${r.right + 10}px`;
    tip.style.top = `${r.top + r.height / 2}px`;
    tip.classList.add('on');
  }
  function hideTip() { tip.classList.remove('on'); }

  function show(open) {
    if (open) root.dataset.rail = 'open'; else delete root.dataset.rail;
    btn.setAttribute('aria-expanded', String(open));
    btn.dataset.tip = open ? 'Collapse the menu  Ctrl \\' : 'Open the menu  Ctrl \\';
    if (label) label.textContent = 'Collapse';
    hideTip();
  }
  function toggle() {
    const open = root.dataset.rail !== 'open';
    show(open);
    nxStore.set('nx.rail', open ? 'open' : 'closed');
  }
  show(root.dataset.rail === 'open');
  btn.addEventListener('click', toggle);
  const menu = $('#nx-menubtn');
  if (menu) {
    menu.addEventListener('click', toggle);
    new MutationObserver(() => menu.setAttribute('aria-expanded', String(root.dataset.rail === 'open')))
      .observe(root, { attributes: true, attributeFilter: ['data-rail'] });
  }
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === '\\') { e.preventDefault(); toggle(); }
  });

  $$('[data-tip]', nav).forEach((el) => {
    el.addEventListener('mouseenter', () => showTipFor(el));
    el.addEventListener('mouseleave', hideTip);
    el.addEventListener('focus', () => { if (el.matches(':focus-visible')) showTipFor(el); });
    el.addEventListener('blur', hideTip);
  });
  $('.nx-groups', nav)?.addEventListener('scroll', hideTip, { passive: true });
})();

/* ------------------------------------------------------- "Go to" (Ctrl K) */

/* Every page in the rail, found by typing part of its name or group. Two more
   things it answers, because they are what people actually reach for: a CVE id
   opens the CVE lookup ("is Rapid7 reporting it?"), and anything else can be
   asked of the AI chat. */
(function palette() {
  const opener = $('#nx-goto');
  if (!opener) return;
  const pages = $$('.nx-link').map((a) => ({
    label: $('.nx-l', a)?.textContent.trim() || a.dataset.tip,
    group: a.dataset.group || '', href: a.getAttribute('href'),
    icon: $('svg', a)?.outerHTML || '',
  }));
  const SEARCH = $('svg', opener)?.outerHTML || '';
  let dlg = null, items = [], sel = 0;

  function build() {
    dlg = document.createElement('dialog');
    dlg.className = 'nx-palette';
    dlg.setAttribute('aria-label', 'Go to');
    dlg.innerHTML = `<div class="nx-palette-in">${SEARCH}
        <input type="text" role="combobox" aria-expanded="true" aria-controls="nx-pal-list"
               aria-autocomplete="list" placeholder="Go to a page, look up a CVE, or ask the AI…" autocomplete="off" spellcheck="false">
      </div>
      <ul class="nx-palette-list" id="nx-pal-list" role="listbox"></ul>
      <div class="nx-palette-foot"><span><kbd>↑</kbd><kbd>↓</kbd>move</span><span><kbd>Enter</kbd>open</span><span><kbd>Esc</kbd>close</span></div>`;
    document.body.appendChild(dlg);
    const input = $('input', dlg);
    input.addEventListener('input', () => { sel = 0; render(input.value); });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); move(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); move(-1); }
      else if (e.key === 'Enter') { e.preventDefault(); go(items[sel]); }
    });
    $('ul', dlg).addEventListener('click', (e) => {
      const li = e.target.closest('li');
      if (li) go(items[Number(li.dataset.i)]);
    });
    dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });   // the backdrop
  }

  function render(text) {
    const q = text.trim().toLowerCase();
    items = pages.filter((p) => !q || `${p.label} ${p.group}`.toLowerCase().includes(q))
      .map((p) => ({ ...p, kind: 'page' }));
    const cve = text.trim().match(/^cve-\d{4}-\d{4,}$/i);
    if (cve) items.unshift({ kind: 'cve', label: `Look up ${cve[0].toUpperCase()}`, group: 'CVE lookup', icon: SEARCH });
    if (q && !cve) items.push({ kind: 'ask', label: `Ask the AI: “${text.trim()}”`, group: 'AI chat', icon: $('#brief-btn svg')?.outerHTML || '' });
    sel = Math.min(sel, Math.max(0, items.length - 1));
    $('ul', dlg).innerHTML = items.length ? items.map((it, i) => `<li role="option" id="nx-pal-${i}" data-i="${i}"
        aria-selected="${i === sel}">${it.icon}<span>${esc(it.label)}</span><small>${esc(it.group)}</small></li>`).join('')
      : '<li aria-disabled="true">No page matches.</li>';
    $('input', dlg).setAttribute('aria-activedescendant', items.length ? `nx-pal-${sel}` : '');
  }

  function move(d) {
    if (!items.length) return;
    sel = (sel + d + items.length) % items.length;
    $$('li', dlg).forEach((li, i) => li.setAttribute('aria-selected', String(i === sel)));
    $(`#nx-pal-${sel}`, dlg)?.scrollIntoView({ block: 'nearest' });
    $('input', dlg).setAttribute('aria-activedescendant', `nx-pal-${sel}`);
  }

  function go(it) {
    if (!it) return;
    const text = $('input', dlg).value.trim();
    dlg.close();
    if (it.kind === 'page') location.href = it.href;
    else if (it.kind === 'cve') location.hash = `cve=${encodeURIComponent(text.toUpperCase())}`;
    else location.href = `/chat#ask=${encodeURIComponent(text)}`;
  }

  function open() {
    if (!dlg) build();
    const input = $('input', dlg);
    input.value = '';
    sel = 0;
    render('');
    dlg.showModal();
    input.focus();
  }
  opener.addEventListener('click', open);
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) { e.preventDefault(); open(); }
  });
})();

/* ------------------------------------------------------------------ cards */

/* Wires a card's header tools, all optional:
     [data-info]    (i) -- the card's explanation, from its .nx-pop
     [data-density] compact rows, remembered per card
     [data-expand]  the card opened large, in a dialog: opts.expand(body)
     [data-reload]  re-read this card's data from the cache: opts.reload()
   "Reload" re-reads what the dashboard already holds; it does not ask a vendor
   for anything (that is the Refresh buttons' job, and they are rate-limited). */
function nxCard(card, opts = {}) {
  if (!card) return;
  const id = card.id;

  const info = $('[data-info]', card);
  const pop = info && $(`#${info.getAttribute('aria-controls')}`);
  if (info && pop) {
    const close = () => { pop.hidden = true; info.setAttribute('aria-expanded', 'false'); };
    info.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = pop.hidden;
      $$('.nx-pop').forEach((p) => { p.hidden = true; });
      $$('[data-info]').forEach((b) => b.setAttribute('aria-expanded', 'false'));
      pop.hidden = !open;
      info.setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('click', (e) => { if (!pop.hidden && !pop.contains(e.target)) close(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !pop.hidden) { close(); info.focus(); } });
  }

  const dens = $('[data-density]', card);
  if (dens) {
    const set = (on) => {
      card.classList.toggle('nx-compact', on);
      dens.setAttribute('aria-pressed', String(on));
      dens.title = on ? 'Roomy rows' : 'Compact rows';
    };
    set(nxStore.get(`nx.density.${id}`, 'roomy') === 'compact');
    dens.addEventListener('click', () => {
      const on = !card.classList.contains('nx-compact');
      set(on);
      nxStore.set(`nx.density.${id}`, on ? 'compact' : 'roomy');
    });
  }

  const exp = $('[data-expand]', card);
  if (exp && opts.expand) {
    exp.addEventListener('click', () => nxModal($('h2', card).textContent, (body) => {
      if (card.classList.contains('nx-compact')) body.classList.add('nx-compact');
      opts.expand(body);
    }, exp));
  }

  const rel = $('[data-reload]', card);
  if (rel && opts.reload) {
    rel.addEventListener('click', async () => {
      rel.classList.remove('spin');
      void rel.offsetWidth;                       // restart the turn
      rel.classList.add('spin');
      rel.disabled = true;
      try { await opts.reload(); } finally { rel.disabled = false; }
    });
  }
}

/* A dialog with a title, filled by `fill(body)`. Native <dialog>: Esc closes it,
   focus is held inside while open and goes back to `returnTo` after. */
function nxModal(title, fill, returnTo) {
  const dlg = document.createElement('dialog');
  dlg.className = 'nx-modal';
  dlg.setAttribute('aria-label', title);
  dlg.innerHTML = `<div class="nx-modal-head"><h2>${esc(title)}</h2>
      <button type="button" class="nx-iconbtn" aria-label="Close" title="Close (Esc)">${NX_CLOSE}</button></div>
    <div class="nx-modal-body"></div>`;
  document.body.appendChild(dlg);
  $('.nx-modal-head button', dlg).addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
  dlg.addEventListener('close', () => { dlg.remove(); if (returnTo) returnTo.focus(); });
  fill($('.nx-modal-body', dlg));
  dlg.showModal();
  return dlg;
}
/* The rows behind a figure, in a dialog (Posture's trend tiles),
   with a filter, a sortable table, and a button on to the page that owns them.
     spec:  { note, go: { href, label },
              groups: [{ name, load() -> rows | Promise, cols, sort: { key, dir }, find(row) -> text, go? }] }
   A group's own go replaces spec.go while it is shown. */
function nxListModal(title, spec, returnTo) {
  return nxModal(title, (body) => {
    const G = spec.groups;
    body.classList.add('nx-list');
    body.innerHTML = `${spec.note ? `<p class="nx-list-note">${esc(spec.note)}</p>` : ''}
      <div class="nx-list-bar">${G.length > 1 ? `<div class="nx-seg" role="group" aria-label="Show">${G.map((g, i) =>
        `<button type="button" class="btn" data-g="${i}" aria-pressed="${i === 0}">${esc(g.name)} <span class="nx-list-n" data-n="${i}"></span></button>`).join('')}</div>` : ''}
        <input type="search" class="nx-list-q" placeholder="Filter this list" aria-label="Filter this list"></div>
      <div class="nx-list-table"><div class="loading">Loading…</div></div>
      <div class="nx-list-foot"><a class="nx-btn nx-btn-primary" href="#"></a></div>`;
    const state = G.map((g) => ({ key: (g.sort || {}).key || g.cols[0].key, dir: (g.sort || {}).dir || 'desc', all: false }));
    const rows = G.map(() => null);
    let cur = 0;
    const q = $('.nx-list-q', body);
    const tbl = $('.nx-list-table', body);
    const go = $('.nx-list-foot a', body);
    const draw = () => {
      const g = G[cur];
      const target = g.go || spec.go;
      go.href = target.href;
      go.textContent = `${target.label} →`;
      if (rows[cur] instanceof Error) { tbl.innerHTML = `<div class="emptystate panel"><b>This list could not be read.</b> ${esc(rows[cur].message)}</div>`; return; }
      if (!rows[cur]) { tbl.innerHTML = '<div class="loading">Loading…</div>'; return; }
      const needle = q.value.trim().toLowerCase();
      const shown = needle ? rows[cur].filter((r) => String(g.find ? g.find(r) : '').toLowerCase().includes(needle)) : rows[cur];
      nxTable(tbl, shown, g.cols, state[cur], { limit: 50, scroll: false,
        empty: `<div class="emptystate panel"><b>${needle ? 'Nothing matches that filter.' : 'Nothing on this list.'}</b></div>` });
    };
    G.forEach((g, i) => Promise.resolve().then(g.load).then((r) => { rows[i] = r || []; }, (e) => { rows[i] = e instanceof Error ? e : new Error(String(e)); })
      .then(() => {
        const n = $(`[data-n="${i}"]`, body);
        if (n) n.textContent = rows[i] instanceof Error ? '!' : num(rows[i].length);
        if (i === cur) draw();
      }));
    $$('[data-g]', body).forEach((b) => b.addEventListener('click', () => {
      cur = Number(b.dataset.g);
      $$('[data-g]', body).forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
      draw();
    }));
    q.addEventListener('input', () => { state[cur].all = false; draw(); });
    draw();
    setTimeout(() => q.focus(), 0);
  }, returnTo);
}

const NX_CLOSE = '<svg class="ico" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 5l10 10M15 5L5 15"/></svg>';

/* ----------------------------------------------------------------- tables */

/* A sortable table with an honest "show all". Rows stay in the browser, so
   sorting and showing more never re-fetch.

     cols:  [{ key, label, num?, sort?(row) -> value, cell(row) -> html, dir? }]
     state: { key, dir, all }  -- kept by the caller so a reload keeps the order
     opts:  { limit, total?, more?(html), scroll?, empty? }

   Headers take focus and sort on Enter or Space like every other table here
   (vm.js listens for those keys on any th.sortable). */
function nxTable(el, rows, cols, state, opts = {}) {
  if (!el) return;
  const col = cols.find((c) => c.key === state.key) || cols[0];
  const val = col.sort || ((r) => r[col.key]);
  const sorted = rows.slice().sort((a, b) => nxCmp(val(a), val(b), state.dir));
  const limit = opts.limit || 10;
  const shown = state.all ? sorted : sorted.slice(0, limit);
  if (!rows.length) { el.innerHTML = opts.empty || '<div class="emptystate panel"><b>Nothing to show.</b></div>'; return; }

  el.innerHTML = `<div class="nx-tablewrap${state.all && rows.length > limit && opts.scroll !== false ? ' scroll' : ''}">
    <table class="nx-table"><thead><tr>${cols.map((c) => {
      const on = c.key === state.key;
      const arrow = on ? (state.dir === 'desc' ? '↓' : '↑') : '';
      return `<th class="sortable${c.num ? ' num' : ''}" data-key="${c.key}" tabindex="0" scope="col"
        aria-sort="${on ? (state.dir === 'desc' ? 'descending' : 'ascending') : 'none'}">${
        c.num ? `<span class="sarrow">${arrow}</span>${esc(c.label)}` : `${esc(c.label)} <span class="sarrow">${arrow}</span>`}</th>`;
    }).join('')}</tr></thead>
    <tbody>${shown.map((r) => `<tr>${cols.map((c) => `<td${c.num ? ' class="num"' : ''}>${c.cell(r)}</td>`).join('')}</tr>`).join('')}</tbody>
    </table></div>
    <div class="nx-more"><span>${state.all || rows.length <= limit
      ? `${num(rows.length)} ${rows.length === 1 ? 'row' : 'rows'}`
      : `Showing ${num(shown.length)} of ${num(rows.length)}`}${opts.more ? ` · ${opts.more}` : ''}</span>${
      rows.length > limit ? `<button type="button" class="nx-textbtn" data-all>${state.all ? `Show top ${num(limit)}` : `Show all ${num(rows.length)}`}</button>` : ''}</div>`;

  $$('th.sortable', el).forEach((th) => th.addEventListener('click', () => {
    const k = th.dataset.key;
    if (state.key === k) state.dir = state.dir === 'desc' ? 'asc' : 'desc';
    else { state.key = k; state.dir = (cols.find((c) => c.key === k) || {}).dir || 'desc'; }
    nxTable(el, rows, cols, state, opts);
    $(`th[data-key="${k}"]`, el)?.focus();
  }));
  $('[data-all]', el)?.addEventListener('click', () => {
    state.all = !state.all;
    nxTable(el, rows, cols, state, opts);
    if (!state.all) el.closest('.nx-card')?.scrollIntoView({ block: 'nearest' });
  });
}

/* Nulls last; numbers as numbers; text in natural order ("Tier 2" < "Tier 10").
   The same rule as vm.js cmp(), here so tables work on pages without vm.js. */
function nxCmp(a, b, dir) {
  const s = a == null ? 1 : b == null ? -1
    : typeof a === 'number' && typeof b === 'number' ? a - b
      : String(a).localeCompare(String(b), 'en', { numeric: true });
  return dir === 'desc' ? -s : s;
}

/* Today as the server's snapshots are dated: the local date, not UTC (between
   midnight and 01:00 BST the UTC date is still yesterday). */
function nxToday() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

/* A signed change with its direction word for screen readers.
   `worseUp`: true when a rise is bad, false when a fall is, null when neither. */
function nxDelta(now, then, worseUp) {
  if (now == null || then == null) return null;
  const d = now - then;
  const pctTxt = then ? `${Math.abs((d / then) * 100).toFixed(Math.abs(d / then) < 0.1 ? 1 : 0)}%` : '';
  const cls = d === 0 || worseUp == null ? 'level' : (d > 0) === worseUp ? 'worse' : 'better';
  const arrow = d > 0 ? '↑' : d < 0 ? '↓' : '';
  const word = d > 0 ? 'up' : d < 0 ? 'down' : 'no change';
  return { d, cls, html: d === 0 ? '<b class="level">No change</b>'
    : `<b class="${cls}"><span aria-hidden="true">${arrow}</span><span class="vh">${word} </span>${pctTxt ? `${pctTxt} ` : ''}(${d > 0 ? '+' : '−'}${num(Math.abs(d))})</b>` };
}

/* ======================================================= rollout helpers */

/* A page's filter buttons (`button[data-f]`, one group per data-f value) drawn
   as one segmented control. The buttons are MOVED into a wrapper, not copied,
   so the page's own listeners and aria-pressed handling keep working. Buttons
   inside .nx-tabs are tabs, not a segment, and are left alone. */
function nxSegments(root = document) {
  const seen = new Set();
  $$('button[data-f]', root).forEach((b) => {
    if (seen.has(b) || b.closest('.nx-tabs, .nx-seg')) return;
    const group = [b];
    let n = b.nextElementSibling;
    while (n && n.matches('button[data-f]') && n.dataset.f === b.dataset.f) { group.push(n); n = n.nextElementSibling; }
    group.forEach((x) => seen.add(x));
    if (group.length < 2) return;
    const seg = document.createElement('span');
    seg.className = 'nx-seg';
    seg.setAttribute('role', 'group');
    const lab = b.previousElementSibling;
    b.before(seg);
    group.forEach((x) => seg.appendChild(x));
    /* The group's label travels with it, so a wrapping bar never leaves a
       label at the end of one line and its buttons on the next. */
    if (lab && lab.matches('.tglabel, .flabel')) {
      seg.setAttribute('aria-label', lab.textContent.trim());
      const unit = document.createElement('span');
      unit.className = 'nx-fgroup';
      seg.before(unit);
      unit.append(lab, seg);
    }
  });
}
document.addEventListener('DOMContentLoaded', () => nxSegments());

/* The change since the last snapshot under a page's KPI tiles, for the numbers
   the daily history records BY THE SAME RULE the tile uses -- a tile counted
   differently gets no arrow rather than a misleading one.
     spec: { '<kfig id>': { then: (snapshot) => number, worseUp: true | false | null } }
   The tile's own number is read when the page writes it, so this never
   recomputes (or second-guesses) what the page shows. */
async function nxKpiTrends(spec) {
  let hist;
  try { hist = ((await vmGet('/api/history')).history || []).slice().sort((a, b) => (a.date < b.date ? -1 : 1)); }
  catch (e) { return; }
  const today = nxToday();
  const ref = hist.filter((h) => h.date < today).pop();
  if (!ref) return;
  const when = new Date(`${ref.date}T12:00:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  Object.entries(spec).forEach(([id, m]) => {
    const fig = document.getElementById(id);
    if (!fig) return;
    let line = fig.parentElement.querySelector('.nx-kdelta');
    if (!line) { line = document.createElement('span'); line.className = 'nx-kdelta'; fig.after(line); }
    const draw = () => {
      const now = Number(String(fig.textContent).replace(/[^\d.-]/g, ''));
      if (fig.classList.contains('pending') || !/\d/.test(fig.textContent) || Number.isNaN(now)) { line.innerHTML = ''; return; }
      const d = nxDelta(now, m.then(ref), m.worseUp);
      line.innerHTML = d ? `${d.html}<span class="vs">vs ${esc(when)}</span>` : '';
    };
    draw();
    new MutationObserver(draw).observe(fig, { childList: true, characterData: true, subtree: true, attributes: true });
  });
}

/* Expand for a card whose content the page draws itself: the card's body is
   MOVED into the dialog while it is open (its listeners, sort state and open
   rows travel with it) and moved back when it closes. */
function nxExpandMove(card) {
  return (body) => {
    const parts = [...card.children].filter((c) => !c.matches('.tile-head, .nx-card-head, .nx-pop'));
    const mark = document.createComment('nx-expanded');
    card.insertBefore(mark, parts[0] || null);
    parts.forEach((p) => body.appendChild(p));
    body.classList.add('nx-moved');
    const dlg = body.closest('dialog');
    dlg.addEventListener('close', () => { parts.forEach((p) => card.insertBefore(p, mark)); mark.remove(); }, { once: true });
  };
}

/* Cards marked data-nx-auto get their header tools wired here: (i), density,
   and expand-by-moving. Reload is only offered by pages that have a loader for
   that one card (they call nxCard themselves). */
document.addEventListener('DOMContentLoaded', () => {
  $$('[data-nx-auto]').forEach((card) => nxCard(card, $('[data-expand]', card) ? { expand: nxExpandMove(card) } : {}));
});

/* A <select> shown as underline tabs (Software's six views). The select stays
   in the page, hidden, and remains the thing the page reads and listens to: a
   tab sets its value and fires "change", the same event choosing from it fired.
   Option groups become small labels between the tabs. */
function nxTabsFromSelect(select, host) {
  if (!select || !host) return;
  const tab = (o) => `<button type="button" data-tabv="${esc(o.value)}" aria-pressed="false">${esc(o.textContent.trim())}</button>`;
  host.innerHTML = [...select.children].map((c) => (c.tagName === 'OPTGROUP'
    ? `<span class="nx-tabgroup">${esc(c.label)}</span>${[...c.children].map(tab).join('')}`
    : tab(c))).join('');
  host.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-tabv]');
    if (!b || select.value === b.dataset.tabv) return;
    select.value = b.dataset.tabv;
    select.dispatchEvent(new Event('change', { bubbles: true }));
    nxTabsSync(select);
  });
  select.addEventListener('change', () => nxTabsSync(select));
  select._nxTabs = host;
  nxTabsSync(select);
}
function nxTabsSync(select) {
  const host = select && select._nxTabs;
  if (!host) return;
  $$('button[data-tabv]', host).forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.tabv === select.value)));
}


/* ------------------------------------------------------------ KEV banner */

/* Known-exploited CVEs (on CISA's KEV catalogue OR VulnCheck's -- the board's
   kev flag is either) that the dashboard's verdict puts on our hosts
   (Vulnerable), still open, first seen in the last 30 days. Each row says which
   list it is on and what the verdict rests on -- a version below the published
   fix, or Rapid7's own finding -- because "CISA KEV, confirmed" for all of them
   would not be true (some are VulnCheck-only). The KEV CVEs
   it cannot place either way are counted beside it rather than hidden: an
   absence of evidence is not a clean bill. Markup: _look.html kev_banner();
   on the Overview and the Wall. */
/* The threats API writes "—" for an empty owner or ticket; treat it as empty. */
const nxSaid = (v) => (v && String(v).trim() !== '—' ? String(v).trim() : '');
/* The Wall's own words for the two planes. One CVE is often open on both, as
   two findings: the plane is what tells the two rows apart. */
const NX_PLANE = { corporate: 'Corporate estate', product: 'Product & production', both: 'Corporate + product' };
const NX_KEV_SRC = { cisa: 'CISA', vulncheck: 'VulnCheck' };
/* What a Vulnerable verdict rests on, from the finding's own evidence. */
/* The threats API sends numbers as strings ("0.015") and "—" for none. */
const nxNum = (v) => { const n = parseFloat(v); return Number.isFinite(n) ? n : null; };
/* What a Vulnerable verdict rests on, from the finding's own evidence only:
   hosts resolved below the fix, Rapid7's own finding, or both. */
const nxDecided = (d) => {
  if (!d) return '';
  const ev = d.evidence || [];
  const below = ev.find((e) => e.label === 'Version resolved below fixed');
  // Rapid7 ADDED hosts: its reports where the version could not decide. Read
  // from the evidence, not the why text: "Rapid7's own check reports it on 2
  // of the 4 too" matched the old test and put "+ Rapid7" on rows Rapid7 added
  // nothing to, or reported none of.
  const byR7 = ev.some((e) => e.label === 'Decided by' && /rapid7/i.test(e.value))
    || ['Rapid7 reported hosts', 'Rapid7 hosts without inventory row', 'Rapid7 elsewhere hosts'].some((l) => nxEvNum(d, l) > 0);
  const version = below && Number(String(below.value).replace(/\D/g, '')) > 0;
  return version && byR7 ? 'Version below fix + Rapid7' : version ? 'Version below fix' : byR7 ? "Rapid7's finding" : '';
};
/* Where a row's hosts come from: the version comparison and Rapid7 both,
   the version only (a third party's build, which Rapid7 has no check for), or
   Rapid7 only. PHP2Shell's 6 read as one number when they were 2 Rapid7
   reports too and 4 deb.sury.org builds. Null where Rapid7's
   data was not loaded, so nothing is claimed either way. */
const nxEv = (d, label) => ((d && d.evidence) || []).find((e) => e.label === label);
const nxEvNum = (d, label) => { const e = nxEv(d, label); return e ? Number(String(e.value).replace(/\D/g, '')) || 0 : null; };
function nxSources(d) {
  const agree = nxEvNum(d, 'Rapid7 also reports');
  if (agree === null) return null;
  return {
    below: nxEvNum(d, 'Version resolved below fixed') || 0,
    agree,
    r7only: (nxEvNum(d, 'Rapid7 reported hosts') || 0) + (nxEvNum(d, 'Rapid7 hosts without inventory row') || 0)
      + (nxEvNum(d, 'Rapid7 elsewhere hosts') || 0),
    third: nxEvNum(d, 'Version only third party') || 0,
    repo: (nxEv(d, 'Third party repository') || {}).value || '',
  };
}
function nxSourcesText(s) {
  if (!s) return '';
  const vonly = Math.max(0, s.below - s.agree);
  const third = s.third ? (s.third >= vonly ? ` (${s.repo} builds)` : ` (${num(s.third)} ${s.repo})`) : '';
  return [s.agree && `${num(s.agree)} also on Rapid7`, vonly && `${num(vonly)} version only${third}`,
    s.r7only && `${num(s.r7only)} Rapid7 only`].filter(Boolean).join(' · ');
}
const NX_KEV_COLS = [
  { key: 'cve_id', label: 'CVE', dir: 'asc',
    cell: (r) => `<button type="button" class="nx-cvebtn" data-cve="${esc(r.cve_id)}" title="Which hosts, and why each one">${esc(r.cve_id)}</button>` },
  { key: 'kev_source', label: 'KEV list', dir: 'asc', sort: (r) => r.kev_source || '~',
    cell: (r) => (r.kev_source ? `<span class="nx-flag${r.kev_source === 'cisa' ? '' : ' soft'}">${esc(NX_KEV_SRC[r.kev_source] || r.kev_source)}</span>`
      : '<span class="dim">—</span>') },
  { key: 'product', label: 'Product', dir: 'asc', sort: (r) => (r.product || '').toLowerCase(), cell: (r) => esc(r.product || '—') },
  { key: 'plane', label: 'Plane', dir: 'asc', cell: (r) => `<span class="dim">${esc(NX_PLANE[r.plane] || r.plane || '—')}</span>` },
  { key: 'asset_count', label: 'Hosts', num: true,
    cell: (r) => (r.asset_count_is_floor
      ? `<span title="At least: Rapid7 found this on more hosts than its sweep keeps names for">${num(r.asset_count)}+</span>`
      : num(r.asset_count))
      + (r.split ? `<div class="dim" style="font-size:11px">${esc(r.split)}</div>` : '') },
  { key: 'decided', label: 'Evidence', dir: 'asc', cell: (r) => `<span class="dim">${esc(r.decided || '—')}</span>`
      + (nxSourcesText(r.src) ? `<div class="dim" style="font-size:11px">${esc(nxSourcesText(r.src))}</div>` : '') },
  { key: 'epss', label: 'EPSS', num: true, sort: (r) => r.epss_score ?? null,
    cell: (r) => (r.epss_score == null ? '<span class="dim">—</span>' : fmtEpss(r.epss_score)) },
  { key: 'age_days', label: 'First seen', num: true, dir: 'asc', cell: (r) => `${num(r.age_days)}d ago` },
  { key: 'owner', label: 'Owner · ticket', dir: 'asc', sort: (r) => (nxSaid(r.owner) || '~').toLowerCase(),
    cell: (r) => (nxSaid(r.owner) ? esc(nxSaid(r.owner)) : '<span class="dim">not assigned</span>')
      + (nxSaid(r.ticket) ? ` <span class="nx-flag soft">${esc(nxSaid(r.ticket))}</span>` : '') },
];

/* The board holds one finding per CVE per plane, so a CVE on both the
   corporate and the product estate was two rows that read as a duplicate
   (CVE-2026-96951: 122+ and 71+). One row per CVE here, the
   hosts split beneath; the Analyst page keeps the per-plane findings. */
const NX_PLANE_SHORT = { corporate: 'corporate', product: 'product' };
function nxOneRowPerCve(rows) {
  const by = new Map();
  rows.forEach((r) => { if (!by.has(r.cve_id)) by.set(r.cve_id, []); by.get(r.cve_id).push(r); });
  return [...by.values()].map((ps) => {
    if (ps.length === 1) return ps[0];
    const version = ps.some((p) => /Version below fix/.test(p.decided || ''));
    const r7 = ps.some((p) => /Rapid7/.test(p.decided || ''));
    const owners = [...new Set(ps.map((p) => nxSaid(p.owner)).filter(Boolean))];
    const srcs = ps.map((p) => p.src).filter(Boolean);
    const sum = (k) => srcs.reduce((n, s) => n + (s[k] || 0), 0);
    return {
      ...ps[0],
      plane: 'both',
      asset_count: ps.reduce((n, p) => n + (p.asset_count || 0), 0),
      asset_count_is_floor: ps.some((p) => p.asset_count_is_floor),
      split: ps.map((p) => `${num(p.asset_count)}${p.asset_count_is_floor ? '+' : ''} ${NX_PLANE_SHORT[p.plane] || p.plane}`).join(' · '),
      parts: ps.map((p) => ({ plane: p.plane, n: p.asset_count, floor: p.asset_count_is_floor })),
      decided: version && r7 ? 'Version below fix + Rapid7' : version ? 'Version below fix' : r7 ? "Rapid7's finding" : '',
      age_days: Math.max(...ps.map((p) => p.age_days || 0)),
      owner: owners.join(', ') || ps[0].owner,
      src: srcs.length ? { below: sum('below'), agree: sum('agree'), r7only: sum('r7only'), third: sum('third'),
        repo: [...new Set(srcs.map((s) => s.repo).filter(Boolean))].join(', ') } : null,
    };
  });
}

async function nxKevBanner() {
  const box = $('#kev'), tog = $('#kev-toggle');
  if (!box || !tog) return;
  tog.addEventListener('click', () => {
    const open = tog.getAttribute('aria-expanded') !== 'true';
    tog.setAttribute('aria-expanded', String(open));
    $('#kev-body').hidden = !open;
  });
  try {
    /* The window is the CVE's PUBLISHED date (the board's time filter), so the
       banner says so, and counts the older KEV findings still open beside it
       rather than implying there are none. */
    const q = 'state=open&kev=true';
    const [vuln, unk, all] = await Promise.all([
      api(`/api/threats?since=30d&${q}&confidence=vulnerable&limit=5000`),
      api(`/api/threats?since=30d&${q}&confidence=unknown&limit=5000`),
      api(`/api/threats?since=all&${q}&confidence=vulnerable&limit=5000`),
    ]);
    const rows = vuln.rows || [];
    const cves = new Set(rows.map((r) => r.cve_id));
    const unkCves = new Set((unk.rows || []).map((r) => r.cve_id));
    /* Restructure: the banner said "Known-exploited on our hosts
       5" while Posture said 193 -- both right, one label. Now the 5 is named
       for what it is (published in the last 30 days) and the open total is
       beside it, counted per CVE as Posture counts it. */
    const openCves = new Set((all.rows || []).map((r) => r.cve_id)).size;
    const totalTxt = openCves ? `${num(openCves)} open in total` : '';
    const unknownTxt = unkCves.size
      ? ` · ${num(unkCves.size)} more new KEV ${unkCves.size === 1 ? 'CVE' : 'CVEs'} not yet confirmed either way` : '';
    if (!cves.size) {
      box.className = openCves ? 'nx-alert' : 'nx-alert ok';
      $('.nx-kev-ico', box).hidden = !openCves;
      $('.nx-kev-ok', box).hidden = !!openCves;
      $('#kev-title').innerHTML = openCves
        ? `Known-exploited on our hosts <span class="nx-count">${num(openCves)}</span> <span class="nx-kev-split">open · none new in the last 30 days</span>`
        : 'No known-exploited CVE is open on our hosts';
      $('#kev-sub').textContent = `KEV (CISA or VulnCheck) · verdict Vulnerable · open${unknownTxt}`;
      tog.disabled = true;
      return;
    }
    /* Each finding's KEV list and evidence, from its detail: a handful of rows. */
    const details = await Promise.all(rows.map((r) => api(`/api/threats/${r.id}`).catch(() => null)));
    rows.forEach((r, i) => {
      r.kev_source = details[i] && details[i].kev_details ? details[i].kev_details.source : '';
      r.decided = nxDecided(details[i]);
      r.src = nxSources(details[i]);
    });
    const on = (src) => new Set(rows.filter((r) => r.kev_source === src).map((r) => r.cve_id)).size;
    const lists = [on('cisa') && `${num(on('cisa'))} on CISA KEV`, on('vulncheck') && `${num(on('vulncheck'))} on VulnCheck KEV only`]
      .filter(Boolean).join(', ');
    box.className = 'nx-alert';
    $('#kev-title').innerHTML = `Known-exploited on our hosts <span class="nx-count">${num(cves.size)}</span> <span class="nx-kev-split">new in the last 30 days${totalTxt ? ` · ${totalTxt}` : ''}</span>`;
    $('#kev-sub').textContent = `The new ones: ${lists || 'KEV'} · verdict Vulnerable · open · ${num(rows.length)} ${rows.length === 1 ? 'finding' : 'findings'}${unknownTxt} · every open one is on Posture`;
    tog.disabled = false;
    const body = $('#kev-body');
    const shown = nxOneRowPerCve(rows);
    nxTable(body, shown, NX_KEV_COLS, { key: 'asset_count', dir: 'desc', all: true }, { limit: 50, scroll: false });
    body.insertAdjacentHTML('beforeend', '<div class="nx-alert-foot">Open a row for its hosts: how the number splits, and what Rapid7 says. Decisions and tickets live on the <a class="nx-textbtn" href="/queue">Queue →</a></div>');
    /* Delegated: nxTable redraws the rows on every sort. A click anywhere on a
       row opens it, as the Analyst page's rows do; the CVE is its button. */
    const byCve = new Map(shown.map((r) => [r.cve_id, r]));
    body.addEventListener('click', (e) => {
      if (e.target.closest('a, th')) return;
      const tr = e.target.closest('tbody tr');
      const b = tr && $('[data-cve]', tr);
      if (b && byCve.has(b.dataset.cve)) nxCveDrawer(byCve.get(b.dataset.cve), shown);
    });
  } catch (e) {
    box.className = 'nx-alert unknown';
    $('#kev-title').textContent = 'Could not check for known-exploited CVEs on our hosts';
    $('#kev-sub').textContent = e.message || String(e);
    console.error(e);
  }
}

/* ------------------------------------------------------ KEV CVE drawer */

/* What a banner row's number is made of. Without it the row could say 7 for a
   CVE, its link open the CVE lookup's 2 and the Analyst page list 5, 5, 2, 2,
   with nothing to connect them. This is the board's
   own answer for the CVE, both planes: every host behind the number and where
   its evidence comes from, what each of Rapid7's two feeds says (the lookup
   reads the console sweep alone), and the per-plane findings the Analyst page
   lists. The row's own numbers show at once; the hosts follow (~3 s).
   Laid out as the pop-out panels are, after Rapid7's own font and layout:
   tags and a title, a row of figures,
   then tables rather than sentences. One sans face; mono only for versions. */
const NX_HOST_SRC = {
  both: { label: 'Version below the fix, and Rapid7 reports it', version: true, rapid7: true },
  version: { label: 'Version below the fix; Rapid7 does not report it', version: true },
  rapid7: { label: 'Rapid7 reports it; the version could not be compared', rapid7: true },
  rapid7_unlisted: { label: 'Rapid7 reports it; no inventory row for the product', rapid7: true },
  /* Its check for other software: Node2Shell is Brotli's CVE, found in Node.js. */
  rapid7_elsewhere: { label: 'Rapid7 finds it in other software', rapid7: true },
};
const NX_FEED = { sweep: ['Console sweep', 'What the CVE lookup reads'], verdicts: ['Per-host verdicts', 'Checked at the last reconcile'] };
const NX_BOARD = { absent: 'cleared by version', unknown: 'version unknown', unsupported: 'unsupported release' };
/* A host's own name, its domain after it in grey: AW-PORTAL-UAT-01 is the name,
   .QA.DEMOAPP.EXAMPLE the place. */
const nxHostName = (name) => {
  const s = String(name || ''), i = s.indexOf('.');
  return i > 0 && !/^[\d.]+$/.test(s) ? `${esc(s.slice(0, i))}<wbr><span class="nx-hdom">${esc(s.slice(i))}</span>` : esc(s);
};
/* A package version may break after + ~ : or -, never mid-word:
   "8.2.25-1+ubuntu22.04.1+deb.sury.org+1". */
const nxVersion = (v) => esc(v).replace(/([+~:-])/g, '$1<wbr>');
const nxCap = (s) => { const t = String(s || '').replace(/_/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1); };
let nxCveSeq = 0;

function nxWhen(iso) {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime())
    ? d.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : 'unknown time';
}
function nxAgo(iso) {
  const t = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(t)) return '';
  const days = Math.floor((Date.now() - t) / 86400000);
  return days <= 0 ? 'scanned today' : `scanned ${num(days)}d ago`;
}

/* Which host comes first in the drawer's list. A release past its end of life
   first, as no fix is coming for it (akm-laptop's PHP 7.4); then in the
   order the bar above reads, most certain first; corporate before product;
   then by name, whatever its case. */
const nxSrcRank = (h) => { const i = Object.keys(NX_HOST_SRC).indexOf(h.source); return i < 0 ? 99 : i; };
function nxHostOrder(a, b) {
  return (b.release_ended ? 1 : 0) - (a.release_ended ? 1 : 0)
    || nxSrcRank(a) - nxSrcRank(b)
    || (a.plane === b.plane ? 0 : a.plane === 'corporate' ? -1 : 1)
    || String(a.hostname || '').localeCompare(String(b.hostname || ''), undefined, { sensitivity: 'base' });
}

/* Title, tags and the two ways on: the same at once and once the hosts load. */
function nxCveHead(row, cve, findings) {
  const kev = row.kev_source ? `${NX_KEV_SRC[row.kev_source] || row.kev_source} KEV` : 'KEV';
  const meta = [row.epss_score == null ? '' : `EPSS ${fmtEpss(row.epss_score)}`,
    row.age_days == null ? '' : `first seen ${num(row.age_days)}d ago`].filter(Boolean).join(' · ');
  return `<header class="nx-cvhead">
      <div class="nx-cvtags"><span class="nx-flag">Known exploited</span><span class="nx-flag soft">${esc(kev)}</span>
        <button type="button" class="nx-iconbtn" id="dclose" aria-label="Close" title="Close (Esc)">${NX_CLOSE}</button></div>
      <h3>${esc(cve)}</h3>
      <p class="nx-cvmeta"><b>${esc(row.product || '')}</b>${meta ? ` · ${esc(meta)}` : ''}</p>
      <div class="nx-cvactions">
        <a class="nx-btn nx-btn-primary" href="/queue#q=${encodeURIComponent(cve)}&since=all&view=flat">Decide on Queue · ${num(findings)} ${findings === 1 ? 'finding' : 'findings'} →</a>
        <a class="nx-btn" href="#cve=${encodeURIComponent(cve)}&mode=live" title="Asks the UK console now; needs the VPN">Ask Rapid7 live →</a>
      </div>
    </header>`;
}

/* The row of figures. [label, value, note]; a value of null is still loading. */
function nxCveStats(items) {
  return `<dl class="nx-cvstats">${items.map(([k, v, note], i) => `<div${i ? '' : ' class="lead"'}><dt>${esc(k)}</dt>
    <dd>${v == null ? '<i class="nx-wait">…</i>' : esc(v)}${note ? `<span>${esc(note)}</span>` : ''}</dd></div>`).join('')}</dl>`;
}

/* At once, from the banner row: the same number the reader clicked. */
function nxCveSkeleton(row) {
  const parts = row.parts || [{ plane: row.plane, n: row.asset_count, floor: row.asset_count_is_floor }];
  const onR7 = row.src ? row.src.agree + row.src.r7only : null;
  return `<div class="nx-cvd" data-cvh="${esc(row.cve_id)}">${nxCveHead(row, row.cve_id, parts.length)}
    ${nxCveStats([['Affected', `${num(row.asset_count)}${row.asset_count_is_floor ? '+' : ''}`],
      ...parts.map((p) => [NX_PLANE_SHORT[p.plane] || p.plane, `${num(p.n)}${p.floor ? '+' : ''}`]),
      ['On Rapid7', onR7 == null ? null : num(onR7), onR7 == null ? '' : `of ${num(row.asset_count)}`]])}
    <div class="dsec"><div class="loading nx-loading" role="status"><span class="nx-spin" aria-hidden="true"></span>
      Listing the hosts and reading both Rapid7 feeds…</div></div></div>`;
}

/* Rapid7's names as chips, twelve then how many more; a host the board does
   not count as affected says what the board says instead. */
function nxNames(hosts) {
  const chip = (h) => {
    const off = h.board && h.board !== 'affected';
    const why = off ? `${NX_BOARD[h.board] || h.board} on the board` : !h.board ? 'not in our inventory' : '';
    return `<span class="nx-hchip${off ? ' warn' : ''}">${esc(h.hostname)}${why ? ` <small>${esc(why)}</small>` : ''}</span>`;
  };
  return hosts.slice(0, 12).map(chip).join('')
    + (hosts.length > 12 ? `<span class="nx-hchip more">and ${num(hosts.length - 12)} more</span>` : '');
}

function nxCveBody(row, d) {
  const floor = d.count_is_a_floor ? '+' : '';
  const counted = d.planes.filter((p) => p.counted);
  const inPlane = (plane) => d.hosts.filter((h) => h.plane === plane).length;
  const by = d.by_source;
  const onR7 = (by.both || 0) + (by.rapid7 || 0) + (by.rapid7_unlisted || 0) + (by.rapid7_elsewhere || 0);
  const stats = nxCveStats([['Affected', `${num(d.total)}${floor}`],
    ...counted.map((p) => [NX_PLANE_SHORT[p.plane] || p.plane, num(inPlane(p.plane))]),
    ['On Rapid7', num(onR7), `of ${num(d.total)}`]]);

  /* Why each host is counted: one bar, its parts named beneath. */
  const third = d.hosts.filter((h) => h.third_party).length;
  const why = Object.keys(NX_HOST_SRC).filter((k) => by[k]);
  const legend = why.map((k) => `<li><i class="s-${k}"></i><span>${esc(NX_HOST_SRC[k].label)}${k === 'version' && third
      ? ` <em>· ${third === by.version ? '' : `${num(third)} `}${esc(d.third_party.join(', '))} builds</em>` : ''}</span><b>${num(by[k])}</b></li>`).join('');
  const r7 = d.rapid7;
  const notes = [
    d.same_hosts_as.length && `Same ${num(d.total)} hosts as ${d.same_hosts_as.map(esc).join(', ')}: the banner's rows
      for them are one set of machines, not ${num(d.total * (d.same_hosts_as.length + 1))}.`,
    d.counted_at_resolve !== d.total && `The banner's ${num(d.counted_at_resolve)}${floor} was counted at the last
      re-resolve; today's data lists ${num(d.total)}. The next refresh brings them together.`,
    r7 && r7.unnamed && r7.unnamed.total > r7.unnamed.named && `At least: Rapid7 counts ${num(r7.unnamed.total)} hosts with
      this CVE but names ${num(r7.unnamed.named)}, so up to ${num(r7.unnamed.total - r7.unnamed.named)} more may be among
      those it did not name.`,
  ].filter(Boolean).map((t) => `<p class="nx-dnote">${t}</p>`).join('');
  const summary = why.length ? `<div class="dsec nx-cvwhy">
      <p class="nx-cvlabel">Why each host is counted</p>
      <div class="nx-cvbar" aria-hidden="true">${why.map((k) => `<i class="s-${k}" style="flex:${by[k]}"></i>`).join('')}</div>
      <ul class="nx-cvlegend">${legend}</ul>${notes}</div>` : (notes ? `<div class="dsec">${notes}</div>` : '');

  /* The hosts, as a table: who, what is installed, and what says so. */
  const tag = (on, cls, label) => (on ? `<span class="nx-evtag${cls}">${label}</span>` : '');
  const hostRows = [...d.hosts].sort(nxHostOrder).map((h) => {
    const src = NX_HOST_SRC[h.source] || {};
    const seen = nxAgo(h.last_scanned_at);
    return `<div class="nx-hrow" role="row">
      <div role="cell"><span class="nx-hname">${nxHostName(h.hostname)}</span>
        <span class="nx-hsub">${esc(nxCap(NX_PLANE_SHORT[h.plane] || h.plane))}${seen ? ` · ${esc(seen)}` : ''}</span></div>
      <div role="cell">${h.source === 'rapid7_unlisted' ? '<span class="nx-hsub">Not in the software inventory</span>'
        : h.source === 'rapid7_elsewhere' ? `<span class="nx-hsub">In ${esc(h.product || 'other software')}, by Rapid7's check</span>` : `
        ${h.version ? `<span class="nx-hver">${nxVersion(h.version)}</span>` : '<span class="nx-hsub">Version not recorded</span>'}
        ${h.product || h.third_party ? `<span class="nx-hsub">${esc(h.product || '')}${h.third_party ? ` · ${esc(h.third_party)} build` : ''}</span>` : ''}`}
        ${h.release_ended ? `<span class="nx-heol">${esc(h.release_ended)}</span>` : ''}</div>
      <div role="cell" class="nx-hev">${tag(src.version, '', 'Version')}${tag(src.rapid7, ' r7', 'Rapid7')}</div>
    </div>`;
  }).join('');
  const hosts = `<div class="dsec"><h4>Hosts <span>${num(d.total)}${floor}</span></h4>
    ${d.hosts.length ? `<div class="nx-dtable" role="table" aria-label="Affected hosts">
      <div class="nx-hrow nx-dhead" role="row"><div role="columnheader">Host</div><div role="columnheader">Installed</div>
        <div role="columnheader" class="nx-hev">Evidence</div></div>
      <div class="nx-hrows" role="rowgroup">${hostRows}</div></div>` : '<p class="nx-dline">No host is affected now.</p>'}</div>`;

  /* Rapid7's two feeds, each with the hosts it names. */
  const sweep = r7 && r7.feeds.find((f) => f.feed === 'sweep');
  const cleared = r7 ? [...new Map(r7.feeds.flatMap((f) => f.hosts)
    .filter((h) => h.board && h.board !== 'affected').map((h) => [h.hostname, h])).values()] : [];
  const rapid7 = r7 ? `<div class="dsec"><h4>Rapid7's view <span>${num(r7.hosts)}</span></h4>
      <p class="nx-dline"><span class="nx-cvlabel">Check</span> ${r7.checks.length ? r7.checks.map(esc).join('; ') : 'No Rapid7 check names this CVE in the sweep.'}</p>
      <div class="nx-dtable" role="table" aria-label="Rapid7's feeds">
        <div class="nx-frow nx-dhead" role="row"><div role="columnheader">Feed</div><div role="columnheader">As of</div>
          <div role="columnheader" class="num">Hosts</div></div>
        ${r7.feeds.map((f) => `<div class="nx-frow" role="row">
          <div role="cell"><span class="nx-hname">${esc((NX_FEED[f.feed] || [f.feed])[0])}</span><span class="nx-hsub">${esc((NX_FEED[f.feed] || ['', ''])[1])}</span></div>
          <div role="cell">${esc(nxWhen(f.at))}</div><div role="cell" class="num">${num(f.hosts.length)}</div></div>
          ${f.hosts.length ? `<div class="nx-fnames">${nxNames(f.hosts)}</div>` : ''}`).join('')}
      </div>
      ${cleared.length ? `<p class="nx-dnote warn">Rapid7 reports ${num(cleared.length)} ${cleared.length === 1 ? 'host' : 'hosts'} the
        board does not count as affected (marked above). The accuracy check (Collection page) reviews KEV CVEs where the two disagree.</p>` : ''}
      <p class="nx-dnote">Why the CVE lookup can show fewer: it answers from the console sweep alone${sweep ? `, so it says ${num(sweep.hosts.length)}` : ''}.
        The board reads both feeds, and counts a host Rapid7 reports where the version could not settle it.</p>
    </div>` : `<div class="dsec"><h4>Rapid7's view</h4><p class="nx-dline">No Rapid7 data recent enough to compare.</p></div>`;

  /* The Analyst page's findings: one per CVE per plane. */
  const also = (b) => [b.unknown && `${num(b.unknown)} version unknown`, b.unsupported && `${num(b.unsupported)} unsupported release`,
    b.absent && `${num(b.absent)} not affected`].filter(Boolean).join(' · ');
  const findings = `<div class="dsec"><h4>Findings <span>${num(d.planes.length)}</span></h4>
      <p class="nx-dline">The Queue keeps one finding per CVE per plane: these ${num(d.planes.length)}${d.same_hosts_as.length
        ? `, and ${num(d.planes.length * d.same_hosts_as.length)} more for ${d.same_hosts_as.map(esc).join(', ')} on the same hosts` : ''}.</p>
      <div class="nx-dtable" role="table" aria-label="Findings">
        ${d.planes.map((p) => `<div class="nx-prow" role="row">
          <div role="cell"><span class="nx-hname">${esc(NX_PLANE[p.plane] || p.plane)}</span>
            <span class="nx-hsub">${esc(nxCap(p.confidence))} · ${esc(p.state === 'open' ? 'undecided' : String(p.state || '').replace(/_/g, ' '))}${also(p.buckets) ? ` · also matched ${esc(also(p.buckets))}` : ''}</span>
            ${p.counted ? '' : '<span class="nx-hsub nx-warn">Not in the banner</span>'}</div>
          <div role="cell" class="num"><b>${num(p.asset_count)}${p.is_floor ? '+' : ''}</b><span class="nx-hsub">hosts</span></div></div>`).join('')}
      </div></div>`;

  return `<div class="nx-cvd" data-cvh="${esc(d.cve_id)}">${nxCveHead(row, d.cve_id, counted.length)}
    ${stats}<div class="dsec nx-reach"></div>${summary}${hosts}${rapid7}${findings}</div>`;
}

async function nxCveDrawer(row, rows) {
  const seq = ++nxCveSeq;
  const drawer = $('#drawer');
  openDrawer(nxCveSkeleton(row));
  /* Other banner rows of the same product: which are on exactly these hosts. */
  const others = rows.filter((r) => r.cve_id !== row.cve_id && r.product === row.product).map((r) => r.cve_id);
  let d;
  try {
    d = await api(`/api/cve/${encodeURIComponent(row.cve_id)}/hosts${others.length ? `?compare=${encodeURIComponent(others.join(','))}` : ''}`);
  } catch (e) {
    const box = seq === nxCveSeq && $(`[data-cvh="${CSS.escape(row.cve_id)}"] .loading`, drawer);
    if (box) box.outerHTML = `<p class="dmsg">Could not list the hosts: ${esc(e.message || String(e))}</p>`;
    return;
  }
  /* Closed, or something else opened in the drawer meanwhile: leave it be. */
  if (seq !== nxCveSeq || !drawer.classList.contains('open') || !$(`[data-cvh="${CSS.escape(row.cve_id)}"]`, drawer)) return;
  openDrawer(nxCveBody(row, d));
  if (d.hosts.length) nxReach($('.nx-reach', drawer), d); else $('.nx-reach', drawer).remove();
  nxShareButton(drawer, d);
  $$('.nx-hrows', drawer).forEach((w) => clip(w, { height: 440, label: 'hosts', count: w.children.length }));
}

/* ------------------------------------------------------ time-range dropdown */

/* A row of time buttons shown as one dropdown (Intake, Analyst, Intel). The
   buttons stay in the page, hidden, and remain what the page listens to: the
   dropdown clicks the matching one, and follows whichever is pressed, so the
   page's own state, links and remembered choice keep working unchanged. */
function nxRangeSelect(row, select) {
  if (!row || !select) return;
  const btns = $$('button', row);
  select.innerHTML = btns.map((b, i) => `<option value="${i}">${esc(b.textContent.trim())}</option>`).join('');
  const sync = () => {
    const i = btns.findIndex((b) => b.getAttribute('aria-pressed') === 'true');
    if (i >= 0) select.value = String(i);
  };
  /* sync() after the click: a page still loading may ignore it, and then the
     dropdown must go back to what is really selected. */
  select.addEventListener('change', () => { const b = btns[Number(select.value)]; if (b) b.click(); sync(); });
  new MutationObserver(sync).observe(row, { subtree: true, attributes: true, attributeFilter: ['aria-pressed'] });
  sync();
}

/* The threat-intel pages' .filters rows: each run of buttons after a label
   becomes one segmented control, with its label kept beside it. Moved, not
   copied, so every listener the page bound still fires. */
function nxFilterBars(root = document) {
  $$('.filters', root).forEach((bar) => {
    if (bar.hasAttribute('data-nx-range')) return;
    let label = null;
    let run = [];
    const flush = () => {
      if (run.length > 1) {
        const seg = document.createElement('span');
        seg.className = 'nx-seg';
        seg.setAttribute('role', 'group');
        run[0].before(seg);
        run.forEach((b) => seg.appendChild(b));
        if (label) {
          seg.setAttribute('aria-label', label.textContent.trim());
          const unit = document.createElement('span');
          unit.className = 'nx-fgroup';
          seg.before(unit);
          unit.append(label, seg);
        }
      }
      label = null;
      run = [];
    };
    [...bar.children].forEach((c) => {
      if (c.matches('.flabel, .tglabel')) { flush(); label = c; }
      else if (c.tagName === 'BUTTON' && !c.matches('.sclear')) run.push(c);
      else flush();
    });
    flush();
  });
}

/* ------------------------------------------------------ accuracy banner

   The Wall's numbers are only as good as the last accuracy check: whether the
   board still agrees with Rapid7, and could be compared at all. Said here only
   when it is worth reading - the check is not green, failed, or is older than
   a day and a bit - and silent when all is well. Markup: _look.html
   accuracy_banner(); the detail is the Collection page's panel. */
const NX_ACC_STALE_H = 26;
async function nxAccuracyBanner() {
  const box = $('#acc-banner');
  let d;
  try { d = await api('/api/accuracy-check'); } catch (e) { console.error(e); return; }
  const reasons = [];
  let level = d.attention === 'red' ? 'red' : 'amber';
  if (d.last_attempt) {
    level = 'red';
    reasons.push(`the last accuracy check failed: ${d.last_attempt.error || d.last_attempt.status}`);
  }
  if (!d.ran) {
    reasons.push('the accuracy check has not run yet');
  } else {
    if (d.attention && d.attention !== 'green') {
      reasons.push(...((d.attention_reasons || []).length ? d.attention_reasons : [`accuracy check ${d.attention}`]));
    }
    const hours = d.finished_at ? (Date.now() - Date.parse(d.finished_at)) / 3.6e6 : Infinity;
    if (hours > NX_ACC_STALE_H) {
      reasons.push(Number.isFinite(hours) ? `the last accuracy check was ${Math.round(hours)} hours ago`
        : 'the last accuracy check has no finish time');
    }
  }
  if (!reasons.length) return;
  box.dataset.level = level;
  $('#acc-word').textContent = level === 'red' ? 'Check the numbers' : 'Worth a look';
  $('#acc-text').textContent = reasons.slice(0, 3).join(' · ');
  box.hidden = false;
}

/* The last full refresh went wrong.
   Red when a step failed or a scheduled refresh is overdue, amber when one
   only warned or was skipped. Hidden by its close button until the problem
   CHANGES -- a new run, or a different set of failures -- so it cannot be
   dismissed once and then miss tomorrow's breakage. */
async function nxRefreshAlert() {
  const box = $('#refresh-alert');
  let d;
  try { d = await api('/api/run/alert'); } catch (e) { console.error(e); return; }
  if (!d.level) return;
  const names = (rows) => rows.map((r) => r.label).join(', ');
  const bits = [];
  if (d.overdue_hours) bits.push(`no full refresh has finished in ${d.overdue_hours} hours`);
  if (d.failed.length) {
    const one = d.failed.length === 1 && d.failed[0].error ? ` (${d.failed[0].error})` : '';
    bits.push(`${d.failed.length === 1 ? 'a step' : `${d.failed.length} steps`} failed: ${names(d.failed)}${one}`);
  }
  if (d.warnings.length) bits.push(`warnings from ${names(d.warnings)}`);
  if (d.skipped.length) bits.push(`skipped: ${names(d.skipped)}`);
  const key = `nx-refalert:${d.run_id}:${d.level}:${bits.join('|')}`;
  if (nxStore.get('nx-refalert', null) === key) return;          /* storage off: shown */
  box.dataset.level = d.level === 'red' ? 'red' : 'amber';
  $('#refalert-word').textContent = d.level === 'red' ? 'Refresh problem' : 'Refresh warning';
  const when = d.finished_at ? ` (last refresh ${new Date(d.finished_at + (/[zZ]|[+-]\d\d:?\d\d$/.test(d.finished_at) ? '' : 'Z'))
    .toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })})` : '';
  const text = bits.join(' · ') + when;
  $('#refalert-text').textContent = text.length > 320 ? text.slice(0, 319) + '…' : text;
  $('#refalert-text').title = text;
  $('#refalert-x').addEventListener('click', () => {
    box.hidden = true;
    nxStore.set('nx-refalert', key);
  });
  box.hidden = false;
}

document.addEventListener('DOMContentLoaded', () => {
  nxFilterBars();
  nxRangeSelect($('[data-nx-range]'), $('.nx-range'));
  if ($('#kev')) nxKevBanner();
  if ($('#acc-banner')) nxAccuracyBanner();
  if ($('#refresh-alert')) nxRefreshAlert();
});

/* ------------------------------------------------------ drawer sections */

/* A strip of the side drawer's sections under its title, to jump between
   them, with the one in view marked as you scroll -- the reference's panel
   tabs, but every section stays on the page (nothing is hidden behind a tab).
   Built whenever a drawer opens with three or more titled sections. */
(function drawerNav() {
  const drawer = $('#drawer');
  if (!drawer) return;
  const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  function build() {
    if ($('.nx-dnav', drawer)) return;
    const secs = $$('.dsec', drawer).filter((s) => $('h4', s));
    if (secs.length < 3) return;
    const nav = document.createElement('nav');
    nav.className = 'nx-dnav';
    nav.setAttribute('aria-label', 'Sections in this panel');
    /* A section may name itself for the strip (data-nav), so six fit one line. */
    nav.innerHTML = secs.map((s, i) => `<button type="button" data-i="${i}">${esc(s.dataset.nav || $('h4', s).textContent.trim().replace(/[—–-]\s.*$/, '').slice(0, 32))}</button>`).join('');
    secs[0].before(nav);
    nav.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-i]');
      if (!b) return;
      const sec = secs[Number(b.dataset.i)];
      drawer.scrollTo({ top: sec.offsetTop - nav.offsetHeight - 8, behavior: smooth ? 'smooth' : 'auto' });
    });
    const spy = () => {
      const y = drawer.scrollTop + nav.offsetHeight + 16;
      let cur = 0;
      secs.forEach((s, i) => { if (s.offsetTop <= y) cur = i; });
      /* Short last sections never reach the top: at the end, the last is in view. */
      if (drawer.scrollTop > 0 && drawer.scrollTop + drawer.clientHeight >= drawer.scrollHeight - 4) cur = secs.length - 1;
      $$('button', nav).forEach((b, i) => b.setAttribute('aria-current', String(i === cur)));
    };
    drawer.addEventListener('scroll', spy, { passive: true });
    spy();
  }
  new MutationObserver(build).observe(drawer, { childList: true });
})();


/* ---------------------------------------------- detail as a pop-out panel */

/* An opened row's detail shown as a panel on the right of the page, the way
   the Rapid7 console opens a selected row. The detail stays where the page draws it
   -- the <tr class="vdetail"> under the row, rendered and wired by the page --
   and look.css lifts its .vpanel out of the table into a fixed panel. So every
   tab, filter, CSV export and list in it is the page's own and keeps working.
   This adds the panel's header: the row's title, the numbers from its row, and
   a close that presses the row's own caret.
   Laid out as the KEV banner's CVE drawer is, so the two read the same: the
   title, then the row's numbers as a
   row of figures, then the page's sections. Only the title and close stay put
   as the panel scrolls; the figures scroll away with the rest. */
(function detailPanels() {
  const head = (row, panel) => {
    const table = row.closest('table');
    const info = row.querySelector('td .vfind > div') || row.cells[0];
    const title = (info.firstElementChild || info).textContent.trim();
    /* The row's second line is several spans with separators between them;
       their text run together, so rebuild it from the parts. */
    const meta = info.children[1] ? [...info.children[1].childNodes]
      .map((n) => n.textContent.replace(/\s+/g, ' ').trim()).filter((t) => t && t !== '·').join(' · ').replace(/\s*·\s*/g, ' · ') : '';
    const ths = $$('thead tr:not([hidden]) th', table);
    const cells = [...row.cells].slice(1).map((td, i) => [
      ths[i + 1] ? ths[i + 1].textContent.replace(/[↑↓]/g, '').trim() : '', td.textContent.replace(/\s+/g, ' ').trim(),
    ]).filter(([label, value]) => label && value);
    /* A word ("unreviewed", "Critical") is set smaller than a figure, so a row
       of five still fits the panel. Hosts leads, as Affected does in the
       drawer; failing that, the first figure. */
    const hostsAt = cells.findIndex(([label]) => /^hosts$/i.test(label));
    const lead = hostsAt >= 0 ? hostsAt : Math.max(0, cells.findIndex(([, value]) => /\d/.test(value)));
    const stats = cells.map(([label, value], i) => `<div${i === lead ? ' class="lead"' : ''}><dt>${esc(label)}</dt>
      <dd${/[a-z]{3}/i.test(value) ? ' class="txt"' : ''}>${esc(value)}</dd></div>`).join('');
    const el = document.createElement('div');
    el.className = 'nx-panelhead';
    el.innerHTML = `<div class="nx-panelhead-top"><h2 title="${esc(title)}">${esc(title)}</h2>
        <button type="button" class="nx-iconbtn nx-panelclose" aria-label="Close this panel" title="Close (Esc)">${NX_CLOSE}</button></div>`;
    const fig = document.createElement('div');
    fig.className = 'nx-panelfig';
    fig.innerHTML = `${meta ? `<p class="nx-panelmeta">${esc(meta)}</p>` : ''}
      ${stats ? `<dl class="nx-cvstats nx-panelstats">${stats}</dl>` : ''}`;
    $('.nx-panelclose', el).addEventListener('click', (e) => {
      e.stopPropagation();
      closeRow(row);
    });
    panel.prepend(el, fig);
    panel.setAttribute('role', 'region');
    panel.setAttribute('aria-label', title);
    /* The page redraws the panel for its own tabs and filters: keep the reader's
       place for the same row rather than jumping back to the top. */
    const key = rowKey(row);
    if (key && key === kept.key && kept.top) panel.scrollTop = kept.top;
    kept.key = key;
    /* A rule under the title only once something has scrolled beneath it. */
    const stuck = () => el.classList.toggle('stuck', panel.scrollTop > 0);
    stuck();
    panel.addEventListener('scroll', () => { kept.top = panel.scrollTop; stuck(); }, { passive: true });
  };

  /* Close by pressing the row's own caret, then put focus on the caret the
     page re-rendered (the old one is gone once the page redraws). */
  const kept = { key: '', top: 0 };
  const rowKey = (row) => row.dataset.vid || row.dataset.id || row.dataset.gkey || '';
  function closeRow(row) {
    const key = rowKey(row);
    const caret = row.querySelector('.vcaret');
    if (!caret) return;
    caret.click();
    kept.key = '';
    kept.top = 0;
    const again = key && [...document.querySelectorAll('table.vt tr.vrow')].find((r) => rowKey(r) === key);
    (again ? again.querySelector('.vcaret') : caret).focus();
  }

  const sync = () => {
    const dets = $$('table.vt tr.vdetail');
    const was = document.body.classList.contains('nx-panel-open');
    document.body.classList.toggle('nx-panel-open', dets.length > 0);
    /* Slide in only when the panel opens, not each time the page redraws it. */
    if (!was && dets.length) {
      document.body.classList.add('nx-panel-entering');
      setTimeout(() => document.body.classList.remove('nx-panel-entering'), 260);
    }
    dets.forEach((det) => {
      const panel = $('.vpanel', det);
      const row = det.previousElementSibling;
      if (panel && row && row.matches('tr.vrow') && !$('.nx-panelhead', panel)) head(row, panel);
    });
  };

  document.addEventListener('DOMContentLoaded', () => {
    $$('table.vt tbody').forEach((tb) => new MutationObserver(sync).observe(tb, { childList: true, subtree: true }));
    sync();
  });

  /* Esc closes it, unless a dialog or the drawer is the thing on top. */
  /* Capture phase: decided before wall.js's own Esc closes the drawer, so one
     Esc closes the drawer (or a dialog) on top and leaves the panel open. */
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || document.querySelector('dialog[open], .drawer.open')) return;
    const row = $('table.vt tr.vrow.open');
    if (row && $('table.vt tr.vdetail')) closeRow(row);
  }, { capture: true });
})();


/* ------------------------------------------------------- the action queue */

/* One row per open action (score.py's ranking), as Posture's "Act on first"
   and the Queue page both draw it. The team is
   who the raising-to matrix sends it to: which team fixes it, not which of
   the security team is on it. */
function nxQueueRows(list) {
  if (!list.length) return '<div class="emptystate">Nothing on the queue.</div>';
  return list.map((q) => `
    <div class="qrow${q.hot ? ' hot' : ''}">
      <span class="pri ${esc(String(q.priority).toLowerCase())}">${esc(q.priority)}</span>
      <div>
        <div class="qtitle" title="${esc(q.title)}">${esc(q.title)}</div>
        <div class="qmeta">${esc(q.detail || '')}${q.raise_with
          ? ` · <span class="vflag" title="Who the raising-to matrix sends this estate's issues to">raise with ${esc(q.raise_with)}</span>` : ''}${q.url
          ? ` · <a class="src" href="${esc(q.url)}" target="_blank" rel="noopener">${esc(q.source_label || 'source')} &#8599;</a>` : ''}</div>
      </div>
      <div class="qage">${fmtAge(q.age_days)}</div>
    </div>`).join('');
}


/* ----------------------------------------------------------- trend charts */

/* Posture's trend cards, after Rapid7's "New vs. Remediated"
   card, kept in our own colours: several series in one chart
   (the first filled, the rest lines with their own marker shape), gridlines
   and dates, and a hover -- or the arrow keys -- that snaps to the nearest
   point, brings its series forward and says the date, the value and the
   change since the period began. The legend switches a series off and on.

   el: the chart box. cfg: { dates: [iso], series: [{ name, color, vals:
   [number|null], marker }], h, unit ('%' or ''), betterDown, label, empty }.
   Drawn in real pixels, so markers stay round; redrawn when the box resizes
   (the Expand dialog, the rail opening). */
const nxcF = (v) => (+v).toFixed(1);
const NXC_SHAPE = {
  circle: (x, y, r) => `<circle cx="${nxcF(x)}" cy="${nxcF(y)}" r="${nxcF(r)}"/>`,
  diamond: (x, y, r) => `<path d="M${nxcF(x)} ${nxcF(y - r * 1.3)}L${nxcF(x + r * 1.3)} ${nxcF(y)}L${nxcF(x)} ${nxcF(y + r * 1.3)}L${nxcF(x - r * 1.3)} ${nxcF(y)}Z"/>`,
  square: (x, y, r) => `<rect x="${nxcF(x - r)}" y="${nxcF(y - r)}" width="${nxcF(r * 2)}" height="${nxcF(r * 2)}" rx="1.5"/>`,
  triangle: (x, y, r) => `<path d="M${nxcF(x)} ${nxcF(y - r * 1.25)}L${nxcF(x + r * 1.2)} ${nxcF(y + r)}L${nxcF(x - r * 1.2)} ${nxcF(y + r)}Z"/>`,
};
/* Numbers in, always: a coordinate passed as a string turned x + r into
   "93.9" + "3.4" and broke the path. */
const NXC_MARK = Object.fromEntries(Object.entries(NXC_SHAPE).map(([k, f]) => [k, (x, y, r) => f(+x, +y, +r)]));
const NXC_ORDER = ['circle', 'diamond', 'square', 'triangle'];
const nxcMonths = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function nxcDay(iso, year) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso || '');
  return m ? `${Number(m[3])} ${nxcMonths[Number(m[2]) - 1]}${year ? ` ${m[1]}` : ''}` : '';
}
function nxcNice(lo, hi, n = 3, minSpan = 0) {
  /* A 0.1-point wobble must not draw as a cliff: the scale spans at least
     minSpan (2 points for a percentage, a fifth of the value for a count). */
  if (hi - lo < minSpan) { const mid = (hi + lo) / 2; lo = mid - minSpan / 2; hi = mid + minSpan / 2; }
  if (hi === lo) { hi += 1; lo = Math.max(0, lo - 1); }
  const pad = (hi - lo) * 0.18;
  const min0 = lo >= 0;
  lo -= pad; hi += pad;
  if (min0) lo = Math.max(0, lo);
  const raw = (hi - lo) / n, p = 10 ** Math.floor(Math.log10(raw)), f = raw / p;
  const step = (f < 1.5 ? 1 : f < 3 ? 2 : f < 7 ? 5 : 10) * p;
  lo = Math.floor(lo / step) * step; hi = Math.ceil(hi / step) * step;
  const ticks = [];
  for (let v = lo; v <= hi + step / 2; v += step) ticks.push(Math.round(v * 1e6) / 1e6);
  return { lo, hi, ticks };
}

function nxTrendChart(el, cfg) {
  if (!el) return;
  const fmt = (v) => (v == null ? '—' : cfg.unit === '%' ? `${Math.round(v * 10) / 10}%`
    : Math.abs(v) >= 10000 ? `${Math.round(v / 100) / 10}k` : num(Math.round(v)));
  const series = (cfg.series || []).map((s, i) => ({ marker: NXC_ORDER[i % NXC_ORDER.length], ...s }));
  const dates = cfg.dates || [];
  const usable = series.filter((s) => s.vals.filter((v) => v != null).length >= 2);
  if (!usable.length || dates.length < 2) {
    el.innerHTML = `<div class="nxc-empty">${esc(cfg.empty || 'Not enough history yet: one point per daily refresh')}</div>`;
    return;
  }
  /* A series marked `hidden` starts switched off (its key still shows, one
     click brings it back): servers out 30+ days are hundreds, endpoints past
     the cycle are tens, and on one axis the endpoints were a flat line. */
  const off = el._nxcOff || (el._nxcOff = new Set(series.filter((s) => s.hidden).map((s) => s.name)));
  const state = { i: null, s: 0 };
  /* Points sit at their date, not evenly by index: daily snapshots have gaps
     (laptop off, weekends), and evenly spaced they drew a week's jump as one
     day's. Index spacing only if a date will not parse. */
  const ts = dates.map((d) => Date.parse(`${String(d).slice(0, 10)}T00:00:00Z`));
  const timed = ts.every(Number.isFinite) && ts[ts.length - 1] > ts[0];

  function draw() {
    const W = Math.max(240, el.clientWidth || 600), H = cfg.h || 150;
    const M = { l: 44, r: 14, t: 12, b: 26 };
    const iw = W - M.l - M.r, ih = H - M.t - M.b;
    const live = series.filter((s) => !off.has(s.name));
    const all = live.flatMap((s) => s.vals.filter((v) => v != null));
    const vmax = all.length ? Math.max(...all) : 1;
    const { lo, hi, ticks } = nxcNice(all.length ? Math.min(...all) : 0, vmax, 3,
      cfg.unit === '%' ? 2 : Math.abs(vmax) * 0.2);
    const X = (i) => M.l + (dates.length === 1 ? iw / 2
      : timed ? ((ts[i] - ts[0]) / (ts[ts.length - 1] - ts[0])) * iw : (i / (dates.length - 1)) * iw);
    const nearest = (x) => {
      let best = 0, bd = Infinity;
      for (let i = 0; i < dates.length; i += 1) { const dd = Math.abs(X(i) - x); if (dd < bd) { bd = dd; best = i; } }
      return best;
    };
    const Y = (v) => M.t + ih - ((v - lo) / ((hi - lo) || 1)) * ih;
    const n = dates.length;
    const showMarks = n <= 45;
    const xIdx = n <= 2 ? [0, n - 1] : [0, nearest(M.l + iw / 3), nearest(M.l + (2 * iw) / 3), n - 1];
    const multi = live.length > 1;

    const grid = ticks.map((t) => `<line class="nxc-grid" x1="${M.l}" x2="${W - M.r}" y1="${Y(t).toFixed(1)}" y2="${Y(t).toFixed(1)}"/>
      <text class="nxc-ylab" x="${M.l - 8}" y="${(Y(t) + 4).toFixed(1)}" text-anchor="end">${esc(fmt(t))}</text>`).join('');
    const xl = [...new Set(xIdx)].map((i, k, arr) => `<text class="nxc-xlab" x="${X(i).toFixed(1)}" y="${H - 6}"
      text-anchor="${k === 0 ? 'start' : k === arr.length - 1 ? 'end' : 'middle'}">${esc(nxcDay(dates[i]))}</text>`).join('');

    const paths = series.map((s, si) => {
      if (off.has(s.name)) return '';
      /* A day the source did not report is a gap: the line stops and a faint
         dashed bridge joins the two sides, so it never reads as a zero. */
      let d = '', bridge = '', all = '', started = false, first = null, last = null;
      s.vals.forEach((v, i) => {
        if (v == null) { started = false; return; }
        const pt = `${X(i).toFixed(1)} ${Y(v).toFixed(1)}`;
        if (!started && last != null) bridge += `M${X(last).toFixed(1)} ${Y(s.vals[last]).toFixed(1)}L${pt}`;
        d += `${started ? 'L' : 'M'}${pt}`;
        all += `${all ? 'L' : 'M'}${pt}`;
        started = true;
        if (first == null) first = i;
        last = i;
      });
      const isPrimary = si === 0;
      const area = isPrimary && first != null
        ? ['nxcg', 'nxcd'].map((id) => `<path class="nxc-area" d="${all}L${X(last).toFixed(1)} ${M.t + ih}L${X(first).toFixed(1)} ${M.t + ih}Z" fill="url(#${id}-${el.id || 'c'})"${
          id === 'nxcd' ? ` mask="url(#nxcm-${el.id || 'c'})"` : ''}/>`).join('') : '';
      const marks = s.vals.map((v, i) => (v == null || (!showMarks && i !== last) ? ''
        : NXC_MARK[s.marker](X(i).toFixed(1), Y(v).toFixed(1), i === last ? 3.6 : 2.6))).join('');
      const dim = multi && state.i != null && state.s !== si ? ' is-dim' : '';
      return `<g class="nxc-s${isPrimary ? ' is-primary' : ''}${dim}" style="--c:${s.color}">${area}
        <path class="nxc-line" d="${d}"/>${bridge ? `<path class="nxc-bridge" d="${bridge}"/>` : ''}<g class="nxc-marks">${marks}</g></g>`;
    }).join('');

    let hover = '';
    if (state.i != null) {
      const s = series[state.s];
      const v = s && s.vals[state.i];
      if (v != null) {
        hover = `<line class="nxc-guide" x1="${X(state.i).toFixed(1)}" x2="${X(state.i).toFixed(1)}" y1="${M.t}" y2="${M.t + ih}"/>
          <g class="nxc-hot" style="--c:${s.color}">${NXC_MARK[s.marker](X(state.i).toFixed(1), Y(v).toFixed(1), 9)}</g>
          <g class="nxc-hotdot" style="--c:${s.color}">${NXC_MARK[s.marker](X(state.i).toFixed(1), Y(v).toFixed(1), 4.6)}</g>`;
      }
    }

    const gid = `nxcg-${el.id || 'c'}`;
    el.innerHTML = `<div class="nxc" tabindex="0" role="img" aria-label="${esc(cfg.label || 'trend')}. Use the arrow keys to read each point.">
      <svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">
        <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="${series[0].color}" stop-opacity=".32"/><stop offset="1" stop-color="${series[0].color}" stop-opacity="0"/></linearGradient>
          <pattern id="nxcd-${el.id || 'c'}" width="4" height="4" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r=".65" fill="${series[0].color}" fill-opacity=".55"/></pattern>
          <linearGradient id="nxcf-${el.id || 'c'}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
          <mask id="nxcm-${el.id || 'c'}" maskUnits="userSpaceOnUse" x="0" y="0" width="${W}" height="${H}"><rect x="0" y="${M.t}" width="${W}" height="${ih}" fill="url(#nxcf-${el.id || 'c'})"/></mask></defs>
        ${grid}${xl}${paths}${hover}
        <rect class="nxc-hit" x="${M.l}" y="${M.t}" width="${iw}" height="${ih}"/>
      </svg>
      <div class="nxc-tip" hidden></div>
    </div>
    ${series.length > 1 ? `<div class="nxc-legend">${series.map((s) => `<button type="button" class="nxc-key${off.has(s.name) ? ' is-off' : ''}"
      data-name="${esc(s.name)}" aria-pressed="${!off.has(s.name)}" style="--c:${s.color}">
      <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">${NXC_MARK[s.marker](7, 7, 4)}</svg>${esc(s.name)}</button>`).join('')}</div>` : ''}`;

    const box = $('.nxc', el), tipEl = $('.nxc-tip', el), hit = $('.nxc-hit', el);
    if (state.i != null) {
      const s = series[state.s], v = s && s.vals[state.i];
      if (v != null) {
        const startIdx = s.vals.findIndex((x) => x != null);
        const v0 = s.vals[startIdx];
        const d = v - v0;
        const good = cfg.betterDown === false ? d > 0 : d < 0;
        const chg = state.i === startIdx || !v0 && cfg.unit !== '%' ? ''
          : cfg.unit === '%' ? `${d > 0 ? '+' : ''}${Math.round(d * 10) / 10} pts`
            : `${d > 0 ? '+' : ''}${Math.round((d / v0) * 100)}%`;
        tipEl.innerHTML = `<div class="nxc-tdate">${esc(nxcDay(dates[state.i], true))}</div>
          <div class="nxc-tline"><svg width="12" height="12" viewBox="0 0 14 14" style="--c:${s.color}" aria-hidden="true">${NXC_MARK[s.marker](7, 7, 4)}</svg>
          ${esc(s.name)} <b>${esc(fmt(v))}</b></div>
          ${chg ? `<div class="nxc-tchg ${Math.abs(d) < 1e-9 ? '' : good ? 'better' : 'worse'}">${esc(chg)} since ${esc(nxcDay(dates[startIdx]))}</div>` : ''}`;
        tipEl.hidden = false;
        const x = X(state.i), y = Y(v);
        const tw = tipEl.offsetWidth, th = tipEl.offsetHeight;
        tipEl.style.left = `${Math.min(Math.max(4, x - tw / 2), W - tw - 4)}px`;
        tipEl.style.top = `${y - th - 14 < 0 ? y + 16 : y - th - 14}px`;
      }
    }

    const pick = (clientX, clientY) => {
      const r = hit.getBoundingClientRect();
      const i = nearest(M.l + ((clientX - r.left) / (r.width || 1)) * iw);
      const py = clientY - box.getBoundingClientRect().top;
      let best = state.s, bd = Infinity;
      series.forEach((s, si) => {
        if (off.has(s.name) || s.vals[i] == null) return;
        const dd = Math.abs(Y(s.vals[i]) - py);
        if (dd < bd) { bd = dd; best = si; }
      });
      if (i !== state.i || best !== state.s) { state.i = i; state.s = best; draw(); }
    };
    hit.addEventListener('pointermove', (e) => pick(e.clientX, e.clientY));
    hit.addEventListener('pointerdown', (e) => pick(e.clientX, e.clientY));
    box.addEventListener('pointerleave', () => { if (state.i != null) { state.i = null; draw(); } });
    box.addEventListener('keydown', (e) => {
      const k = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      const ks = { ArrowUp: -1, ArrowDown: 1 }[e.key];
      if (k) {
        e.preventDefault();
        if (state.s == null || off.has((series[state.s] || {}).name)) state.s = series.findIndex((s) => !off.has(s.name));
        state.i = state.i == null ? n - 1 : Math.max(0, Math.min(n - 1, state.i + k));
        draw(); $('.nxc', el).focus();
      } else if (ks && multi) {
        e.preventDefault();
        const on = series.map((s, si) => si).filter((si) => !off.has(series[si].name));
        state.s = on[(on.indexOf(state.s) + ks + on.length) % on.length];
        if (state.i == null) state.i = n - 1;
        draw(); $('.nxc', el).focus();
      } else if (e.key === 'Escape' && state.i != null) { state.i = null; draw(); }
    });
    box.addEventListener('blur', () => { if (state.i != null) { state.i = null; draw(); } });
    $$('.nxc-key', el).forEach((b) => b.addEventListener('click', () => {
      const name = b.dataset.name;
      if (off.has(name)) off.delete(name);
      else if (series.length - off.size > 1) off.add(name);   // never switch the last one off
      state.i = null;
      draw();
      const again = $(`.nxc-key[data-name="${CSS.escape(name)}"]`, el);
      if (again) again.focus();
    }));
  }

  draw();
  if (!el._nxcRO && window.ResizeObserver) {
    let w = el.clientWidth;
    el._nxcRO = new ResizeObserver(() => { if (Math.abs(el.clientWidth - w) > 2) { w = el.clientWidth; el._nxcDraw(); } });
    el._nxcRO.observe(el);
  }
  el._nxcDraw = draw;
}
