/* Shared helpers. No build step, no framework, no charting library -
   the charts are hand-drawn inline SVG, same as the reference demo. */

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const num = (n) => Number(n ?? 0).toLocaleString();

/* One CSV cell, quoted when it must be. Text starting = + - @ (or a tab/CR) is
   a formula to Excel, and these cells hold text from Rapid7, the inventory and
   analysts, so it gets a leading ' -- the rule the AI export already followed
   (app/core/ask_tools.py _cell). Numbers are
   left alone: -1 is a number, not a formula. */
const csvCell = (v) => {
  let s = v == null ? '' : String(v);
  if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

async function api(path, opts) {
  /* X-Requested-With on every mutating request, added HERE rather than at each
     call site. The server rejects a POST without it (see app/main.py), and the
     guard is only as good as its weakest caller -- half the POSTs on this side
     were already sending it by hand and half were not, which is exactly the
     state that makes somebody "fix" the server instead of the caller.
     A browser will not attach a custom header to a cross-site form, image or
     navigation, and a cross-site fetch that tried would need a CORS preflight
     we never answer. So the header's presence is the proof it came from us. */
  /* On reads too: a few GETs act (the console check logs in), and the header
     costs nothing on the rest. */
  opts = { ...opts, headers: { ...(opts && opts.headers), 'X-Requested-With': 'fetch' } };
  const r = await fetch(path, opts);
  if (!r.ok) {
    /* Carry the server's own explanation. "409" tells a reader nothing;
       "'pipeline' is already running. One refresh at a time." tells them
       exactly what to do next. */
    let detail = '';
    try { detail = (await r.json()).detail || ''; } catch { /* not JSON */ }
    throw new Error(detail || `${path} -> ${r.status}`);
  }
  return r.json();
}

/* ---------------------------------------------------------------- clock */

/* Started for EVERY page from the bottom of this file, and idempotent, so a
   page that wants a "last run" suffix just calls startClock(label) to set it.

   It used to be started by each page's own script, and three pages (Intel,
   Software, Freshness) never called it -- so the header read a time on eleven
   pages and "—" on those three, which looks like a page that failed to load.
   Calling it twice also used to start two timers. */
let _clockTimer = null;
let _clockLabel = '';

function startClock(runLabel) {
  const el = $('#clock');
  if (!el) return;
  /* Two lines, time over "last run" -- see .clock in style.css. Built once and
     then only the text changes, so the tick never re-lays-out the bar. */
  if (!$('.ck-time', el)) el.innerHTML = '<span class="ck-time"></span><span class="ck-run" hidden></span>';
  const time = $('.ck-time', el);
  if (runLabel !== undefined) {
    _clockLabel = runLabel || '';
    const run = $('.ck-run', el);
    run.textContent = _clockLabel ? `last run ${_clockLabel}` : '';
    run.hidden = !_clockLabel;
    fitNav();                     // the clock's width just changed
  }
  const p = (n) => String(n).padStart(2, '0');
  const tick = () => {
    const d = new Date();
    time.textContent = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  };
  tick();
  if (!_clockTimer) _clockTimer = setInterval(tick, 1000);
}

/* ---------------------------------------------------------------- nav fit */

/* The three nav groups share ONE row when they fit and stack when they do not.
   Decided by trying it and looking, not by a breakpoint: the breakpoint this
   replaced was measured by hand and went wrong every time something in the bar
   changed width -- a tab, the Wall's "last run" label, the CVE button -- and in
   the gap the strips wrapped inside themselves, which reads as broken. See the
   note on .navrow in style.css.

   Synchronous, so the class is settled before the bar is painted; re-run on
   resize, once the web fonts arrive (they change every tab's width), and
   whenever the clock's label changes. */
function fitNav() {
  const bar = $('.topbar');
  if (!bar) return;
  if (window.innerWidth <= 1180) { bar.classList.remove('navrow'); return; }
  bar.classList.add('navrow');
  const nav = $('.topnav', bar);
  const wrapped = $$('.tabs', bar).some((strip) => {
    const tabs = strip.children;
    return tabs.length > 1 && tabs[tabs.length - 1].offsetTop > tabs[0].offsetTop;
  });
  if (wrapped || (nav && nav.scrollWidth > nav.clientWidth + 1)) bar.classList.remove('navrow');
}

let _fitQueued = false;
window.addEventListener('resize', () => {
  if (_fitQueued) return;
  _fitQueued = true;
  requestAnimationFrame(() => { _fitQueued = false; fitNav(); });
});
if (document.fonts && document.fonts.ready) document.fonts.ready.then(fitNav);

/* ---------------------------------------------------------------- tooltip */

const tip = $('#tip');
function showTip(evt, html) {
  if (!tip) return;
  tip.innerHTML = html;
  tip.classList.add('on');
  const pad = 14;
  let x = evt.clientX + pad, y = evt.clientY + pad;
  const r = tip.getBoundingClientRect();
  if (x + r.width > window.innerWidth - 8) x = evt.clientX - r.width - pad;
  if (y + r.height > window.innerHeight - 8) y = evt.clientY - r.height - pad;
  tip.style.left = x + 'px';
  tip.style.top = y + 'px';
}
const hideTip = () => tip && tip.classList.remove('on');

function attachTip(el, fmt) {
  el.addEventListener('mousemove', (e) => showTip(e, fmt(el)));
  el.addEventListener('mouseleave', hideTip);
}

/* ---------------------------------------------------------------- sparkline */

function sparkline(el, series, opts = {}) {
  if (!el) return;
  if (!series || series.length < 2) {
    el.innerHTML = `<div class="axlab"><span>${esc(opts.emptyLabel || 'not enough history yet')}</span></div>`;
    return;
  }
  const w = 100, h = opts.h || 34, pad = 2;
  const min = Math.min(...series), max = Math.max(...series), span = (max - min) || 1;
  const pts = series.map((v, i) => [
    pad + (i / (series.length - 1)) * (w - pad * 2),
    h - pad - ((v - min) / span) * (h - pad * 2),
  ]);
  const line = pts.map((p) => `${p[0].toFixed(2)},${p[1].toFixed(2)}`).join(' ');
  const area = `${line} ${pts[pts.length - 1][0].toFixed(2)},${h} ${pts[0][0].toFixed(2)},${h}`;
  const col = opts.color || 'var(--viz)';

  /* The last point, twice: as the SVG circle (which the Reports PDF copies with
     the chart) and as a page dot over it. The SVG is stretched to its width, so
     on a wide chart the circle draws as a flat bar; the new look hides it and
     shows the round dot instead (look.css), the old look the reverse. */
  const last = pts[pts.length - 1];
  el.innerHTML = `<div class="spark"><svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"
      style="width:100%;height:${h}px" role="img" aria-label="${esc(opts.label || 'trend')}">
    <polygon points="${area}" fill="${col}" opacity="0.16"></polygon>
    <polyline points="${line}" fill="none" stroke="${col}" stroke-width="1.6"
      vector-effect="non-scaling-stroke" stroke-linejoin="round" stroke-linecap="round"></polyline>
    <circle cx="${last[0].toFixed(2)}" cy="${last[1].toFixed(2)}"
      r="2.6" fill="${col}" stroke="var(--surface)" stroke-width="1.4"
      vector-effect="non-scaling-stroke"></circle>
  </svg><span class="spark-dot" aria-hidden="true"
      style="left:${((last[0] / w) * 100).toFixed(2)}%;top:${last[1].toFixed(2)}px;background:${col}"></span></div>`;

  if (opts.tipFmt) {
    const svg = el.querySelector('svg');
    svg.style.cursor = 'crosshair';
    svg.addEventListener('mousemove', (e) => {
      const r = svg.getBoundingClientRect();
      const idx = Math.max(0, Math.min(series.length - 1,
        Math.round(((e.clientX - r.left) / r.width) * (series.length - 1))));
      showTip(e, opts.tipFmt(series[idx], idx));
    });
    svg.addEventListener('mouseleave', hideTip);
  }
}

/* ---------------------------------------------------------------- bars */

function barChart(el, rows, opts = {}) {
  if (!el) return;
  const max = Math.max(1, ...rows.map((r) => r.value));
  el.innerHTML = `<div class="bars">${rows.map((r) => `
    <div class="barrow" data-label="${esc(r.label)}" data-value="${r.value}"
         data-note="${esc(r.note || '')}">
      <div class="barlab"><span>${esc(r.label)}</span><b>${num(r.value)}</b></div>
      <div class="bartrack">
        <div class="barfill" style="width:${((r.value / max) * 100).toFixed(1)}%;
             background:${r.color || 'var(--viz)'}"></div>
      </div>
    </div>`).join('')}</div>`;

  $$('.barrow', el).forEach((row) =>
    attachTip(row, (e) => {
      const note = e.dataset.note;
      return `${esc(e.dataset.label)}<br>${num(e.dataset.value)}` + (note ? `<br>${esc(note)}` : '');
    }));
}

function stackTile(barEl, legendEl, data) {
  const total = data.reduce((a, b) => a + b.value, 0) || 1;
  if (barEl) {
    barEl.innerHTML = data.map((d) =>
      `<i style="width:${((d.value / total) * 100).toFixed(1)}%;background:${d.color}"
          title="${esc(d.label)}: ${num(d.value)}"></i>`).join('');
  }
  if (legendEl) {
    legendEl.innerHTML = data.map((d) =>
      `<div><span><span class="swatch" style="background:${d.color}"></span>${esc(d.label)}</span>
       <b>${num(d.value)}</b></div>`).join('');
  }
}

/* ---------------------------------------------------------------- drawer */

function openDrawer(html) {
  const drawer = $('#drawer');
  drawer.innerHTML = html;
  drawer.classList.add('open');
  drawer.setAttribute('aria-hidden', 'false');
  $('#scrim').classList.add('open');
  const close = $('#dclose', drawer);
  if (close) {
    close.addEventListener('click', closeDrawer);
    close.focus();
  }
}

function closeDrawer() {
  const drawer = $('#drawer');
  if (!drawer) return;
  drawer.classList.remove('open');
  drawer.setAttribute('aria-hidden', 'true');
  $('#scrim').classList.remove('open');
  $$('#tbody tr').forEach((tr) => tr.setAttribute('aria-selected', 'false'));
}

document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
document.addEventListener('DOMContentLoaded', () => {
  const scrim = $('#scrim');
  if (scrim) scrim.addEventListener('click', closeDrawer);
});

/* ---------------------------------------------------------------- misc */

/* Shorten text for a row: cut at a word boundary, end with "…"
   and carry the full text as a tooltip, so nothing is cut mid-word or lost.
   Returns ESCAPED HTML -- use it in place of esc(), never inside it. Leading
   markdown ("## Source:") and the kernel CVE boilerplate are dropped first. */
const _SHORT_STRIP = /^(?:#+\s*[^\n]*?:\s*|In the Linux kernel, the following vulnerability has been resolved:\s*)/i;
function shortText(s, n = 140) {
  const t = String(s ?? '').replace(_SHORT_STRIP, '').replace(/\s+/g, ' ').trim();
  if (t.length <= n) return esc(t);
  let at = t.lastIndexOf(' ', n - 1);
  if (at < n * 0.6) at = n - 1;
  return `<span title="${esc(t)}">${esc(t.slice(0, at).replace(/[\s,;:.\-–—(]+$/, ''))}…</span>`;
}

/* One date style for the board: "21 Nov 2026" and
   "21 Nov 2026, 17:34". It had 2026-11-18, 21/11/2026, 17:02:12 and
   21 Nov, 17:34 on neighbouring pages. A stored time with no zone is UTC. */
function _asDate(v) {
  if (v instanceof Date) return v;
  const s = String(v ?? '');
  return new Date(/^\d{4}-\d\d-\d\dT/.test(s) && !/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? `${s}Z` : s);
}
/* "3 hosts", "1 host": a count with its noun, instead of "host(s)".
   `many` for irregular plurals. Not called `plural`: two page scripts
   declare their own, and a second declaration would kill those pages. */
function countOf(n, one, many) {
  return `${num(n)} ${Number(n) === 1 ? one : (many || `${one}s`)}`;
}

/* EPSS probability (0-1) as "45.6%", or "0.04%" under 1%. */
function fmtEpss(v) {
  const x = Number(v);
  if (v === null || v === undefined || v === '' || !Number.isFinite(x)) return '—';
  const pct = x * 100;
  return `${pct.toFixed(pct > 0 && pct < 1 ? 2 : 1)}%`;
}
/* CVSS to one decimal: "7.0", never "7" beside "7.8". */
function fmtCvss(v) {
  const x = Number(v);
  if (v === null || v === undefined || v === '') return '—';
  return Number.isFinite(x) ? x.toFixed(1) : String(v);
}

function fmtDate(v) {
  const d = _asDate(v);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}
function fmtStamp(v) {
  const d = _asDate(v);
  return Number.isNaN(d.getTime()) ? ''
    : `${fmtDate(d)}, ${d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`;
}

function fmtAge(days) {
  if (days <= 0) return 'new';
  return `<b>${days}d</b> open`;
}

/* Collapse a long list to a readable height, with an honest row count.
   Applied after content is rendered; does nothing when the list already fits. */
function clip(el, { height = 320, label = 'rows', count = null } = {}) {
  if (!el) return;
  const host = el.parentElement;
  if (!host) return;

  // Re-clipping after a re-render: drop the old button rather than bailing out,
  // or its "Show all N" keeps the count from the first render forever. Whether
  // the reader had expanded it is preserved - that is their choice, not state.
  const previous = host.querySelector('.cliptoggle');
  const wasExpanded = el.classList.contains('expanded');
  if (previous) previous.remove();
  el.classList.remove('clip', 'collapsed', 'expanded');

  el.style.setProperty('--clip-height', height + 'px');
  el.classList.add('clip', wasExpanded ? 'expanded' : 'collapsed');

  // Nothing to collapse if it already fits -- measured against the height the
  // list is actually collapsed to, which a stylesheet may scale (look.css does,
  // for its taller rows). Otherwise "Show all" appeared on a list showing all.
  const limit = wasExpanded ? height : (parseFloat(getComputedStyle(el).maxHeight) || height);
  if (!wasExpanded && el.scrollHeight <= limit + 8) {
    el.classList.remove('clip', 'collapsed');
    return;
  }

  // A wrapped table reports one child (the <table>), so count its rows. A grid
  // list wraps its rows deeper still, so callers pass the count explicitly.
  const body = el.querySelector('tbody');
  const total = count !== null ? count : (body ? body.rows.length : el.children.length);
  const btn = document.createElement('button');
  btn.className = 'cliptoggle';
  const setLabel = () => {
    btn.textContent = el.classList.contains('collapsed')
      ? `Show all ${total} ${label} ↓`
      : `Show fewer ↑`;
  };
  setLabel();
  btn.addEventListener('click', () => {
    el.classList.toggle('collapsed');
    el.classList.toggle('expanded');
    setLabel();
  });
  host.appendChild(btn);
}

function failTile(el, err) {
  if (!el) return;
  el.innerHTML = `<div class="failstate">Could not load — ${esc(err.message || err)}</div>`;
  console.error(err);
}

/* Every page gets a running clock; see startClock above. This file loads at the
   end of <body>, after #clock exists and before any page's own script. The nav
   is fitted after it, because the clock's width is part of what has to fit. */
startClock();
fitNav();
