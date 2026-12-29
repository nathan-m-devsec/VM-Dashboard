/* Vulnerability management — shared client layer.
   Loads after wall.js and uses its helpers ($, esc, num, openDrawer, clip,
   barChart, sparkline, attachTip). No framework, no build step, same as the
   threat-intel side.

   The data all comes from the Flask app mounted at /vmapi — the same JSON the
   previous single-file dashboard read. This file is the front end only. */

/* Must match MOUNT_PATH in app/vm_mount.py. */
const API_BASE = '/vmapi';

/* ---------------------------------------------------------------- fetching */

/* Requests IN FLIGHT, keyed by path, shared by every caller that asks while one
   is already running.

   Pages here load each tile independently -- deliberately not one Promise.all,
   so a single failing source cannot blank the others -- and two tiles that need
   the same source therefore each asked for it. Overview fetched the 143 KB
   Rapid7 asset list twice on every load, the server gzipped it twice.

   Only in-flight requests are shared, never finished ones: the entry is removed
   the moment the request settles, so a reload after a Refresh button always
   goes back to the server. And each caller gets its OWN parsed copy from the
   shared text -- sharing one object would let a tile that sorts in place
   reorder another tile's data, on whichever page that first happens. */
const _inflight = new Map();

async function vmGet(path) {
  let pending = _inflight.get(path);
  if (!pending) {
    pending = (async () => {
      /* The header on GETs too: the ones that query the console live refuse a
         request without it, so another site cannot set one off (vm/server.py,
         _require_fetch_header). */
      const r = await fetch(API_BASE + path, { headers: { 'X-Requested-With': 'fetch' } });
      if (!r.ok) {
        /* Flask returns {"error": "..."} — carry it. A bare 502 tells the reader
           nothing about whether to retry, reconnect the VPN, or go and look. */
        let detail = '';
        try { detail = (await r.json()).error || ''; } catch { /* not JSON */ }
        throw new Error(detail || `${path} → ${r.status}`);
      }
      return r.text();
    })().finally(() => _inflight.delete(path));
    _inflight.set(path, pending);
  }
  return JSON.parse(await pending);
}

/* Undo the server's compact device encoding (?compact=1 on the sweep routes).

   The server writes each finding's devices as [hostIx, pathIx, age_days,
   sinceIx] rows against shared tables, because the same ~1,200 hostnames were
   otherwise written out 376,413 times -- 46.6 MB of JSON for Patch Tuesday
   alone. This rebuilds `devices: [{host, path?, age_days, since}]` exactly as
   the uncompacted route sends it, so nothing that reads a finding has to know
   the encoding existed. `path` is left OFF when absent rather than set to null,
   matching the original rows.

   A payload without the marker passes through untouched: the server falls back
   to the full shape if a device ever carries a field it cannot encode. */
function decodeSweep(payload) {
  if (!payload || payload.encoding !== 'dev-tables-v1') return payload;
  const { hosts, paths, sinces } = payload.dev_tables;
  for (const v of payload.vulns || []) {
    v.devices = (v.dv || []).map(([h, p, age, si]) => {
      /* Key order and presence as the sweep wrote them: host, age_days, since,
         then path only where the console gave one. */
      const d = {};
      if (h >= 0) d.host = hosts[h];
      d.age_days = age;
      if (si >= 0) d.since = sinces[si];
      if (p >= 0) d.path = paths[p];
      return d;
    });
    delete v.dv;
  }
  delete payload.dev_tables;
  delete payload.encoding;
  return payload;
}

async function vmPost(path, body) {
  /* The Flask CSRF guard requires this header on every mutating request: a
     browser will not attach a custom header to a cross-site form or navigation,
     so its presence is the proof the request came from this page. */
  const r = await fetch(API_BASE + path, {
    method: 'POST',
    headers: { 'X-Requested-With': 'fetch', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || data.message || `${path} → ${r.status}`);
  return data;
}

/* ---------------------------------------------------------------- formatting */

const SEV_CLASS = { critical: 'sev-crit', severe: 'sev-sev', moderate: 'sev-mod' };

/* Severity chip. Always carries the word as well as the colour — house rule. */
function sevChip(sev) {
  const key = String(sev || '').toLowerCase();
  return `<span class="sev ${SEV_CLASS[key] || 'sev-low'}">${esc(sev || 'unrated')}</span>`;
}

/* Critical / severe / total as one cell. Zeroes are dimmed rather than hidden:
   "0 critical" is a real and useful reading, and a blank is not. */
function countCell(c, s, t) {
  const z = (n) => (Number(n) ? '' : ' style="opacity:.38"');
  return `<span class="cnt"><b class="c1"${z(c)}>${num(c)}</b><span class="sep">/</span>` +
    `<b class="c2"${z(s)}>${num(s)}</b><span class="sep">/</span>` +
    `<span class="c3">${num(t)}</span></span>`;
}

function riskCell(score, max) {
  const pct = max > 0 ? Math.max(2, Math.round((score / max) * 100)) : 0;
  const hot = score >= max * 0.6;
  return `<div class="riskcell"><span>${num(score)}</span>` +
    `<span class="risktrack"><span class="riskfill${hot ? ' hot' : ''}" style="width:${pct}%"></span></span></div>`;
}

/* Age of a vendor timestamp, measured against the moment the data was CAPTURED,
   not against now.

   These pages read a cache. If it was fetched 13 days ago, every host's
   "last assessed" is at least 13 days behind the clock -- but that is our
   refresh gap, not Rapid7 failing to scan. Measuring from now would mark the
   whole estate stale the moment the cache aged, which reports a problem with
   the wrong system. `asOf` is the snapshot time; without one we fall back to
   now and the reading degrades honestly rather than silently. */
function daysSince(iso, asOf) {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  const ref = asOf ? Date.parse(asOf) : Date.now();
  return Math.max(0, Math.floor(((Number.isNaN(ref) ? Date.now() : ref) - t) / 86400000));
}

function ageLabel(days, staleAfter) {
  if (days == null) return '<span class="vmono" style="opacity:.5">never</span>';
  const cls = staleAfter && days >= staleAfter ? ' stale' : '';
  return `<span class="vmono${cls}">${days}d</span>`;
}

/* "2 hours ago" beats a timestamp for the question actually being asked, which
   is "is this current enough to act on". The timestamp stays in the title. */
function freshLabel(iso) {
  if (!iso) return 'never fetched';
  const secs = (Date.now() - Date.parse(iso)) / 1000;
  if (Number.isNaN(secs)) return 'unknown';
  if (secs < 90) return 'just now';
  if (secs < 5400) return `${Math.round(secs / 60)} min ago`;
  if (secs < 172800) return `${Math.round(secs / 3600)} h ago`;
  return `${Math.round(secs / 86400)} d ago`;
}

function pct(n, d) { return d ? Math.round((n / d) * 100) : 0; }

/* ------------------------------------------------------------ coverage join */

/* "Patched by nothing" is stated in two places -- the Overview headline and the
   Coverage table -- so it is defined ONCE, here. Two implementations of the same
   phrase drift, and a front page that disagrees with the page it links to is
   worse than a front page with one fewer number on it. */

const shortName = (n) => String(n || '').split('.')[0].trim().toLowerCase();

/* A host as the pop-out panels show it: its own name, its domain after it in
   grey (look.js nxHostName, as the KEV drawer has it). Escaped either way. */
const vmHostName = (n) => (typeof nxHostName === 'function' ? nxHostName(n) : esc(n));

/* Collect every name a tool knows a machine by, as short lower-case names. */
function nameSet(list, keys) {
  const out = new Set();
  (list || []).forEach((d) => keys.forEach((k) => {
    const v = d[k];
    (Array.isArray(v) ? v : [v]).forEach((x) => { if (x) out.add(shortName(x)); });
  }));
  return out;
}

/* Which tool should be expected to manage this machine. A network switch is not
   a NinjaOne gap; calling one a gap trains people to ignore the column.

   `isServer` is still here and still used by the NinjaOne state map: servers are
   OUTSIDE NinjaOne's scope, so they must read "n/a" rather than "not managed".
   ManageEngine covers them, in a column of its own on Coverage. */
/* A laptop or desktop name makes a machine an endpoint whatever Linux it runs
   (ACMEIE-LAPXXX, and anything with "laptop" in its name). DemoUser-Laptop and
   AKM-Laptop run Linux with no Rapid7 type, so the OS alone called them
   servers. Only an OS that says "server"
   outranks the name. The Python twin is app/core/software_hostkind.py. */
const ENDPOINT_NAME = /^(acme[a-z]{2}[-_]?(lap|dsk)|.*laptop|.*macbook|.*imac\b)/i;
const endpointName = (a) => ENDPOINT_NAME.test(String(a.host_name || '').split('.')[0]);
const isEndpoint = (a) => !/server/i.test(a.os || '')
  && (/windows (10|11)|macos|mac os/i.test(a.os || '') || endpointName(a));
const isServer = (a) => /server|linux|ubuntu|red hat|centos|debian/i.test(a.os || '') && !isEndpoint(a);

/* An endpoint Rapid7 can see that Workplace IT is not managing, and that has not
   already been retired. Needs the NinjaOne inventory loaded to mean anything --
   callers must not render a zero from this while it is still arriving.

   Servers are deliberately NOT counted: they were never NinjaOne's job, so
   calling them a NinjaOne gap would be wrong. A server ManageEngine does not
   manage is counted separately, on Coverage. */
function isCoverageGap(a, { ninja, retired }) {
  const h = shortName(a.host_name);
  if (!h) return false;
  if (ninja.has(h) || retired.has(h)) return false;
  return isEndpoint(a);
}

/* ------------------------------------------------------------- view state */

/* Filters, sort and search that survive leaving the page.

   Keep each view's filters when navigating to a detail page and back. */
function viewState(pageKey, defaults) {
  const KEY = 'vm-view:' + pageKey;
  const state = { ...defaults };

  const fromUrl = new URLSearchParams(location.search);
  let used = false;
  for (const k of Object.keys(defaults)) {
    if (fromUrl.has(k)) { state[k] = coerce(defaults[k], fromUrl.get(k)); used = true; }
  }
  if (!used) {
    try {
      const saved = JSON.parse(sessionStorage.getItem(KEY) || 'null');
      if (saved) for (const k of Object.keys(defaults)) {
        if (k in saved) state[k] = coerce(defaults[k], saved[k]);
      }
    } catch { /* a blocked or corrupt store just means defaults */ }
  }

  function coerce(def, v) {
    if (typeof def === 'number') { const n = Number(v); return Number.isFinite(n) ? n : def; }
    if (typeof def === 'boolean') return v === true || v === 'true' || v === '1';
    return v == null ? def : String(v);
  }

  function persist() {
    const q = new URLSearchParams(location.search);
    for (const k of Object.keys(defaults)) {
      // Defaults stay out of the URL; a pristine view should not look filtered.
      if (String(state[k]) === String(defaults[k])) q.delete(k);
      else q.set(k, String(state[k]));
    }
    const qs = q.toString();
    /* window.history explicitly: a page that declares a top-level `let history`
       shadows the bare global for every script, and this line would then throw
       and take the caller's re-render down with it. */
    window.history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : ''));
    try { sessionStorage.setItem(KEY, JSON.stringify(state)); } catch { /* non-fatal */ }
  }

  return {
    all: state,
    get: (k) => state[k],
    set(patch) { Object.assign(state, patch); persist(); },
    /* Put the restored values back into the controls, so the page LOOKS like
       what it is showing. A restored filter the toolbar does not reflect is
       worse than no restore at all. */
    apply(map) {
      for (const [k, sel] of Object.entries(map)) {
        const el = typeof sel === 'string' ? $(sel) : sel;
        if (!el) continue;
        if (el.type === 'checkbox') el.checked = !!state[k];
        else el.value = state[k];
      }
      $$('[data-f]').forEach((b) => {
        const f = b.dataset.f;
        if (f in state) b.setAttribute('aria-pressed', String(String(b.dataset.v) === String(state[f])));
      });
    },
    reset() {
      Object.assign(state, defaults);
      try { sessionStorage.removeItem(KEY); } catch { /* non-fatal */ }
      window.history.replaceState(null, '', window.location.pathname);
    },
  };
}

/* ---------------------------------------------------------------- freshness */

/* Every VM page states how old its data is, at the top, before the data. A page
   that shows a stale number without saying it is stale is the failure mode this
   whole dashboard exists to avoid. */
/* MUST equal CACHE_TTL_HOURS in vm/server.py (a test checks). It was a bare 6 in
   both banners after the server moved to 26 for the daily schedule, so Exposure
   said "older than 6h -- refresh before relying on it" while Freshness, judging
   the same data by the server's 26, called it current. */
const VM_STALE_HOURS = 26;
/* A console sweep needs the VPN, so it gets a week: the budget the Collection
   page gives the other console step (app/routes/freshness.py, reconcile). */
const VM_SWEEP_STALE_HOURS = 24 * 7;
function freshBanner(el, fetchedAt, { staleHours = VM_STALE_HOURS, source = 'this view', manual = false } = {}) {
  if (!el) return;
  el.hidden = false;                 // see vmReserve(): the box is already there
  if (!fetchedAt) {
    el.className = 'vnote warn';
    el.innerHTML = `<b>No data cached for ${esc(source)} yet.</b> Nothing has been fetched, so ` +
      `this page is empty rather than reporting zero. Run a refresh to populate it.`;
    el.hidden = false;
    return;
  }
  const hrs = (Date.now() - Date.parse(fetchedAt)) / 3600000;
  const stale = !manual && hrs > staleHours;
  el.className = stale ? 'vnote warn' : 'vnote';
  el.innerHTML = `Data fetched <b>${freshLabel(fetchedAt)}</b> ` +
    `<span title="${esc(fetchedAt)}">(${esc(fmtStamp(fetchedAt))})</span>.` +
    (stale ? ` Older than ${staleHours}h — refresh before relying on it.` : '') +
    (manual ? ' This is a manual VPN-gated sweep, so "old" is expected, not a fault.' : '');
  el.hidden = false;
}

/* Hold the freshness banner's space from first paint.

   It used to be `hidden` until the data arrived, so every page visibly jumped
   as a one-line box appeared and pushed the KPIs and the table down. Same
   element, same padding, placeholder text -- the layout is settled before the
   fetch returns. */
function vmReserve(el) {
  if (!el) return;
  el.hidden = false;
  el.className = 'vnote';
  el.textContent = 'Checking how current this data is…';
}

/* ---------------------------------------------------------------- tables */

/* Sortable column headers. The table owns its data; this just reorders and
   re-renders, so sorting never re-fetches and never changes what is filtered. */
function sortable(table, state, render) {
  $$('th.sortable', table).forEach((th) => {
    th.addEventListener('click', () => {
      const key = th.dataset.key;
      if (state.key === key) state.dir = state.dir === 'desc' ? 'asc' : 'desc';
      else { state.key = key; state.dir = th.dataset.dir || 'desc'; }
      render();
    });
  });
}

/* A sortable header is a control, so it takes focus and answers Enter and Space
   as a click does (only a mouse could sort any table). Covers the
   tables above and the Software page's own data-sort headers. Headers are
   static markup, so doing it once on load reaches every one. */
function focusableHeaders(root = document) {
  $$('th.sortable, th[data-sort]', root).forEach((th) => {
    if (!th.hasAttribute('tabindex')) th.tabIndex = 0;
  });
}
document.addEventListener('DOMContentLoaded', () => focusableHeaders());
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const th = e.target instanceof Element ? e.target.closest('th.sortable, th[data-sort]') : null;
  if (!th || th !== e.target) return;
  e.preventDefault();               // Space would scroll the page
  th.click();
});

function markSort(table, state) {
  $$('th.sortable', table).forEach((th) => {
    const on = th.dataset.key === state.key;
    th.setAttribute('aria-sort', on ? (state.dir === 'desc' ? 'descending' : 'ascending') : 'none');
    const arrow = th.querySelector('.sarrow');
    if (arrow) arrow.textContent = on ? (state.dir === 'desc' ? '↓' : '↑') : '';
  });
}

function cmp(a, b, dir) {
  const s = a == null ? 1 : b == null ? -1
    : typeof a === 'number' && typeof b === 'number' ? a - b
      : String(a).localeCompare(String(b), 'en', { numeric: true });
  return dir === 'desc' ? -s : s;
}

/* Row cap with an honest footer. Never silently truncate: the count of what is
   hidden is the whole point, and "show all" must always be reachable. */
const ROW_CAP = 250;
/* `onShowAll` is a FUNCTION. It used to be a string of code put in an onclick=
   attribute, which a Content-Security-Policy refuses to run; one delegated
   listener now calls the current table's handler instead. */
let _showAll = null;
function capFooter(shown, total, onShowAll) {
  if (shown >= total) return '';
  _showAll = onShowAll;
  return `<div class="vmore">Showing ${num(shown)} of ${num(total)} —
    <button type="button" class="btn btn-quiet" style="padding:3px 9px" data-showall>show all ${num(total)}</button></div>`;
}
document.addEventListener('click', (e) => {
  if (_showAll && e.target.closest('[data-showall]')) _showAll();
});

/* ---------------------------------------------------------------- CSV */

function downloadCSV(filename, headers, rows) {
  // csvCell (static/wall.js) quotes, and defuses a cell Excel would run.
  const csv = [headers.map(csvCell).join(','),
               ...rows.map((r) => r.map(csvCell).join(','))].join('\r\n');
  const url = URL.createObjectURL(new Blob([`﻿${csv}`], { type: 'text/csv;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Exported', filename, 'ok');
}

/* ------------------------------------------------------------ Excel export */

/* A small .xlsx writer, for exports that need one sheet per item (Sweeps,
   "Assets per solution"). No library: an .xlsx is a zip of a few
   XML files, and the subset used here -- text and number cells, a bold header,
   frozen rows, column widths, an autofilter and links between sheets -- is a
   page of XML. The zip is stored, not compressed: a few thousand rows is a
   couple of megabytes at most.

   Every text cell is an inline string, never a formula, so a host name such as
   "=cmd|..." is shown as text and cannot run (the CSV exports defuse it in
   csvCell for the same reason).

   sheets: [{ name, cols: [widths], rows: [[cell...]], freeze: rowCount,
              filter: headerRowIndex (0-based), links: [{ r, c, sheet }] }]
   A cell is a string, a number, null, or { v, s } with s one of the STYLE keys. */
const XLSX_STYLE = { text: 0, head: 1, title: 2, note: 3, link: 4 };

function xlsxSheetName(raw, taken) {
  /* Excel: at most 31 characters, none of []:*?/\ , no leading or trailing
     apostrophe, unique ignoring case. */
  let n = String(raw || 'Sheet').replace(/[[\]:*?/\\]/g, '-').replace(/\s+/g, ' ').trim()
    .replace(/^'+|'+$/g, '').slice(0, 31).trim() || 'Sheet';
  let k = 2;
  const base = n;
  while (taken.has(n.toLowerCase())) { const sfx = ` (${k++})`; n = base.slice(0, 31 - sfx.length) + sfx; }
  taken.add(n.toLowerCase());
  return n;
}

function xlsxBlob(sheets) {
  /* XML 1.0 has no place for most control characters; a stray one in a host
     name would make Excel refuse the whole file. */
  const x = (s) => String(s).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F￾￿]/g, '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const col = (i) => { let s = ''; for (let n = i + 1; n > 0; n = Math.floor((n - 1) / 26)) s = String.fromCharCode(65 + ((n - 1) % 26)) + s; return s; };
  const quoted = (name) => `'${name.replace(/'/g, "''")}'`;

  const sheetXml = (sh) => {
    const rows = sh.rows || [];
    const width = Math.max(1, ...rows.map((r) => r.length));
    const body = rows.map((r, ri) => `<row r="${ri + 1}">${r.map((cell, ci) => {
      if (cell == null || cell === '') return '';
      const v = typeof cell === 'object' ? cell.v : cell;
      const s = typeof cell === 'object' ? (XLSX_STYLE[cell.s] || 0) : 0;
      if (v == null || v === '') return '';
      const ref = `${col(ci)}${ri + 1}`;
      const st = s ? ` s="${s}"` : '';
      return typeof v === 'number' && Number.isFinite(v)
        ? `<c r="${ref}"${st}><v>${v}</v></c>`
        : `<c r="${ref}"${st} t="inlineStr"><is><t xml:space="preserve">${x(v)}</t></is></c>`;
    }).join('')}</row>`).join('');
    const freeze = sh.freeze ? `<sheetViews><sheetView workbookViewId="0"${sh.selected ? ' tabSelected="1"' : ''}><pane ySplit="${sh.freeze}" topLeftCell="A${sh.freeze + 1}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`
      : `<sheetViews><sheetView workbookViewId="0"${sh.selected ? ' tabSelected="1"' : ''}/></sheetViews>`;
    const cols = (sh.cols || []).length ? `<cols>${sh.cols.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('')}</cols>` : '';
    const filter = sh.filter != null && rows.length > sh.filter + 1
      ? `<autoFilter ref="A${sh.filter + 1}:${col(width - 1)}${rows.length}"/>` : '';
    const links = (sh.links || []).length ? `<hyperlinks>${sh.links.map((l) =>
      `<hyperlink ref="${col(l.c)}${l.r + 1}" location="${x(`${quoted(l.sheet)}!A1`)}" display="${x(l.sheet)}"/>`).join('')}</hyperlinks>` : '';
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
      + `<dimension ref="A1:${col(width - 1)}${Math.max(1, rows.length)}"/>${freeze}<sheetFormatPr defaultRowHeight="15"/>${cols}<sheetData>${body}</sheetData>${filter}${links}`
      + '<pageMargins left="0.5" right="0.5" top="0.6" bottom="0.6" header="0.3" footer="0.3"/></worksheet>';
  };

  const files = [
    ['[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
      + '<Default Extension="xml" ContentType="application/xml"/>'
      + '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
      + '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
      + sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('')
      + '</Types>'],
    ['_rels/.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
      + '</Relationships>'],
    ['xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
      + `<sheets>${sheets.map((sh, i) => `<sheet name="${x(sh.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')}</sheets>`
      + (sheets.some((sh) => sh.filter != null) ? `<definedNames>${sheets.map((sh, i) => {
        const w = Math.max(1, ...(sh.rows || []).map((r) => r.length));
        return sh.filter != null && (sh.rows || []).length > sh.filter + 1
          ? `<definedName name="_xlnm._FilterDatabase" localSheetId="${i}" hidden="1">${x(`${quoted(sh.name)}!$A$${sh.filter + 1}:$${col(w - 1)}$${sh.rows.length}`)}</definedName>` : '';
      }).join('')}</definedNames>` : '')
      + '</workbook>'],
    ['xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('')
      + `<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`
      + '</Relationships>'],
    /* Styles, in XLSX_STYLE order: text, header (bold on grey, bottom rule),
       title (bold, larger), note (grey), link (blue, underlined). */
    ['xl/styles.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
      + '<fonts count="5"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font>'
      + '<font><b/><sz val="13"/><name val="Calibri"/></font><font><sz val="10"/><color rgb="FF6C757D"/><name val="Calibri"/></font>'
      + '<font><u/><sz val="11"/><color rgb="FF0B5CAD"/><name val="Calibri"/></font></fonts>'
      + '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
      + '<fill><patternFill patternType="solid"><fgColor rgb="FFE9ECEF"/><bgColor indexed="64"/></patternFill></fill></fills>'
      + '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
      + '<border><left/><right/><top/><bottom style="thin"><color rgb="FFADB5BD"/></bottom><diagonal/></border></borders>'
      + '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
      + '<cellXfs count="5"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
      + '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>'
      + '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
      + '<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
      + '<xf numFmtId="0" fontId="4" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
      + '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
      + '</styleSheet>'],
    ...sheets.map((sh, i) => [`xl/worksheets/sheet${i + 1}.xml`, sheetXml(sh)]),
  ];
  return new Blob([zipStore(files)], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
}

/* A zip with every entry stored (method 0): local headers, the data, the
   central directory, the end record. UTF-8 names (flag bit 11). */
function zipStore(files) {
  const enc = new TextEncoder();
  const table = zipStore.crc || (zipStore.crc = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  }));
  const crc32 = (b) => { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i += 1) c = table[(c ^ b[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
  const d = new Date();
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  const date = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  const parts = [], central = [];
  let offset = 0;
  for (const [name, text] of files) {
    const nameB = enc.encode(name), data = enc.encode(text), crc = crc32(data);
    const head = new DataView(new ArrayBuffer(30));
    [[0, 0x04034b50, 4], [4, 20, 2], [6, 0x0800, 2], [8, 0, 2], [10, time, 2], [12, date, 2], [14, crc, 4],
      [18, data.length, 4], [22, data.length, 4], [26, nameB.length, 2], [28, 0, 2]]
      .forEach(([o, v, n]) => (n === 4 ? head.setUint32(o, v, true) : head.setUint16(o, v, true)));
    const cen = new DataView(new ArrayBuffer(46));
    [[0, 0x02014b50, 4], [4, 20, 2], [6, 20, 2], [8, 0x0800, 2], [10, 0, 2], [12, time, 2], [14, date, 2],
      [16, crc, 4], [20, data.length, 4], [24, data.length, 4], [28, nameB.length, 2], [30, 0, 2], [32, 0, 2],
      [34, 0, 2], [36, 0, 2], [38, 0, 4], [42, offset, 4]]
      .forEach(([o, v, n]) => (n === 4 ? cen.setUint32(o, v, true) : cen.setUint16(o, v, true)));
    parts.push(new Uint8Array(head.buffer), nameB, data);
    central.push(new Uint8Array(cen.buffer), nameB);
    offset += 30 + nameB.length + data.length;
  }
  const cenSize = central.reduce((n, b) => n + b.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  [[0, 0x06054b50, 4], [4, 0, 2], [6, 0, 2], [8, files.length, 2], [10, files.length, 2], [12, cenSize, 4], [16, offset, 4], [20, 0, 2]]
    .forEach(([o, v, n]) => (n === 4 ? end.setUint32(o, v, true) : end.setUint16(o, v, true)));
  return new Blob([...parts, ...central, new Uint8Array(end.buffer)]);
}

function downloadBlob(filename, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Exported', filename, 'ok');
}

/* ---------------------------------------------------------------- toasts */

function toast(title, body, kind) {
  let host = $('.vtoasts');
  if (!host) {
    host = document.createElement('div');
    host.className = 'vtoasts';
    document.body.appendChild(host);
  }
  const el = document.createElement('div');
  el.className = `vtoast ${kind || ''}`;
  el.innerHTML = `<b>${esc(title)}</b>${esc(body || '')}`;
  host.appendChild(el);
  setTimeout(() => el.remove(), 6000);
}

/* ---------------------------------------------------------------- refresh */

/* One refresh button, wired to the Flask orchestrator. The server enforces a
   30-minute rate limit per source and returns 429 with the wait; that message is
   shown as-is rather than being re-worded into something vaguer. */
function wireRefresh(btn, source, onDone) {
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Refreshing…';
    try {
      const res = await vmPost(`/api/refresh?source=${encodeURIComponent(source)}`);
      if (res.refreshed) {
        toast('Refreshed', (res.results || []).map((r) => `${r.source}: ${num(r.count)}`).join(' · '), 'ok');
        if (onDone) await onDone();
      } else {
        toast('Not refreshed', res.message || 'Nothing to refresh.', 'err');
      }
    } catch (e) {
      toast('Refresh failed', e.message, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  });
}

/* ---------------------------------------------------------------- jsPDF */

/* Loaded on demand from /vmapi/vendor — bundled locally, never a CDN. */
let _pdfReady = null;
function loadPDF() {
  if (_pdfReady) return _pdfReady;
  const one = (src) => new Promise((res, rej) => {
    const s = document.createElement('script');
    s.src = API_BASE + src;
    s.onload = res;
    s.onerror = () => rej(new Error(`could not load ${src}`));
    document.head.appendChild(s);
  });
  _pdfReady = one('/vendor/jspdf.umd.min.js')
    .then(() => one('/vendor/jspdf.plugin.autotable.min.js'))
    .then(() => window.jspdf);
  return _pdfReady;
}

/* ---------------------------------------------------------------- errors */

function vmFail(el, err) {
  if (!el) return;
  el.innerHTML = `<div class="failstate panel"><b>Could not load this view.</b>
    <span class="hint">${esc(err.message || err)}</span></div>`;
  console.error(err);
}

/* --------------------------------------------------------- about this page

   Folds a page's standing explanation into an "About" button in its toolbar.

   The prose stays in the template as a normal element marked `.pageinfo`, so it
   is real content that exists without JavaScript and can be read by anything
   that ignores this. What this does is move it out of the reading path: the
   explanation is useful the first time and furniture every time after, and on a
   laptop it was taking roughly a fifth of the table it sat above.

   Opens on hover for a pointer, on click or Enter/Space for everyone, and stays
   open when it was opened deliberately -- a panel that vanishes because the
   mouse drifted is no use if you are reading it. */
function pageInfo({ label = 'About this page', into = '.vmbar', at = 'start' } = {}) {
  const src = document.querySelector('.pageinfo');
  const bar = document.querySelector(into);
  if (!src || !bar) return null;

  const wrap = document.createElement('span');
  wrap.className = 'infowrap';

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'infobtn';
  btn.id = 'pageinfo-btn';
  btn.setAttribute('aria-expanded', 'false');
  btn.setAttribute('aria-controls', 'pageinfo-pop');
  /* The age rides on the button itself. setFresh() fills it; until then it is
     empty rather than claiming a freshness nobody has checked. */
  btn.innerHTML = `<span class="i" aria-hidden="true">i</span>${esc(label)}` +
    '<span class="istat" hidden><span class="idot" aria-hidden="true"></span><span class="iage"></span></span>';

  const pop = document.createElement('div');
  pop.className = 'infopop';
  pop.id = 'pageinfo-pop';
  pop.hidden = true;
  pop.innerHTML = src.innerHTML;

  /* Freshness sits at the TOP of the panel, above the explanation: how old the
     data is outranks what the page is for. */
  const fresh = document.createElement('div');
  fresh.className = 'ifresh';
  fresh.hidden = true;
  pop.prepend(fresh);

  const hint = document.createElement('span');
  hint.className = 'ikey';
  hint.textContent = 'Esc to close';
  pop.appendChild(hint);

  src.remove();                       // its content now lives in the popout
  wrap.append(btn, pop);
  if (at === 'end') bar.append(wrap); else bar.prepend(wrap);

  let pinned = false;                 // opened by click/keyboard, not a passing cursor
  let hoverTimer = null;

  /* Keep it on screen: a popout anchored under a button near the right edge
     would otherwise run off the page with no way to scroll to it. */
  function place() {
    pop.classList.remove('right');
    const r = pop.getBoundingClientRect();
    if (r.right > document.documentElement.clientWidth - 12) pop.classList.add('right');
  }

  function open(pin) {
    if (pin) pinned = true;
    pop.hidden = false;
    btn.setAttribute('aria-expanded', 'true');
    place();
  }

  function close({ focus = false } = {}) {
    pinned = false;
    pop.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
    if (focus) btn.focus();
  }

  btn.addEventListener('click', () => (pop.hidden ? open(true) : close()));
  btn.addEventListener('mouseenter', () => { clearTimeout(hoverTimer); hoverTimer = setTimeout(() => open(false), 90); });
  wrap.addEventListener('mouseleave', () => { clearTimeout(hoverTimer); if (!pinned) close(); });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !pop.hidden) close({ focus: true });
  });
  document.addEventListener('click', (e) => {
    if (!pop.hidden && pinned && !wrap.contains(e.target)) close();
  });
  window.addEventListener('resize', () => { if (!pop.hidden) place(); });

  /* The freshness banner's content, split between the button and the panel.
     Same inputs and same staleness rule as freshBanner(), so a page that folds
     it in here and one that keeps the full-width box say the same thing. */
  function setFresh(fetchedAt, { source = 'this view', manual = false, staleHours = manual ? VM_SWEEP_STALE_HOURS : VM_STALE_HOURS } = {}) {
    const stat = btn.querySelector('.istat');
    const dot = btn.querySelector('.idot');
    const age = btn.querySelector('.iage');
    stat.hidden = false;
    fresh.hidden = false;

    if (!fetchedAt) {
      dot.className = 'idot bad';
      age.textContent = 'no data';
      btn.title = `No data cached for ${source} yet`;
      fresh.className = 'ifresh bad';
      fresh.innerHTML = `<b>No data cached for ${esc(source)} yet.</b> Nothing has been fetched, so ` +
        'this page is empty rather than reporting zero. Run a refresh to populate it.';
      return;
    }

    const hrs = (Date.now() - Date.parse(fetchedAt)) / 3600000;
    const stale = hrs > staleHours;
    dot.className = 'idot' + (stale ? ' warn' : ' ok');
    age.textContent = freshLabel(fetchedAt).replace(/^about /, '');
    btn.title = `Data fetched ${freshLabel(fetchedAt)} (${fmtStamp(fetchedAt)})`;
    fresh.className = 'ifresh' + (stale ? ' warn' : '');
    fresh.innerHTML = `Data fetched <b>${freshLabel(fetchedAt)}</b> ` +
      `<span title="${esc(fetchedAt)}">(${esc(fmtStamp(fetchedAt))})</span>.` +
      (stale ? ` Older than ${manual ? `${staleHours / 24} days: sweep again` : `${staleHours}h: refresh`} before relying on it.` : '') +
      (manual && !stale ? ' A sweep needs the VPN, so a few days old is normal.' : '');
  }

  return { open, close, setFresh };
}

/* ------------------------------------------------- endpoint vs server

   Which kind of machine a hostname belongs to, for the pages that let you look
   at one lane at a time.

   Use OS information when available and a hostname hint when it is missing.
   A missing endpoint hint cannot establish that a device is a server.
   Coverage uses the same classifiers. */
/* ENDPOINT_NAME is defined above, beside isEndpoint. */

function hostKind(host, osByHost) {
  const key = shortName(host);
  const os = osByHost && osByHost.get ? osByHost.get(key) : null;
  if (os) {
    if (isEndpoint({ os, host_name: host })) return 'endpoint';
    if (isServer({ os, host_name: host })) return 'server';
  }
  /* No OS on record. The name is weaker evidence, so it only ever promotes to
     endpoint -- it never concludes "server", which would dress a guess up as a
     finding. */
  const bare = String(host || '').split('.')[0];
  if (ENDPOINT_NAME.test(bare)) return 'endpoint';
  return os ? 'other' : 'unknown';
}

/* ------------------------------------------------------------- fixes */

/* Shared by the sweeps' Solutions view and the Exposure drawer's. */

/* Label and .vflag tint. Amber marks the kinds that are not a job to do as
   written: the right fix depends on something unknown, or there is none.
   The labels say who picks the job up; "Fix" on every row of a list of fixes
   said nothing, so the catch-all is "Other fix". */
const KINDS = {
  windows_update: ['Windows update'],
  upgrade_latest: ['Upgrade'],
  distro: ['Linux packages'],
  fix: ['Other fix'],
  several: ['Depends on version', 'q'],
  each: ['Per installed version'],
  edition_missing: ['No update for edition', 'q'],
  edition_unknown: ['Edition unknown', 'q'],
  none: ['No fix', 'q'],
};

/* The server spells a choice out in the title: "One of these, depending on the
   installed version: A; B; C". The row shows that lead quietly so the eye lands
   on the options, and the panel lists them one per line. */
const LEADS = {
  several: 'One of these, depending on the installed version: ',
  each: 'Needed for each installed version: ',
};
function splitTitle(g) {
  const lead = LEADS[g.kind];
  if (!lead || !String(g.title).startsWith(lead)) return { lead: '', rest: g.title, options: [] };
  const rest = g.title.slice(lead.length);
  return { lead: lead.trim(), rest, options: rest.split('; ') };
}

/* Rapid7's steps carry the vendor's download page as bare text; it is the one
   thing in the panel someone will click. Only http(s), escaped like the rest. */
function linkify(text) {
  return String(text || '').split(/(https?:\/\/[^\s<>"]+)/).map((part, i) => {
    if (i % 2 === 0) return esc(part);
    const [, url, tail] = part.match(/^(.*?)([.,;:)\]]*)$/);   // the sentence's full stop is not the URL's
    return `<a class="src" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>${esc(tail)}`;
  }).join('');
}

/* A KPI note clamped at two lines (vm.css, three lines) keeps its full text as a tooltip.
   A title the page set itself is left alone. */
function titleClampedNotes() {
  $$('.kpi .knote').forEach((n) => {
    if (n.title && !n.dataset.autoTitle) return;
    if (n.scrollHeight > n.clientHeight + 1) {
      n.title = n.textContent.trim();
      n.dataset.autoTitle = '1';
    } else if (n.dataset.autoTitle) {
      n.removeAttribute('title');
      n.removeAttribute('data-auto-title');
    }
  });
}
document.addEventListener('DOMContentLoaded', () => {
  const mo = new MutationObserver(() => requestAnimationFrame(titleClampedNotes));
  $$('.kpi .knote').forEach((n) => mo.observe(n, { childList: true, characterData: true, subtree: true }));
  window.addEventListener('resize', titleClampedNotes);
});
