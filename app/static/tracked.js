/* Tracked events -- one flaw followed across every source (the /tracked page).

   Uses wall.js's $, $$, esc, num and api (which adds the CSRF header). Data
   comes from /api/tracked (app/routes/tracked.py). /tracked#event=12 opens an
   event, a link that can go in Teams; opening one marks its developments seen,
   which clears it from the rail's badge. Nothing is kept in this browser but
   the Open/Closed choice and an unsent note. */
(() => {
  const main = document.getElementById('tk-main');
  if (!main) return;
  const list = $('#tk-list');
  const countEl = $('#tk-count');
  const trendCard = $('#tk-trend-card');
  const trendEl = $('#tk-trend');
  const dlg = $('#tk-dlg');
  const form = $('#tk-form');
  const formErr = $('#tk-form-err');
  const ticketBox = $('#tk-ticket');
  const ticketsEl = $('#tk-tickets');
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window */ } },
    del(k) { try { localStorage.removeItem(k); } catch { /* private window */ } },
  };

  let data = { events: [], trending: [], ai: false };
  let current = null;   // the open event, full
  let show = store.get('tk-show') === 'closed' ? 'closed' : 'open';
  let filter = 'all';
  let editing = null;   // note id being edited
  let asked = 0;

  const STATUS = { watching: ['Watching', 'muted'], action: ['Action needed', 'bad'], closed: ['Closed', 'good'] };
  const KIND = {
    news: 'News', advisory: 'Advisory', kev: 'Known exploited', epss: 'EPSS',
    nvd: 'NVD', exposure: 'Our exposure',
  };
  const FILTERS = [['all', 'All'], ['news', 'News'], ['advisory', 'Advisories'], ['records', 'KEV · EPSS · NVD'],
                   ['exposure', 'Exposure'], ['notes', 'Notes']];
  const TICKET = /(^|[^\w#])(#[A-Za-z][\w-]{1,40}|#\d{3,}|(?:INC|RITM|REQ|CHG|PRB|SR|TKT|TASK)-?\d{3,})\b/gi;

  const ago = (iso) => {
    if (!iso) return '';
    const t = Date.parse(iso.endsWith('Z') ? iso : `${iso}Z`);
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    if (s < 86400 * 14) return `${Math.round(s / 86400)} d ago`;
    return new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  };
  const when = (iso) => {
    if (!iso) return '';
    const t = new Date(iso.endsWith('Z') ? iso : `${iso}Z`);
    return t.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) + ' UTC';
  };
  const day = (iso) => (iso ? iso.slice(0, 10) : '');

  /* A note's text, escaped, with its ticket refs drawn as chips. */
  const noteHtml = (text) => esc(text).replace(TICKET, (m, pre, ref) =>
    `${pre}<button type="button" class="tk-ticketchip" data-ticket="${esc(ref)}" title="Find every note with ${esc(ref)}">${esc(ref)}</button>`)
    .replace(/\n/g, '<br>');

  // ------------------------------------------------------------ the rail

  async function load() {
    try {
      data = await api('/api/tracked');
    } catch (e) {
      countEl.textContent = `Could not load: ${e.message}`;
      return;
    }
    drawRail();
    drawTrending();
  }

  function drawRail() {
    const open = data.events.filter((e) => e.status !== 'closed');
    const shown = data.events.filter((e) => (show === 'closed') === (e.status === 'closed'));
    countEl.textContent = `${open.length} open${data.new ? ` · ${data.new} with new developments` : ''}`;
    $$('.tk-show button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.show === show)));
    if (!shown.length) {
      list.innerHTML = `<li class="tk-none">${show === 'closed' ? 'No closed events.' : 'Nothing tracked yet.'}</li>`;
      return;
    }
    list.innerHTML = shown.map((e) => {
      const [label, tone] = STATUS[e.status] || STATUS.watching;
      const cves = e.anchors.cve.slice(0, 2).join(', ') + (e.anchors.cve.length > 2 ? ` +${e.anchors.cve.length - 2}` : '');
      const exp = e.exposure ? `${num(e.exposure.board)} hosts` : '';
      return `<li><button type="button" class="tk-open" data-id="${e.id}"${current && current.id === e.id ? ' aria-current="true"' : ''}>
        <span class="tk-ltop"><span class="tk-lname">${esc(e.name)}</span>${e.new ? '<span class="tk-dot" title="New developments"><span class="vh">New developments</span></span>' : ''}</span>
        <span class="tk-lmeta"><span class="tk-pill ${tone}">${label}</span>${e.kev ? '<span class="tk-pill bad">KEV</span>' : ''}${cves ? `<span class="tk-mono">${esc(cves)}</span>` : ''}</span>
        <span class="tk-lsub">${num(e.articles)} article${e.articles === 1 ? '' : 's'}${exp ? ` · ${exp}` : ''}${e.notes ? ` · ${num(e.notes)} note${e.notes === 1 ? '' : 's'}` : ''}${e.latest ? ` · ${ago(e.latest.at)}` : ''}</span>
        ${e.suggest_close ? '<span class="tk-lhint">Quiet 14 days, no exposure: close?</span>' : ''}
      </button></li>`;
    }).join('');
  }

  function drawTrending() {
    const rows = data.trending || [];
    trendCard.hidden = !rows.length;
    trendEl.innerHTML = rows.map((t) => `<li class="tk-trow">
      <div class="tk-ttop"><span class="tk-mono">${esc(t.cve_id)}</span>${t.kev ? '<span class="tk-pill bad">KEV</span>' : ''}${t.cvss != null ? `<span class="tk-pill muted">CVSS ${esc(fmtCvss(t.cvss))}</span>` : ''}</div>
      <div class="tk-tsub">${t.product ? `${esc(t.product)} · ` : ''}${t.sources.length} sources${t.exposure.board ? ` · <b>${num(t.exposure.board)}</b> of our hosts` : ''}</div>
      <div class="tk-ttitle" title="${esc(t.titles[0]?.title || '')}">${esc(t.titles[0]?.title || '')}</div>
      <button type="button" class="nx-btn tk-track" data-cve="${esc(t.cve_id)}" data-name="${esc(t.titles[0]?.title || t.cve_id)}">Track it</button>
    </li>`).join('');
  }

  // ------------------------------------------------------------ one event

  async function open(id, { quiet } = {}) {
    const mine = ++asked;
    try {
      const ev = await api(`/api/tracked/${id}`);
      if (mine !== asked) return;
      current = ev;
      editing = null;
      if (location.hash !== `#event=${id}`) history.replaceState(null, '', `#event=${id}`);
      draw();
      drawRail();
      const row = data.events.find((e) => e.id === id);
      if (row && row.new) {
        api(`/api/tracked/${id}/seen`, { method: 'POST' }).then(() => {
          row.new = false;
          data.new = Math.max(0, (data.new || 1) - 1);
          drawRail();
          badge(data.new);
        }).catch(() => { /* seen again next time */ });
      }
      if (!quiet) main.focus({ preventScroll: true });
    } catch (e) {
      if (mine === asked) main.innerHTML = `<div class="cx-notice">${esc(e.message)}</div>`;
    }
  }

  function badge(n) {
    const link = $('.nx-link[href="/tracked"]');
    if (!link) return;
    let b = $('.nx-badge', link);
    if (!n) { if (b) b.remove(); return; }
    if (!b) { b = document.createElement('span'); b.className = 'nx-badge'; link.append(b); }
    b.textContent = n;
  }

  /* ManageEngine's answer (display only): servers lacking a patch that fixes
     one of the event's CVEs. Looked up in the daily refresh. */
  function serversTile(sv) {
    if (!sv) return '';
    const names = sv.hosts.length ? `Servers: ${sv.hosts.join(', ')}${sv.servers > sv.hosts.length ? '…' : ''}` : '';
    const note = sv.known.length
      ? `servers missing the fix (ManageEngine)${sv.kbs.length ? `<br><small>${esc(sv.kbs.slice(0, 3).join(', '))}${sv.kbs.length > 3 ? '…' : ''}</small>` : ''}`
      : 'ManageEngine has no patch for these CVEs';
    return `<div class="tk-tile" title="${esc(names)}"><b>${sv.known.length ? num(sv.servers) : '—'}</b><span>${note}</span></div>`;
  }

  function empty() {
    current = null;
    main.innerHTML = `<div class="tk-empty"><h2>${data.events.length ? 'Pick an event' : 'Nothing tracked yet'}</h2>
      <p>Track a flaw by its CVE id, or by the name the press gives it, and its developments and the team's notes collect here.</p>
      <button type="button" class="nx-btn nx-btn-primary" data-act="new">Track an event</button></div>`;
  }

  function draw() {
    const ev = current;
    const [label, tone] = STATUS[ev.status] || STATUS.watching;
    const exp = ev.exposure;
    main.innerHTML = `
      <header class="tk-head">
        <div class="tk-titlerow">
          <h2 class="tk-name" id="tk-name-h">${esc(ev.name)}</h2>
          <button type="button" class="nx-textbtn tk-rename" data-act="rename" aria-label="Rename">Rename</button>
        </div>
        <div class="tk-meta">Tracked since ${esc(fmtDate(ev.created_at))} by ${esc(ev.created_by)}${ev.closed_at ? ` · closed ${esc(fmtDate(ev.closed_at))}` : ''}</div>
        <div class="tk-statusrow" role="group" aria-label="Status">
          ${Object.entries(STATUS).map(([k, [l]]) => `<button type="button" class="tk-status" data-status="${k}" aria-pressed="${ev.status === k}">${l}</button>`).join('')}
        </div>
      </header>

      <section class="tk-anchors" aria-label="What this event is">
        ${ev.anchors.map((a) => `<span class="tk-anchor ${a.kind}"><span class="tk-akind">${a.kind === 'cve' ? 'CVE' : a.kind === 'alias' ? 'Alias' : 'Product'}</span>${esc(a.value)}<button type="button" class="tk-x" data-anchor="${a.id}" aria-label="Remove ${esc(a.value)}">×</button></span>`).join('')}
        <form class="tk-addanchor" id="tk-addanchor">
          <label class="vh" for="tk-akind">Kind</label>
          <select id="tk-akind"><option value="cve">CVE</option><option value="alias">Alias</option><option value="product">Product</option></select>
          <label class="vh" for="tk-avalue">Value</label>
          <input id="tk-avalue" class="tk-input" maxlength="120" placeholder="Add a CVE, alias or product" autocomplete="off">
          <button type="submit" class="nx-btn">Add</button>
        </form>
      </section>

      ${exp ? `<section class="tk-tiles" aria-label="Exposure">
        <div class="tk-tile"><b>${num(exp.board_total)}</b><span>hosts on the board<br><small>${num(exp.board.corporate || 0)} corporate · ${num(exp.board.product || 0)} product</small></span></div>
        <div class="tk-tile"><b>${num(exp.rapid7)}</b><span>hosts Rapid7 reports</span></div>
        <div class="tk-tile">${spark(ev.series)}<span>exposure over time<br><small>${seriesAsOf(ev.series)}</small></span></div>
        ${serversTile(ev.servers)}
        <p class="tk-asof">The host counts are the board now; the line is one point per refresh that touched this event, so its last point can lag them.</p>
      </section>` : ''}

      <section class="tk-card tk-compose" aria-label="Add a note">
        <h3>Add a note</h3>
        <label class="vh" for="tk-note">Note</label>
        <textarea id="tk-note" class="tk-input" rows="3" maxlength="4000" placeholder="Raised to Workplace IT #INC123456 · patched the web tier · waiting on vendor…"></textarea>
        <div class="tk-composefoot">
          <span class="cx-hint" id="tk-note-hint">Ticket refs like #INC123456, CHG-1234 or #workplace-it are picked out. Ctrl+Enter to save.</span>
          <button type="button" class="nx-btn nx-btn-primary" id="tk-note-save" disabled>Save note</button>
        </div>
      </section>

      <section class="tk-card tk-summary" aria-label="What changed">
        <h3>What changed <span class="tk-sub">${ev.summary ? `AI · ${esc(when(ev.summary_at))}` : ''}</span></h3>
        ${ev.summary ? `<p class="tk-headline">${esc(ev.summary.headline || '')}</p><ol class="tk-points">${(ev.summary.points || []).map((p) => `<li><span>${esc(p.text)}</span>
          <blockquote>“${esc(p.quote)}” <cite>${p.url ? `<a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.source || 'source')}</a>` : esc(p.source || '')}</cite></blockquote></li>`).join('')}</ol>`
          : `<p class="tk-sub">${ev.ai ? 'The AI writes this after a refresh finds new articles.' : 'The AI is off, so no summary is written. Developments still collect below.'}</p>`}
      </section>

      <section class="tk-timeline" aria-label="Timeline">
        <div class="tk-filters" role="group" aria-label="Show in the timeline">
          ${FILTERS.map(([k, l]) => `<button type="button" data-filter="${k}" aria-pressed="${filter === k}">${l} <span>${count(k)}</span></button>`).join('')}
        </div>
        <ol class="tk-items" id="tk-items">${items()}</ol>
      </section>`;
    const note = $('#tk-note');
    const draft = store.get(`tk-draft-${ev.id}`);
    if (draft) note.value = draft;
    $('#tk-note-save').disabled = !note.value.trim();
    suggester($('#tk-avalue'), { enabled: () => $('#tk-akind').value === 'cve' });
  }

  function inFilter(r, k) {
    if (k === 'all') return true;
    if (k === 'notes') return r.type === 'note';
    if (r.type === 'note') return false;

    if (k === 'records') return ['kev', 'epss', 'nvd'].includes(r.kind);
    return r.kind === k;
  }
  const count = (k) => current.timeline.filter((r) => inFilter(r, k)).length;

  function items() {
    const rows = current.timeline.filter((r) => inFilter(r, filter));
    if (!rows.length) return '<li class="tk-none">Nothing here yet.</li>';
    /* A distro ships one fix as a dozen advisories in a day (one per RHEL
       stream): three or more from one source on one day fold into one row. */
    const bunch = {};
    rows.forEach((r) => {
      if (r.kind === 'advisory') (bunch[`${day(r.at)}|${r.source}`] ||= []).push(r);
    });
    const blocks = [];
    const placed = new Set();
    rows.forEach((r) => {
      const k = `${day(r.at)}|${r.source}`;
      if (r.kind === 'advisory' && bunch[k].length >= 3) {
        if (!placed.has(k)) { placed.add(k); blocks.push({ group: bunch[k], at: r.at }); }
      } else {
        blocks.push(r);
      }
    });
    let lastDay = '';
    return blocks.map((r) => {
      const d = day(r.at);
      const head = d !== lastDay ? `<li class="tk-day">${esc(new Date(`${d}T00:00:00Z`).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }))}</li>` : '';
      lastDay = d;
      if (r.group) {
        const g = r.group;
        const fresh = g.some((x) => x.new);
        return `${head}<li class="tk-item advisory${fresh ? ' is-new' : ''}"><div class="tk-ikind">Advisories</div>
          <div class="tk-ibody"><details class="tk-bunch"><summary>${esc(g[0].source)}: ${g.length} advisories${fresh ? ' <span class="tk-pill accent">New</span>' : ''}</summary>
          <ul>${g.map((x) => `<li>${x.url ? `<a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.title)}</a>` : esc(x.title)}</li>`).join('')}</ul></details></div></li>`;
      }
      if (r.type === 'note') {
        if (editing === r.id) {
          return `${head}<li class="tk-item note editing"><label class="vh" for="tk-edit">Edit note</label>
            <textarea id="tk-edit" class="tk-input" rows="3" maxlength="4000">${esc(r.text)}</textarea>
            <div class="tk-composefoot"><span></span><span><button type="button" class="nx-btn" data-act="cancel-edit">Cancel</button>
            <button type="button" class="nx-btn nx-btn-primary" data-act="save-edit" data-note="${r.id}">Save</button></span></div></li>`;
        }
        return `${head}<li class="tk-item note"><div class="tk-ikind">Note</div>
          <div class="tk-ibody"><div class="tk-notetext">${noteHtml(r.text)}</div>
          <div class="tk-imeta">${esc(r.by)} · ${esc(when(r.at))}${r.edited_at ? ' · edited' : ''}${r.mine ? ` · <button type="button" class="nx-textbtn" data-act="edit" data-note="${r.id}">Edit</button> · <button type="button" class="nx-textbtn" data-act="delete" data-note="${r.id}">Delete</button>` : ''}</div></div></li>`;
      }
      const how = r.matched_by === 'ai' ? '<span class="tk-pill accent" title="The AI matched this article to the event, quoting it">AI match</span>'
        : r.matched_by === 'alias' ? `<span class="tk-pill muted" title="Its title names ${esc(r.detail?.alias || 'an alias')}">by name</span>` : '';
      const title = r.url ? `<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.title)}</a>` : esc(r.title);
      return `${head}<li class="tk-item ${esc(r.kind)}${r.new ? ' is-new' : ''}"><div class="tk-ikind">${esc(KIND[r.kind] || r.kind)}</div>
        <div class="tk-ibody"><div class="tk-ititle">${title}</div>
        ${r.quote ? `<blockquote>“${esc(r.quote)}”</blockquote>` : ''}
        <div class="tk-imeta">${esc(r.source || '')}${r.cve_id && r.kind !== 'nvd' ? ` · <span class="tk-mono">${esc(r.cve_id)}</span>` : ''} · ${esc(when(r.at))} ${how}${r.new ? '<span class="tk-pill accent">New</span>' : ''}</div></div></li>`;
    }).join('');
  }

  /* Board hosts over time: a plain line, no library. */
  /* The cards are live, the line is snapshots: say how old its
     last point is, so the two never read as contradicting each other. */
  function seriesAsOf(series) {
    const pts = (series || []).filter((p) => p.board != null);
    if (!pts.length) return 'no snapshots yet';
    return `${num(pts.length)} point${pts.length === 1 ? '' : 's'} · last ${esc(fmtDate(pts[pts.length - 1].at))}`;
  }

  function spark(series) {
    const pts = (series || []).filter((p) => p.board != null);
    if (pts.length < 2) return `<b>${pts.length ? num(pts[0].board) : '–'}</b>`;
    const w = 120; const h = 34;
    const max = Math.max(...pts.map((p) => p.board), 1);
    const xy = pts.map((p, i) => `${(i / (pts.length - 1)) * w},${h - 2 - (p.board / max) * (h - 4)}`).join(' ');
    return `<svg class="tk-spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="Board hosts from ${num(pts[0].board)} to ${num(pts[pts.length - 1].board)}"><polyline points="${xy}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg>`;
  }

  // ------------------------------------------------------------ actions

  async function act(fn) {
    try { current = await fn(); draw(); load(); } catch (e) { alert(e.message); }
  }
  const json = (method, body) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

  async function saveNote() {
    const note = $('#tk-note');
    const text = note.value.trim();
    if (!text) return;
    $('#tk-note-save').disabled = true;
    try {
      current = await api(`/api/tracked/${current.id}/notes`, json('POST', { text }));
      store.del(`tk-draft-${current.id}`);
      draw();
      load();
    } catch (e) {
      $('#tk-note-hint').textContent = e.message;
      $('#tk-note-save').disabled = false;
    }
  }

  main.addEventListener('click', async (e) => {
    const t = e.target.closest('button');
    if (!t || !current) {
      if (t && t.dataset.act === 'new') newEvent();
      return;
    }
    const id = current.id;
    if (t.dataset.status) {
      act(() => api(`/api/tracked/${id}`, json('PATCH', { status: t.dataset.status })));
    } else if (t.dataset.anchor) {
      act(() => api(`/api/tracked/${id}/anchors/${t.dataset.anchor}`, { method: 'DELETE' }));
    } else if (t.dataset.filter) {
      filter = t.dataset.filter;
      $$('.tk-filters button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.filter === filter)));
      $('#tk-items').innerHTML = items();
    } else if (t.dataset.ticket) {
      ticketBox.value = t.dataset.ticket;
      findTickets();
      ticketBox.focus();
    } else if (t.id === 'tk-note-save') {
      saveNote();
    } else if (t.dataset.act === 'rename') {
      const name = prompt('Rename the event', current.name);
      if (name && name.trim() && name.trim() !== current.name) act(() => api(`/api/tracked/${id}`, json('PATCH', { name: name.trim() })));
    } else if (t.dataset.act === 'edit') {
      editing = Number(t.dataset.note);
      $('#tk-items').innerHTML = items();
      $('#tk-edit')?.focus();
    } else if (t.dataset.act === 'cancel-edit') {
      editing = null;
      $('#tk-items').innerHTML = items();
    } else if (t.dataset.act === 'save-edit') {
      const text = $('#tk-edit').value.trim();
      if (text) act(() => api(`/api/tracked/${id}/notes/${t.dataset.note}`, json('PATCH', { text })));
    } else if (t.dataset.act === 'delete') {
      if (confirm('Delete this note? It is hidden from the page, not erased.')) {
        act(() => api(`/api/tracked/${id}/notes/${t.dataset.note}`, { method: 'DELETE' }));
      }
    } else if (t.dataset.act === 'new') {
      newEvent();
    }
  });

  main.addEventListener('submit', (e) => {
    if (e.target.id !== 'tk-addanchor') return;
    e.preventDefault();
    const value = $('#tk-avalue').value.trim();
    if (!value) return;
    act(() => api(`/api/tracked/${current.id}/anchors`, json('POST', { kind: $('#tk-akind').value, value })));
  });

  main.addEventListener('input', (e) => {
    if (e.target.id !== 'tk-note' || !current) return;
    $('#tk-note-save').disabled = !e.target.value.trim();
    if (e.target.value.trim()) store.set(`tk-draft-${current.id}`, e.target.value);
    else store.del(`tk-draft-${current.id}`);
  });

  main.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      if (e.target.id === 'tk-note') { e.preventDefault(); saveNote(); }
      if (e.target.id === 'tk-edit') { e.preventDefault(); $('[data-act="save-edit"]')?.click(); }
    }
  });

  list.addEventListener('click', (e) => {
    const b = e.target.closest('.tk-open');
    if (b) open(Number(b.dataset.id));
  });

  $$('.tk-show button').forEach((b) => b.addEventListener('click', () => {
    show = b.dataset.show;
    store.set('tk-show', show);
    drawRail();
  }));

  // ------------------------------------------------------------ CVE suggestions

  /* A combobox on a text box: as a CVE id (or a word such as "brotli") is
     typed, CVEs from the last week's intel and CVE list are offered, most
     written-about first; focused while empty, it offers the week's top ones.
     Arrow keys and Enter pick, Escape closes the list. `multi`: the box holds
     several ids, and only the one being typed is completed. */
  let comboSeq = 0;
  function suggester(input, { multi = false, enabled = () => true, onPick }) {
    const id = `tk-sug-${++comboSeq}`;
    const wrap = document.createElement('div');
    wrap.className = 'tk-combo';
    input.replaceWith(wrap);
    wrap.append(input);
    const box = document.createElement('ul');
    box.className = 'tk-sug';
    box.id = id;
    box.setAttribute('role', 'listbox');
    box.hidden = true;
    wrap.append(box);
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-controls', id);
    input.setAttribute('aria-expanded', 'false');
    let options = [];
    let active = -1;
    let timer = null;
    let asked = 0;

    const token = () => (multi ? input.value.split(/[\s,;]+/).pop() : input.value).trim();
    function close() {
      box.hidden = true;
      active = -1;
      input.setAttribute('aria-expanded', 'false');
      input.removeAttribute('aria-activedescendant');
    }
    function mark(i) {
      active = i;
      $$('li[role="option"]', box).forEach((li, n) => li.setAttribute('aria-selected', String(n === i)));
      if (i >= 0) {
        input.setAttribute('aria-activedescendant', `${id}-${i}`);
        $(`#${id}-${i}`)?.scrollIntoView({ block: 'nearest' });
      }
    }
    function draw(q) {
      if (!options.length) {
        box.innerHTML = q ? '<li class="tk-sugnone">Nothing from the last week matches. Type the full id to track it anyway.</li>' : '';
        box.hidden = !q;
        input.setAttribute('aria-expanded', String(!!q));
        return;
      }
      box.innerHTML = (q ? '' : '<li class="tk-sughead" aria-hidden="true">Most written about this week</li>')
        + options.map((o, i) => `<li role="option" id="${id}-${i}" aria-selected="false" data-i="${i}">
          <span class="tk-sugtop"><span class="tk-mono">${esc(o.cve_id)}</span>${o.kev ? '<span class="tk-pill bad">KEV</span>' : ''}${o.cvss != null ? `<span class="tk-pill muted">CVSS ${esc(fmtCvss(o.cvss))}</span>` : ''}${o.tracked ? '<span class="tk-pill accent">Tracked</span>' : ''}</span>
          <span class="tk-sugname">${esc(o.name)}</span>
          <span class="tk-sugmeta">${o.sources ? `${o.sources} source${o.sources === 1 ? '' : 's'}` : 'CVE list'}${o.exposure.board ? ` · ${num(o.exposure.board)} of our hosts` : ''}${o.last ? ` · ${ago(o.last)}` : ''}</span>
        </li>`).join('');
      box.hidden = false;
      input.setAttribute('aria-expanded', 'true');
      mark(-1);
    }
    async function ask() {
      if (!enabled()) { close(); return; }
      const q = token();
      const mine = ++asked;
      try {
        const r = await api(`/api/tracked/suggest?q=${encodeURIComponent(q)}`);
        if (mine !== asked || document.activeElement !== input) return;
        options = r.options || [];
        draw(q);
      } catch { close(); }
    }
    function pick(o) {
      if (multi) {
        const parts = input.value.split(/([\s,;]+)/);
        parts[parts.length - 1] = o.cve_id;
        input.value = `${parts.join('')}, `;
      } else {
        input.value = o.cve_id;
      }
      close();
      onPick?.(o);
      input.focus();
    }
    input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(ask, 180); });
    input.addEventListener('focus', () => { if (!token()) ask(); });
    input.addEventListener('blur', () => setTimeout(close, 150));
    input.addEventListener('keydown', (e) => {
      if (box.hidden || !options.length) return;
      if (e.key === 'ArrowDown') { e.preventDefault(); mark((active + 1) % options.length); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); mark(active <= 0 ? options.length - 1 : active - 1); }
      else if (e.key === 'Enter' && active >= 0) { e.preventDefault(); pick(options[active]); }
      else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); }
    });
    box.addEventListener('mousedown', (e) => {
      const li = e.target.closest('li[role="option"]');
      if (li) { e.preventDefault(); pick(options[Number(li.dataset.i)]); }
    });
  }

  // ------------------------------------------------------------ new event

  const split = (s) => s.split(/[,;\n]+/).map((x) => x.trim()).filter(Boolean);
  let autoName = '';   // the name a suggestion filled in, replaced by the next pick
  let autoProduct = '';

  suggester($('#tk-cves'), {
    multi: true,
    onPick(o) {
      const name = $('#tk-name');
      if (!name.value.trim() || name.value === autoName) { name.value = o.name; autoName = o.name; }
      const prod = $('#tk-products');
      if (o.product && (!prod.value.trim() || prod.value === autoProduct)) {
        prod.value = o.product;
        autoProduct = o.product;
      }
      formErr.hidden = true;
      if (o.tracked) {
        formErr.innerHTML = `${esc(o.cve_id)} is already tracked. <a href="#event=${o.tracked}" data-close>Open that event</a> instead?`;
        formErr.hidden = false;
      }
    },
  });

  function newEvent(preset) {
    form.reset();
    formErr.hidden = true;
    autoName = '';
    autoProduct = '';
    if (preset) {
      $('#tk-name').value = preset.name || '';
      $('#tk-cves').value = preset.cve || '';
    }
    dlg.showModal();
    (preset ? $('#tk-name') : $('#tk-cves')).focus();
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const cves = $('#tk-cves').value.split(/[\s,;]+/).map((x) => x.trim().toUpperCase()).filter(Boolean);
    const anchors = [
      ...cves.map((value) => ({ kind: 'cve', value })),
      ...split($('#tk-aliases').value).map((value) => ({ kind: 'alias', value })),
      ...split($('#tk-products').value).map((value) => ({ kind: 'product', value })),
    ];
    const name = $('#tk-name').value.trim() || cves[0] || '';
    if (!anchors.length) {
      formErr.textContent = 'Add at least one CVE id or alias, so there is something to follow.';
      formErr.hidden = false;
      return;
    }
    $('#tk-create').disabled = true;
    try {
      const ev = await api('/api/tracked', json('POST', { name, anchors }));
      dlg.close();
      show = 'open';
      await load();
      open(ev.id);
    } catch (err) {
      formErr.textContent = err.message;
      formErr.hidden = false;
    } finally {
      $('#tk-create').disabled = false;
    }
  });
  $('#tk-cancel').addEventListener('click', () => dlg.close());
  $('#tk-x').addEventListener('click', () => dlg.close());
  // A click on the dimmed page around the box closes it too, as does a link
  // inside it to an event already tracked.
  dlg.addEventListener('click', (e) => {
    if (e.target === dlg || e.target.closest('[data-close]')) dlg.close();
  });
  $('#tk-new').addEventListener('click', () => newEvent());
  trendEl.addEventListener('click', (e) => {
    const b = e.target.closest('.tk-track');
    if (b) newEvent({ cve: b.dataset.cve, name: b.dataset.name.slice(0, 120) });
  });

  // ------------------------------------------------------------ tickets

  let ticketTimer = null;
  async function findTickets() {
    const ref = ticketBox.value.trim();
    if (ref.replace(/^#/, '').length < 2) { ticketsEl.innerHTML = ''; return; }
    try {
      const r = await api(`/api/tracked/tickets?ref=${encodeURIComponent(ref)}`);
      ticketsEl.innerHTML = r.notes.length ? r.notes.map((n) => `<li><button type="button" class="tk-open" data-id="${n.event_id}">
        <span class="tk-lname">${esc(n.event)}</span><span class="tk-lsub">${esc((n.tickets || []).join(' '))} · ${esc(fmtDate(n.at))}</span></button></li>`).join('')
        : '<li class="tk-none">No note mentions that.</li>';
    } catch (e) {
      ticketsEl.innerHTML = `<li class="tk-none">${esc(e.message)}</li>`;
    }
  }
  ticketBox.addEventListener('input', () => { clearTimeout(ticketTimer); ticketTimer = setTimeout(findTickets, 250); });
  ticketsEl.addEventListener('click', (e) => {
    const b = e.target.closest('.tk-open');
    if (b) open(Number(b.dataset.id));
  });

  // ------------------------------------------------------------ start

  main.tabIndex = -1;
  window.addEventListener('hashchange', () => {
    const m = location.hash.match(/^#event=(\d+)$/);
    if (m && (!current || current.id !== Number(m[1]))) open(Number(m[1]));
  });
  load().then(() => {
    const m = location.hash.match(/^#event=(\d+)$/);
    const first = data.events.find((e) => e.status !== 'closed');
    if (m) open(Number(m[1]), { quiet: true });
    else if (first) open(first.id, { quiet: true });
    else empty();
  });
})();
