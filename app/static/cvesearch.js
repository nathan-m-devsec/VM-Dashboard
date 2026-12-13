/* Is Rapid7 reporting it? -- the CVE search behind the magnifying glass in the
   top bar. On every page; uses wall.js's $, esc, num, openDrawer.

   Paste anything containing CVE IDs. Every search reads the cached sweep first
   (instant); then, by mode, the UK console is asked live:
     auto   -- live only for CVEs the sweep does not report
     sweep  -- never live
     live   -- live for every CVE
   One CVE per live request, three in flight, so rows fill in as answers land
   instead of the whole panel waiting on the slowest.

   The answers are kept apart on purpose -- see vm/cve_lookup.py. Absent from
   the sweep is NOT clean, and "Rapid7 has no check" is NOT "checked, not
   found". Each row says which one it is and where the answer came from.

   Shortcuts: "/" opens it from anywhere; Ctrl+Enter searches. A link to
   <any page>#cve=CVE-2021-44228,CVE-...&mode=live opens it and runs. */
(() => {
  const btn = document.getElementById('cvesearch-btn');
  if (!btn) return;
  const API = btn.dataset.api;
  const LIVE_IN_FLIGHT = 3;

  const MODES = {
    auto: { label: 'Sweep, then live', note: 'Instant answers from the last sweep. Anything the sweep does not report is checked live — needs the VPN.' },
    sweep: { label: 'Sweep only', note: 'Instant, no VPN. Answers are as of the last console sweep.' },
    live: { label: 'Live', note: 'Asks the UK console now about every CVE — current, but needs the VPN. A few seconds each; up to ~20 s for a widespread CVE when the console is busy.' },
  };

  /* Per-viewer conveniences only; the page works without them. */
  const store = {
    get(k, d) { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window */ } },
  };
  let mode = MODES[store.get('cvesearch.mode')] ? store.get('cvesearch.mode') : 'auto';
  let runId = 0;            // a newer search drops an older one's late answers
  let last = null;          // {sweep, rows} -- re-shown when the panel reopens

  const short = (h) => String(h || '').split('.')[0].toLowerCase();
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : (many || one + 's')}`;

  function when(iso) {
    if (!iso) return 'unknown date';
    const d = new Date(iso.endsWith('Z') || /[+-]\d\d:\d\d$/.test(iso) ? iso : iso + 'Z');
    return d.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
  }

  async function post(body) {
    const r = await fetch(API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
      body: JSON.stringify(body),
    });
    let j = null;
    try { j = await r.json(); } catch { /* not JSON */ }
    /* The VM half reports errors as {error}, this half as {detail}. */
    if (!r.ok) throw new Error((j && (j.error || j.detail)) || `Search failed (HTTP ${r.status})`);
    return j;
  }

  /* ------------------------------------------------------------- panel */

  function panelHtml() {
    return `
      <button class="dclose" id="dclose">Close</button>
      <h3>Is Rapid7 reporting it?</h3>
      <p class="cvs-intro">Paste CVE IDs — one, a list, or a whole advisory; the IDs are
        picked out of the text. Answers cover the UK &amp; Ireland estate.</p>
      <label class="vh" for="cvein">CVE IDs to search for</label>
      <textarea id="cvein" class="cvs-input" rows="4" spellcheck="false"
                placeholder="CVE-2021-44228"></textarea>
      <div class="filters cvs-modes" role="group" aria-label="Where to look">
        ${Object.entries(MODES).map(([k, m]) =>
          `<button type="button" data-mode="${k}" aria-pressed="${k === mode}">${esc(m.label)}</button>`).join('')}
      </div>
      <p class="cvs-note" id="cvs-note">${esc(MODES[mode].note)}</p>
      <div class="cvs-go">
        <button type="button" class="btn btn-primary" id="cvs-run">Search</button>
        <span class="cvs-kbd">Ctrl+Enter</span>
      </div>
      <div id="cvs-out" aria-live="polite"></div>`;
  }

  function open(prefill, runNow) {
    openDrawer(panelHtml());
    const ta = $('#cvein');
    ta.value = prefill != null ? prefill : store.get('cvesearch.text', '');
    $$('.cvs-modes button').forEach((b) => b.addEventListener('click', () => setMode(b.dataset.mode)));
    $('#cvs-run').addEventListener('click', search);
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); search(); }
    });
    if (runNow) search();
    else if (last && prefill == null) renderAll(last.sweep, last.rows);
    ta.focus();
  }

  function setMode(m) {
    mode = m;
    store.set('cvesearch.mode', m);
    $$('.cvs-modes button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.mode === m)));
    $('#cvs-note').textContent = MODES[m].note;
  }

  /* ------------------------------------------------------------ search */

  async function search() {
    const text = $('#cvein').value;
    store.set('cvesearch.text', text);
    const out = $('#cvs-out');
    const cves = [...new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((s) => s.toUpperCase()))];
    if (!cves.length) {
      out.innerHTML = `<div class="emptystate">No CVE IDs in that text. They look like <b>CVE-2021-44228</b>.</div>`;
      return;
    }
    const id = ++runId;
    const run = $('#cvs-run');
    run.disabled = true;
    out.innerHTML = '<div class="loading">Searching the sweep…</div>';

    let sweep;
    try {
      sweep = await post({ cves, source: 'sweep' });
    } catch (err) {
      if (id === runId) {
        out.innerHTML = `<div class="failstate">Could not search: ${esc(err.message)}</div>`;
        run.disabled = false;
      }
      return;
    }
    if (id !== runId) return;

    const rows = new Map(sweep.results.map((r) => [r.cve, { sweep: r, live: null, pending: false }]));
    const liveFor = mode === 'sweep' ? []
      : [...rows.values()].filter((x) => mode === 'live' || x.sweep.state !== 'reported').map((x) => x.sweep.cve);
    liveFor.forEach((c) => { rows.get(c).pending = true; });
    last = { sweep, rows };
    renderAll(sweep, rows);

    let next = 0;
    const worker = async () => {
      while (next < liveFor.length && id === runId) {
        const c = liveFor[next++];
        let res;
        try { res = (await post({ cves: [c], source: 'live' })).results[0]; }
        catch (err) { res = { cve: c, source: 'live', state: 'error', reason: err.message }; }
        if (id !== runId) return;
        const row = rows.get(c);
        row.live = res;
        row.pending = false;
        /* One row replaced, not the panel: an open host list stays open. */
        const el = document.getElementById(`cvs-row-${c}`);
        if (el) el.outerHTML = rowHtml(row, sweep);
        $('#cvs-sum').innerHTML = summaryHtml(sweep, rows);
      }
    };
    await Promise.all(Array.from({ length: LIVE_IN_FLIGHT }, worker));
    if (id === runId) run.disabled = false;
  }

  /* ------------------------------------------------------------ render */

  const STATE = {
    reported: ['c-bad', 'reported'],
    not_in_sweep: ['c-unk1', 'not in sweep'],
    no_sweep: ['c-unk1', 'no sweep cached'],
    not_found: ['c-good', 'checked, not found'],
    no_check: ['c-unk2', 'no Rapid7 check'],
    unavailable: ['c-plain', 'live unavailable'],
    error: ['c-plain', 'live failed'],
  };

  /* The answer a row leads with: live when it has one that actually answered,
     otherwise the sweep's. */
  const answer = (row) =>
    (row.live && !['unavailable', 'error'].includes(row.live.state)) ? row.live : row.sweep;

  function summaryHtml(sweep, rows) {
    const counts = {};
    let pending = 0;
    rows.forEach((row) => {
      if (row.pending) { pending += 1; return; }
      const s = answer(row).state;
      counts[s] = (counts[s] || 0) + 1;
    });
    const parts = [`<b>${plural(rows.size, 'CVE')}</b>`];
    for (const [k, [, label]] of Object.entries(STATE)) {
      if (counts[k]) parts.push(`${num(counts[k])} ${label}`);
    }
    if (pending) parts.push(`<span class="cvs-pend">${num(pending)} checking live…</span>`);
    const src = sweep.swept_at
      ? `Sweep from ${esc(when(sweep.swept_at))}${sweep.missing && sweep.missing.length
          ? ` · <b>${esc(sweep.missing.join(', '))} sweep missing</b>` : ''}`
      : '<b>No console sweep is cached</b> — only live answers are possible';
    const cut = sweep.requested > sweep.checked
      ? `<div class="cvs-warn">Searched the first ${num(sweep.checked)} of ${num(sweep.requested)} IDs. Search the rest separately.</div>` : '';
    return `<div>${parts.join(' · ')}</div><div class="cvs-srcline">${src}</div>${cut}`;
  }

  function why(row, sweep) {
    const s = row.sweep, l = row.live;
    const swept = `the ${esc(when(sweep.swept_at))} sweep`;
    const notClean = 'That is not the same as clean: Rapid7 may have no check for it, or the finding may be newer than the sweep.';
    if (row.pending) return `Not reported in ${swept}. Asking the console…`;
    if (l && l.state === 'reported') {
      return `On ${plural(l.host_count, 'UK/IE host')} right now.` +
        (l.out_of_region ? ` ${plural(l.out_of_region, 'host')} outside UK/IE also ${l.out_of_region === 1 ? 'reports' : 'report'} it.` : '') +
        (s.state === 'reported' ? diffNote(s, l) : (s.state === 'not_in_sweep' ? ` Not in ${swept} — new since.` : ''));
    }
    if (l && l.state === 'not_found') {
      return `Rapid7 has ${plural(l.check_count, 'check')} for this CVE and no UK/IE host reports it.` +
        (l.out_of_region ? ` (${plural(l.out_of_region, 'host')} outside UK/IE ${l.out_of_region === 1 ? 'does' : 'do'}.)` : '') +
        (s.state === 'reported' ? ` The sweep had it on ${plural(s.host_count, 'host')} — fixed since.` : '');
    }
    if (l && l.state === 'no_check') {
      return 'Rapid7 has <b>no check</b> for this CVE, so it cannot report it either way. ' +
        'Whether we are exposed has to be judged another way.';
    }
    const liveNote = l ? `<span class="cvs-live-fail">${esc(l.reason || 'Live check failed.')}</span> ` : '';
    if (s.state === 'reported') {
      return `${liveNote}On ${s.at_least ? 'at least ' : ''}${plural(s.host_count, 'UK/IE host')} in ${swept}.`;
    }
    if (s.state === 'no_sweep') return `${liveNote}No sweep is cached to answer from.`;
    return `${liveNote}Not reported in ${swept}. ${notClean}` +
      (mode === 'sweep' ? ' Switch to <b>Live</b> to ask the console.' : '');
  }

  function diffNote(s, l) {
    if (s.at_least) return '';          // a capped sweep list cannot be diffed honestly
    const was = new Set(s.hosts.map((h) => short(h.host)));
    const now = new Set(l.hosts.map((h) => short(h.host)));
    const added = [...now].filter((h) => !was.has(h)).length;
    const gone = [...was].filter((h) => !now.has(h)).length;
    if (!added && !gone) return ' Same hosts as the sweep.';
    return ' Since the sweep: ' + [added && `${num(added)} new`, gone && `${num(gone)} no longer reported`]
      .filter(Boolean).join(', ') + '.';
  }

  function checksHtml(checks) {
    if (!checks || !checks.length) return '';
    const shown = checks.slice(0, 3).map((c) => `
      <div class="cvs-check">
        <span class="cvs-ctitle" title="${esc(c.title)} (${esc(c.vid)})">${esc(c.title)}</span>
        <span class="cvs-cmeta">${[c.severity && esc(c.severity), c.cvss != null && `CVSS ${esc(fmtCvss(c.cvss))}`,
          `${c.at_least ? '≥' : ''}${plural(c.host_count, 'host')}`].filter(Boolean).join(' · ')}${
          c.exploited ? ' <span class="chip c-bad">exploit</span>' : ''}</span>
      </div>`).join('');
    const more = checks.length > 3 ? `<div class="cvs-more">+ ${plural(checks.length - 3, 'more check')}</div>` : '';
    return `<div class="cvs-checks">${shown}${more}</div>`;
  }

  function hostsHtml(row) {
    const a = answer(row);
    if (a.state !== 'reported' || !a.hosts || !a.hosts.length) return '';
    const sweepAge = new Map((row.sweep.hosts || []).map((h) => [short(h.host), h]));
    const isLive = a.source === 'live';
    const list = a.hosts.map((h) => {
      const sw = sweepAge.get(short(h.host));
      const meta = sw && sw.age_days != null ? `${num(sw.age_days)}d open`
        : (isLive ? 'new since the sweep' : '');
      return `<div class="assetrow"><div class="ar-top"><span class="ar-host">${esc(h.host)}</span>
        <span class="ar-cov">${meta}</span></div></div>`;
    }).join('');
    const total = a.host_count;
    const head = `${a.at_least ? 'At least ' : ''}${plural(total, 'host')}` +
      (a.hosts.length < total ? ` · ${num(a.hosts.length)} listed` : '');
    return `<details class="cvs-hosts"><summary>${head}</summary>
      <div class="cvs-hostbar"><button type="button" class="widenbtn" data-copy="${esc(a.cve)}">Copy host names</button></div>
      ${list}</details>`;
  }

  function rowHtml(row, sweep) {
    const a = answer(row);
    const [cls, label] = row.pending ? ['c-acc', 'checking live…'] : STATE[a.state] || ['c-plain', a.state];
    const count = !row.pending && a.state === 'reported'
      ? ` · ${a.at_least ? '≥' : ''}${plural(a.host_count, 'host')}` : '';
    const src = row.pending ? 'live'
      : a.source === 'live' ? `live · ${a.cached_s ? `${Math.max(1, Math.round(a.cached_s / 60))} min ago` : 'now'}`
      : `sweep · ${when(sweep.swept_at)}`;
    return `<div class="cvsrow" id="cvs-row-${esc(a.cve)}">
      <div class="cvs-top">
        <span class="cvs-id">${esc(a.cve)}</span>
        <span class="chip ${cls}${row.pending ? ' cvs-pulse' : ''}">${esc(label)}${count}</span>
        <span class="cvs-src">${esc(src)}</span>
      </div>
      <div class="cvs-why">${why(row, sweep)}</div>
      ${row.pending ? '' : checksHtml(a.checks)}
      ${row.pending ? '' : hostsHtml(row)}
    </div>`;
  }

  function renderAll(sweep, rows) {
    const out = $('#cvs-out');
    if (!out) return;
    out.innerHTML = `<div class="cvs-sum" id="cvs-sum">${summaryHtml(sweep, rows)}</div>` +
      [...rows.values()].map((row) => rowHtml(row, sweep)).join('');
  }

  /* Copy a CVE's host names, one per line -- what goes into a ticket or a query. */
  document.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-copy]');
    if (!b || !last) return;
    const row = last.rows.get(b.dataset.copy);
    if (!row) return;
    const names = (answer(row).hosts || []).map((h) => h.host).join('\n');
    try {
      await navigator.clipboard.writeText(names);
      b.textContent = 'Copied';
    } catch {
      b.textContent = 'Copy blocked — select the list instead';
    }
    setTimeout(() => { b.textContent = 'Copy host names'; }, 1800);
  });

  /* ----------------------------------------------------------- wiring */

  btn.addEventListener('click', () => open());

  document.addEventListener('keydown', (e) => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    e.preventDefault();
    open();
  });

  function fromHash() {
    const m = location.hash.match(/^#cve=([^&]*)(?:&mode=(\w+))?/i);
    if (!m) return;
    if (m[2] && MODES[m[2]]) mode = m[2];
    open(decodeURIComponent(m[1]).replace(/,/g, '\n'), true);
  }
  window.addEventListener('hashchange', fromHash);
  fromHash();
})();
