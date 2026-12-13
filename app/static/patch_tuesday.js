/* Patch Tuesday (its own page). One Microsoft release per view:
   the write-up, the figures against last month, the zero-days and who to
   raise them to, what to do first, products, patch progress, changes since
   release and every CVE. Data from /api/pt-report (app/core/patch_tuesday.py);
   the Update button starts the same step the full refresh runs. */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const h = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const n = (v) => (typeof v === 'number' ? v.toLocaleString('en-GB') : '—');
  const day = (iso) => (iso ? new Date(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso}Z`)
    .toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '—');
  const when = (iso) => (iso ? `${day(iso)} ${new Date(/[zZ]|[+-]\d\d:\d\d$/.test(iso) ? iso : `${iso}Z`)
    .toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' })} UTC` : '—');
  const PAGE = 100;

  async function get(path) {
    const r = await fetch(path, { headers: { 'X-Requested-With': 'fetch' } });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.detail || `${path}: ${r.status}`);
    return body;
  }

  let loaded = false;

  // ------------------------------------------------------------ loading

  let month = null;           // the detail being shown
  const state = { q: '', fam: '', sev: '', flag: '', sort: { k: 'rank', dir: 1 }, limit: PAGE, rules: false };

  async function start() {
    let list;
    try {
      list = await get('/api/pt-report');
    } catch (err) {
      return empty(`Could not load the Patch Tuesday breakdowns: ${h(err.message)}`);
    }
    const sel = $('pt-month');
    sel.innerHTML = list.months.map((m) => `<option value="${h(m.id)}">${h(m.label)}${m.exploited ? ` · ${m.exploited} zero-day${m.exploited > 1 ? 's' : ''}` : ''}</option>`).join('');
    if (!list.months.length) {
      return empty('No Patch Tuesday has been broken down yet. Press <b>Update</b> to read Microsoft\'s releases since '
        + `${h(list.start)}, or wait for the next full refresh, which does it as its last step.`);
    }
    const want = new URL(location.href).searchParams.get('month');
    sel.value = list.months.some((m) => m.id === want) ? want : list.months[0].id;
    await open(sel.value);
  }

  function empty(html) {
    $('pt-body').hidden = true;
    $('pt-empty').hidden = false;
    $('pt-empty').innerHTML = `<p>${html}</p>`;
  }

  async function open(id) {
    $('pt-meta').textContent = 'Loading…';
    try {
      month = await get(`/api/pt-report/${encodeURIComponent(id)}`);
    } catch (err) {
      $('pt-meta').textContent = '';
      return empty(`Could not load ${h(id)}: ${h(err.message)}`);
    }
    const url = new URL(location.href);
    url.searchParams.set('month', id);
    history.replaceState(null, '', url);
    state.limit = PAGE;
    render();
  }

  $('pt-month').addEventListener('change', (e) => open(e.target.value));

  // ------------------------------------------------------------ drawing

  function render() {
    const m = month;
    $('pt-empty').hidden = true;
    $('pt-body').hidden = false;
    $('pt-meta').innerHTML = `Released ${h(day(m.released))} · Microsoft last revised ${h(when(m.revised))}`
      + ` · <a href="${h(m.msrc_url)}" target="_blank" rel="noopener noreferrer">Microsoft's release notes</a>`;
    drawAi(m);
    drawStats(m);
    drawZero(m);
    drawFirst(m);
    drawFamilies(m);
    drawProgress(m);
    drawImpact(m);
    drawChanges(m);
    drawServers(m);
    fillFamilySelect(m);
    drawTable();
    const src = m.articles.map((a) => `<a href="${h(a.url)}" target="_blank" rel="noopener noreferrer">${h(a.source)}: ${h(a.title)}</a>`).join(' · ');
    $('pt-foot').innerHTML = `Figures are Microsoft's own (its CVRF document for ${h(m.id)}), counting the CVEs Microsoft assigned itself; `
      + 'press counts differ because they count differently and Microsoft adds CVEs after release day. '
      + `Our hosts: Rapid7's Patch Tuesday sweep${m.sweep_at ? ` of ${h(when(m.sweep_at))}` : ''}, out-of-region hosts left out, built ${h(when(m.exposure_at))}. `
      + (src ? `Articles: ${src}.` : 'No articles found for this month.');
  }

  /* ManageEngine against Rapid7 for this month's Windows servers (display
     only). Each disagreement is listed with its likeliest reason, so the list
     reads as work ("Rapid7 has not rescanned these") rather than as noise. */
  function drawServers(m) {
    const sv = m.servers;
    const box = $('pt-servers');
    $('pt-servers-tile').hidden = !sv;
    $('pt-servers-csv').hidden = !sv;
    if (!sv) return;
    $('pt-servers-note').textContent = `ManageEngine pulled ${when(sv.at)} · Rapid7 sweep ${when(m.sweep_at)}`;
    const list = (rows, by, key) => {
      if (!rows.length) return '<p class="rep-foot">None.</p>';
      const groups = Object.entries(by).sort((a, b) => b[1] - a[1]);
      return groups.map(([why, count]) => `<details class="pt-svgroup"><summary><b>${n(count)}</b> ${h(sv.reasons[why] || why)}</summary>
        <p class="pt-svhosts">${rows.filter((r) => r.reason === why).map((r) => h(r.host)).join(', ')}${count > rows.filter((r) => r.reason === why).length ? ' …' : ''}</p></details>`).join('');
    };
    box.innerHTML = `
      <div class="rep-stats pt-svstats">
        <div class="rep-stat"><b>${n(sv.missing)}</b><span>servers missing one of the month's ${n(sv.kbs)} KBs (ManageEngine)</span><span class="trend-delta">of ${n(sv.servers)} Windows servers with the agent</span></div>
        <div class="rep-stat"><b>${n(sv.agree)}</b><span>Rapid7 agrees: open on both</span></div>
        <div class="rep-stat"><b>${n(sv.me_only_n)}</b><span>missing per ManageEngine, not open in Rapid7</span></div>
        <div class="rep-stat${sv.r7_only_n ? ' bad' : ''}"><b>${n(sv.r7_only_n)}</b><span>open in Rapid7, ManageEngine says patched</span></div>
        <div class="rep-stat${sv.not_in_me_n ? ' bad' : ''}"><b>${n(sv.not_in_me_n)}</b><span>Rapid7 servers open with no ManageEngine agent</span></div>
      </div>
      <div class="pt-svcols">
        <div><h3>Missing per ManageEngine, not open in Rapid7</h3>${list(sv.me_only, sv.me_only_by)}</div>
        <div><h3>Open in Rapid7, ManageEngine says patched</h3>${list(sv.r7_only, sv.r7_only_by)}</div>
        ${sv.not_in_me_n ? `<div class="pt-svwide"><h3>Open in Rapid7, no ManageEngine agent</h3>
          <details class="pt-svgroup"><summary><b>${n(sv.not_in_me_n)}</b> nothing patches them through ManageEngine</summary>
            <p class="pt-svhosts">${sv.not_in_me.map(h).join(', ')}${sv.not_in_me_n > sv.not_in_me.length ? ` … and ${n(sv.not_in_me_n - sv.not_in_me.length)} more (in the CSV)` : ''}</p></details></div>` : ''}
      </div>
      <p class="rep-foot">ManageEngine: a server lacking any of the KBs Microsoft lists for this month's CVEs. Rapid7: any of this month's CVEs open in its Patch Tuesday sweep. Shown beside each other only: the board's figures come from Rapid7.</p>`;
  }

  function serversCSV() {
    const sv = month && month.servers;
    if (!sv) return;
    const why = (r) => sv.reasons[r.reason] || r.reason;
    const body = sv.me_only.map((r) => [r.host, 'missing per ManageEngine, not open in Rapid7', why(r)])
      .concat(sv.r7_only.map((r) => [r.host, 'open in Rapid7, ManageEngine says patched', why(r)]))
      .concat(sv.not_in_me.map((host) => [host, 'open in Rapid7, no ManageEngine agent', '']));
    downloadCSV(`patch-tuesday-${month.id}-servers.csv`, ['Host', 'Side', 'Likeliest reason'], body);   // static/vm.js
  }
  $('pt-servers-csv').addEventListener('click', serversCSV);

  function delta(now, before, { better = 'down' } = {}) {
    if (typeof before !== 'number' || typeof now !== 'number') return '';
    const d = now - before;
    if (!d) return '<span class="trend-delta">same as last month</span>';
    const up = d > 0;
    const cls = better === 'none' ? '' : ((up === (better === 'up')) ? 'better' : 'worse');
    return `<span class="trend-delta ${cls}">${up ? '▲' : '▼'} ${n(Math.abs(d))} vs ${h(month.previous.label.split(' ')[0])}</span>`;
  }

  function drawStats(m) {
    const t = m.totals; const p = (m.previous || {}).totals || {};
    const rce = t.by_impact['Remote Code Execution'] || 0;
    const stat = (fig, label, d, bad) => `<div class="rep-stat${bad ? ' bad' : ''}"><b>${fig}</b><span>${label}</span>${d || ''}</div>`;
    $('pt-stats').innerHTML = [
      stat(n(t.cves), "Microsoft's CVEs", delta(t.cves, p.cves, { better: 'none' })),
      stat(n(t.critical), 'Critical', delta(t.critical, p.critical)),
      stat(n(t.exploited), 'Zero-days (exploited)', delta(t.exploited, p.exploited), t.exploited > 0),
      stat(n(t.disclosed), 'Publicly disclosed', delta(t.disclosed, p.disclosed), t.disclosed > 0),
      stat(n(rce), 'Remote code execution', delta(rce, p.by_impact ? (p.by_impact['Remote Code Execution'] || 0) : undefined)),
      stat(m.hosts == null ? '—' : n(m.hosts), 'Our hosts missing a fix',
        m.by_kind ? `<span class="trend-delta">${n(m.by_kind.server || 0)} servers · ${n(m.by_kind.endpoint || 0)} endpoints</span>` : ''),
    ].join('');
  }

  function drawAi(m) {
    const body = $('pt-ai-body');
    if (!m.ai) {
      const sample = $('pt-demo-brief');
      if (sample && m.zero_days.some((row) => row.cve === 'CVE-2026-142748')) {
        $('pt-ai-note').textContent = 'Written demo brief';
        body.replaceChildren(sample.content.cloneNode(true));
        return;
      }
      $('pt-ai-note').textContent = '';
      body.innerHTML = `<p class="rep-foot">${h(m.ai_note || 'No write-up yet.')}</p>`;
      return;
    }
    $('pt-ai-note').textContent = `${m.ai.model} · ${when(m.ai.at)} · from ${m.ai.articles} article${m.ai.articles === 1 ? '' : 's'} and Microsoft's figures`;
    body.innerHTML = (m.ai.headline ? `<p class="ai-overall">${h(m.ai.headline)}</p>` : '')
      + (m.ai.points.length ? `<ul class="pt-points">${m.ai.points.map((p) => `<li>${h(p.text)}
          <details class="pt-quote"><summary>Source: ${h(p.source)}</summary><blockquote>“${h(p.quote)}”</blockquote>
          <a href="${h(p.url)}" target="_blank" rel="noopener noreferrer">${h(p.title)}</a></details></li>`).join('')}</ul>` : '')
      + `<p class="rep-foot">Written by AI on ${h(when(m.ai.at))} from Microsoft's figures and the articles below; every point quotes its article word for word. Host counts in it are as of then: the figures on this page are live. Check before forwarding.</p>`;
  }

  function flags(r) {
    const out = [];
    if (r.exploited) out.push('<span class="pt-flag bad">Exploited</span>');
    if (r.kev) out.push(`<span class="pt-flag bad" title="Added ${h(r.kev.added || '')}">${r.kev.source === 'cisa' ? 'CISA KEV' : 'VulnCheck KEV'}</span>`);
    if (r.disclosed) out.push('<span class="pt-flag warn">Disclosed</span>');
    if (r.likely && !r.exploited) out.push('<span class="pt-flag">More likely</span>');
    return out.join('');
  }

  function sev(s) {
    const k = (s || '').toLowerCase();
    return `<span class="pt-sev ${k === 'critical' ? 'crit' : k === 'important' ? 'imp' : ''}">${h(s || 'Unrated')}</span>`;
  }

  function drawZero(m) {
    if (!m.zero_days.length) {
      $('pt-zero').innerHTML = '<p class="rep-foot">None this month: Microsoft marked no CVE as exploited or publicly disclosed.</p>';
      return;
    }
    $('pt-zero').innerHTML = `<div class="pt-zcards">${m.zero_days.map((z) => `
      <article class="pt-zcard${z.exploited ? ' is-exploited' : ''}">
        <div class="pt-ztop"><span class="pt-mono">${h(z.cve)}</span>${flags(z)}</div>
        <h3>${h(z.title)}</h3>
        <div class="pt-zfacts">${sev(z.severity)} · ${h(z.impact || 'impact unstated')} · CVSS ${fmtCvss(z.cvss)}${z.products.length ? ` · ${h(z.products.slice(0, 2).join(', '))}${z.product_count > 2 ? ` +${z.product_count - 2}` : ''}` : ''}</div>
        <div class="pt-zhosts"><b>${n(z.hosts)}</b> of our hosts still open (Rapid7) · <span title="The board's own count: hosts whose installed version it judges vulnerable, from the inventory rather than Rapid7's scan">${n(z.board)} by installed version</span></div>
        ${z.servers_missing != null ? `<div class="pt-zhosts"><b>${n(z.servers_missing)}</b> server${z.servers_missing === 1 ? '' : 's'} missing the fix (ManageEngine)</div>` : ''}
        ${z.areas.length ? `<ul class="pt-zareas">${z.areas.map((a) => `<li><span>${h(a.name)} · ${n(a.hosts)}</span>${a.owner ? `<b>${h(a.owner)}</b>` : '<em>no area matched</em>'}</li>`).join('')}</ul>
          <div class="pt-zlevel">Level: ${h(z.level || '—')}</div>` : '<div class="pt-zlevel">Not open on any of our hosts per Rapid7.</div>'}
        ${z.kbs.length ? `<div class="pt-zkb">Fix: ${z.kbs.slice(0, 4).map(h).join(', ')}${z.kbs.length > 4 ? '…' : ''}</div>` : ''}
        <a class="pt-zlink" href="https://msrc.microsoft.com/update-guide/vulnerability/${h(z.cve)}" target="_blank" rel="noopener noreferrer">Microsoft's advisory</a>
      </article>`).join('')}</div>`;
  }

  function drawFirst(m) {
    const ai = m.ai && m.ai.priorities && m.ai.priorities.length;
    const useRules = state.rules || !ai;
    const btn = $('pt-first-toggle');
    btn.hidden = !ai;
    btn.textContent = useRules ? 'Show the AI\'s order' : 'Show the rule order';
    const byCve = Object.fromEntries(m.cves.map((r) => [r.cve, r]));
    const items = useRules
      ? m.rules.slice(0, 8).map((r) => ({ cve: r.cve, title: r.title, why: r.why.join(' · ') }))
      : m.ai.priorities;
    $('pt-first-note').textContent = useRules
      ? 'by rule: exploited, KEV, disclosed, on our hosts, Critical, more likely'
      : `chosen by AI from the rule-ranked candidates, ${when(m.ai.at)}: counts in its reasons are as of then, "hosts open" is live`;
    $('pt-first').innerHTML = items.map((p) => {
      const r = byCve[p.cve] || {};
      return `<li><div class="pt-ftop"><span class="pt-mono">${h(p.cve)}</span>${flags(r)}<span class="pt-fhosts">${n(r.hosts || 0)} hosts open</span></div>
        <div class="pt-ftitle">${h(p.title || r.title)}</div><div class="pt-fwhy">${h(p.why)}</div></li>`;
    }).join('');
  }
  $('pt-first-toggle').addEventListener('click', () => { state.rules = !state.rules; drawFirst(month); });

  function drawFamilies(m) {
    const max = Math.max(1, ...m.families.map((f) => f.hosts || 0));
    $('pt-fams').innerHTML = `<thead><tr><th scope="col">Product</th><th scope="col" class="num">CVEs</th><th scope="col" class="num">Critical</th>
      <th scope="col" class="num">Remote code</th><th scope="col" class="num">Exploited</th><th scope="col">Our hosts open</th></tr></thead>
      <tbody>${m.families.map((f) => `<tr><th scope="row"><button type="button" class="pt-famlink" data-fam="${h(f.key)}">${h(f.label)}</button></th>
        <td class="num">${n(f.cves)}</td><td class="num${f.critical ? '' : ' zero'}">${n(f.critical)}</td>
        <td class="num${f.rce ? '' : ' zero'}">${n(f.rce)}</td><td class="num${f.exploited ? ' pt-bad' : ' zero'}">${n(f.exploited)}</td>
        <td><span class="pt-bar-cell"><span class="pt-barfill" style="width:${f.hosts ? Math.max(2, Math.round((f.hosts / max) * 100)) : 0}%"></span><span class="pt-barnum">${f.hosts == null ? '—' : n(f.hosts)}</span></span></td></tr>`).join('')}</tbody>`;
    const other = Object.entries(m.other || {});
    const chrome = (m.other || {})['Chromium (fixed in Edge)'] || 0;
    const rest = other.reduce((sum, [k, v]) => sum + (k.startsWith('Chromium') ? 0 : v), 0);
    $('pt-fam-note').textContent = other.length
      ? `Also in Microsoft's document, not counted above: ${n(chrome)} Chromium fixes shipped in Edge, `
        + `and ${n(rest)} CVEs other organisations assigned for open-source parts of Microsoft products (Azure Linux and others).`
      : '';
  }
  $('pt-fams').addEventListener('click', (e) => {
    const b = e.target.closest('[data-fam]');
    if (!b) return;
    state.fam = b.dataset.fam; $('pt-fam').value = state.fam; state.limit = PAGE; drawTable();
    $('pt-all-h').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  function drawProgress(m) {
    const p = m.progress;
    const cells = p.checkpoints.map((c) => {
      const label = c.day === 0 ? 'Day 0' : `+${c.day} days`;
      const fig = c.open_hosts != null ? n(c.open_hosts) : (c.future ? 'due' : 'not recorded');
      const sub = c.open_hosts != null ? `seen ${day(c.recorded)}` : (c.future ? day(c.date) : 'before recording began');
      return `<div class="pt-cp${c.open_hosts == null ? ' is-empty' : ''}"><span>${label}</span><b>${fig}</b><small>${h(sub)}</small></div>`;
    }).join('');
    const s = p.series;
    const last = s.length ? s[s.length - 1] : null;
    const nowCell = last ? `<div class="pt-cp is-now"><span>Now</span><b>${n(last.open_hosts)}</b><small>day ${last.since} · ${h(day(last.day))}</small></div>` : '';
    let chart = '';
    if (s.length >= 2) {
      const W = 320, H = 70, maxX = Math.max(30, s[s.length - 1].since), maxY = Math.max(...s.map((r) => r.open_hosts), 1);
      const pts = s.map((r) => `${((r.since / maxX) * W).toFixed(1)},${(H - (r.open_hosts / maxY) * (H - 6) - 3).toFixed(1)}`).join(' ');
      /* Axes in HTML beside the line ("a chart with no
         axes"): hosts up the side, days since release along the bottom. */
      chart = `<div class="pt-chart">
        <div class="pt-yax"><span>${n(maxY)}</span><span>0</span></div>
        <svg class="pt-line" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Hosts still missing a fix, day by day: from ${n(s[0].open_hosts)} to ${n(s[s.length - 1].open_hosts)}">
          <line x1="0" y1="${H - 0.5}" x2="${W}" y2="${H - 0.5}" class="pt-axis" vector-effect="non-scaling-stroke"/>
          <polyline points="${pts}" fill="none" stroke="currentColor" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>
        <div class="pt-xax"><span>release day</span><span>hosts still open, by day since release</span><span>day ${n(maxX)}</span></div>
      </div>`;
    }
    const now = s.length ? s[s.length - 1] : null;
    $('pt-prog').innerHTML = `<div class="pt-cps" style="--pt-n:${p.checkpoints.length + (nowCell ? 1 : 0)}">${cells}${nowCell}</div>${chart}
      <p class="rep-foot">${now ? `Latest: ${n(now.open_hosts)} hosts on day ${now.since} (${day(now.day)}). ` : ''}`
      + `Recorded each day the step runs${p.first ? `, from ${day(p.first)}` : ''}: Rapid7 only says what is open now, so earlier days cannot be filled in.</p>`;
  }

  function drawImpact(m) {
    const rows = Object.entries(m.totals.by_impact);
    const max = Math.max(1, ...rows.map(([, v]) => v));
    $('pt-impact').innerHTML = `<ul class="pt-bars">${rows.map(([k, v]) => `<li><span class="pt-bl">${h(k)}</span>
      <span class="pt-bar-cell"><span class="pt-barfill" style="width:${Math.max(2, Math.round((v / max) * 100))}%"></span><span class="pt-barnum">${n(v)}</span></span></li>`).join('')}</ul>`;
  }

  function drawChanges(m) {
    const late = m.late.map((l) => `<li><span class="pt-mono">${h(l.cve)}</span> ${h(l.title)} <span class="dim">· added ${h(day(l.at))}${l.exploited ? ' · exploited' : ''}</span></li>`).join('');
    const rev = m.revisions.map((r) => `<li><span class="pt-mono">${h(r.cve)}</span> ${h(r.title)} <span class="dim">· ${h(day(r.at))}</span><div class="pt-revtext">${h(r.text)}</div></li>`).join('');
    $('pt-changes').innerHTML = (!late && !rev) ? '<p class="rep-foot">None yet.</p>'
      : `${late ? `<h3 class="pt-h3">Added after release day (${m.late.length})</h3><ul class="pt-list">${late}</ul>` : ''}`
        + `${rev ? `<details class="pt-revs"${m.revisions.length <= 6 ? ' open' : ''}><summary>Advice updated (${m.revisions.length})</summary><ul class="pt-list">${rev}</ul></details>` : ''}`;
  }

  // ------------------------------------------------------------ every CVE

  function fillFamilySelect(m) {
    const sel = $('pt-fam');
    sel.innerHTML = '<option value="">Every product</option>'
      + m.families.map((f) => `<option value="${h(f.key)}">${h(f.label)} (${n(f.cves)})</option>`).join('');
    if (!m.families.some((f) => f.key === state.fam)) state.fam = '';
    sel.value = state.fam;
  }

  function rows() {
    const q = state.q.trim().toLowerCase();
    const rank = Object.fromEntries(month.rules.map((r, i) => [r.cve, i]));
    let out = month.cves.filter((r) => (!state.fam || r.family === state.fam)
      && (!state.sev || (r.severity || '') === state.sev)
      && (!state.flag || (state.flag === 'ours' ? r.hosts > 0 : state.flag === 'kev' ? !!r.kev : r[state.flag]))
      && (!q || `${r.cve} ${r.title} ${r.tag || ''} ${r.products.join(' ')} ${r.kbs.join(' ')}`.toLowerCase().includes(q)));
    const { k, dir } = state.sort;
    const SEV = { Critical: 4, Important: 3, Moderate: 2, Low: 1 };
    const key = {
      rank: (r) => [-(r.exploited * 4 + !!r.kev * 3 + r.disclosed * 2), -(r.hosts || 0), -(SEV[r.severity] || 0), -(r.cvss || 0), rank[r.cve] ?? 1e6, r.cve],
      cve: (r) => [r.cve], title: (r) => [r.title.toLowerCase()], sev: (r) => [-(SEV[r.severity] || 0), -(r.cvss || 0)],
      cvss: (r) => [-(r.cvss || 0)], hosts: (r) => [-(r.hosts || 0)], impact: (r) => [r.impact || ''],
    }[k];
    out = out.map((r) => [key(r), r]).sort((a, b) => {
      for (let i = 0; i < a[0].length; i += 1) { if (a[0][i] < b[0][i]) return -dir; if (a[0][i] > b[0][i]) return dir; }
      return 0;
    }).map(([, r]) => r);
    return out;
  }

  function drawTable() {
    const all = rows();
    const shown = all.slice(0, state.limit);
    const th = (k, label, cls = '') => {
      const on = state.sort.k === k;
      return `<th scope="col" class="${cls}" aria-sort="${on ? (state.sort.dir === 1 ? 'ascending' : 'descending') : 'none'}"><button type="button" class="pt-sort" data-k="${k}">${label}${on ? (state.sort.dir === 1 ? ' ↓' : ' ↑') : ''}</button></th>`;
    };
    $('pt-cves').innerHTML = `<thead><tr>${th('cve', 'CVE')}${th('title', 'Title')}${th('impact', 'Type')}${th('sev', 'Severity')}${th('cvss', 'CVSS', 'num')}<th scope="col">Flags</th>${th('hosts', 'Our hosts', 'num')}<th scope="col">Fix</th></tr></thead>
      <tbody>${shown.map((r) => `<tr><td class="mono"><a href="https://msrc.microsoft.com/update-guide/vulnerability/${h(r.cve)}" target="_blank" rel="noopener noreferrer">${h(r.cve)}</a></td>
        <td><div class="pt-ctitle">${h(r.title)}</div><div class="dim pt-cprod">${h(r.products.slice(0, 2).join(', '))}${r.product_count > 2 ? ` +${r.product_count - 2}` : ''}</div></td>
        <td class="dim">${h(r.impact || '—')}</td><td>${sev(r.severity)}</td><td class="num">${fmtCvss(r.cvss)}</td><td>${flags(r)}</td>
        <td class="num${r.hosts ? '' : ' zero'}">${n(r.hosts || 0)}</td><td class="mono dim">${h(r.kbs.slice(0, 2).join(' '))}${r.kbs.length > 2 ? '…' : ''}</td></tr>`).join('')
        || '<tr><td colspan="8" class="dim">No CVE matches.</td></tr>'}</tbody>`;
    $('pt-all-note').textContent = `${n(all.length)} of ${n(month.cves.length)}`;
    $('pt-more').innerHTML = all.length > shown.length
      ? `<button type="button" class="nx-textbtn" id="pt-showmore">Show ${n(Math.min(PAGE * 4, all.length - shown.length))} more</button> <span class="dim">· ${n(all.length - shown.length)} not shown</span>` : '';
  }

  $('pt-cves').addEventListener('click', (e) => {
    const b = e.target.closest('.pt-sort');
    if (!b) return;
    const k = b.dataset.k;
    state.sort = state.sort.k === k ? { k, dir: -state.sort.dir } : { k, dir: 1 };
    drawTable();
    const again = $('pt-cves').querySelector(`.pt-sort[data-k="${k}"]`);
    if (again) again.focus();
  });
  $('pt-more').addEventListener('click', (e) => { if (e.target.id === 'pt-showmore') { state.limit += PAGE * 4; drawTable(); } });
  let qTimer;
  $('pt-q').addEventListener('input', (e) => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.q = e.target.value; state.limit = PAGE; drawTable(); }, 150); });
  [['pt-fam', 'fam'], ['pt-sev', 'sev'], ['pt-flag', 'flag']].forEach(([id, k]) => $(id).addEventListener('change', (e) => { state[k] = e.target.value; state.limit = PAGE; drawTable(); }));

  $('pt-csv').addEventListener('click', () => {
    if (!month) return;
    const head = ['CVE', 'Title', 'Product family', 'Microsoft tag', 'Type', 'Severity', 'CVSS', 'Exploited', 'Publicly disclosed',
      'Exploitation more likely', 'KEV', 'Our hosts open (Rapid7)', 'Board hosts', 'Products', 'KBs'];
    const fam = Object.fromEntries(month.families.map((f) => [f.key, f.label]));
    const body = rows().map((r) => [r.cve, r.title, fam[r.family] || r.family, r.tag || '', r.impact || '', r.severity || '', r.cvss ?? '',
      r.exploited ? 'yes' : 'no', r.disclosed ? 'yes' : 'no', r.likely ? 'yes' : 'no', r.kev ? r.kev.source : '',
      r.hosts || 0, r.board || 0, r.products.join('; '), r.kbs.join(' ')]);
    downloadCSV(`patch-tuesday-${month.id}.csv`, head, body);   // static/vm.js
  });

  // ------------------------------------------------------------ the step

  async function runStep(step) {
    const note = $('pt-run-note');
    const btns = [$('pt-run'), $('pt-rebuild')];
    btns.forEach((b) => { b.disabled = true; });
    note.textContent = 'Starting…';
    try {
      const r = await fetch(`/api/run/${step}`, { method: 'POST', headers: { 'X-Requested-With': 'fetch' } });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(body.detail || `HTTP ${r.status}`);
      note.textContent = 'Reading Microsoft, the articles and our hosts…';
      const t0 = Date.now();
      for (;;) {
        await new Promise((res) => setTimeout(res, 4000));
        const st = await get('/api/run/status');
        const job = (st.jobs || {})['patch-tuesday'] || {};
        if (st.running !== 'patch-tuesday' && job.started_at && new Date(`${job.started_at}Z`).getTime() >= t0 - 60000 && job.status !== 'running') {
          note.textContent = job.status === 'error' ? `Failed: ${job.error || 'see the Collection page'}` : `Done ${new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' })} UTC`;
          break;
        }
        if (Date.now() - t0 > 15 * 60000) { note.textContent = 'Still running: check the Collection page.'; break; }
      }
      loaded = true;
      await start();
    } catch (err) {
      note.textContent = `Not started: ${err.message}`;
    } finally {
      btns.forEach((b) => { b.disabled = false; });
    }
  }
  $('pt-run').addEventListener('click', () => runStep('patch-tuesday'));
  $('pt-rebuild').addEventListener('click', () => {
    if (window.confirm('Re-read every month from Microsoft and rewrite every AI write-up? This takes a few minutes.')) runStep('patch-tuesday-rebuild');
  });

  // ------------------------------------------------------------ first view

  loaded = true;
  start();
})();
