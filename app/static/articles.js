/* Article check -- "is this us?" for an article (the /articles page).

   Uses wall.js's $, $$, esc, num and brief.js's window.AIRender, so an answer
   is drawn, cited and marked exactly as the AI chat draws it.

   A check runs on the server's own thread (app/core/article_check.py); this
   page starts one, then polls it until it finishes. Every check is kept, so
   the rail lists the team's, and /articles#check=12 opens one -- a link that
   can go in Teams. The only things kept in this browser are which tab (link
   or text) was used last and the rail's filter. */
(() => {
  const main = document.getElementById('ac-main');
  if (!main || !window.AIRender) return;
  const R = window.AIRender;
  const form = $('#ac-form');
  const urlBox = $('#ac-url');
  const textBox = $('#ac-text');
  const titleBox = $('#ac-title');
  const goText = $('#ac-go-text');
  const count = $('#ac-count');
  const notice = $('#ac-notice');
  const report = $('#ac-report');
  const list = $('#ac-list');
  const quotaEl = $('#ac-quota');
  const filter = $('#ac-filter');
  const tabs = { url: $('#ac-tab-url'), text: $('#ac-tab-text') };
  const panes = { url: $('#ac-pane-url'), text: $('#ac-pane-text') };
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window */ } },
  };

  let checks = [];        // the rail
  let quota = null;
  let current = null;     // the open check, full
  let poll = null;
  let tick = null;
  let busy = false;
  let asked = 0;          // which open() answer is the one to show
  let confirming = null;  // the rail row asking "delete this check?"

  const EXPOSURE = {
    affected: ['Affected', 'bad'], possibly_affected: ['Possibly affected', 'warn'],
    not_affected: ['Not affected', 'good'], unknown: ['Exposure unknown', 'muted'],
    not_applicable: ['Not a software flaw', 'muted'],
  };
  const DASHBOARD = {
    on_the_board: ['Already on the board', 'good'],
    collected_not_shown: ['Collected but not shown', 'warn'],
    not_collected: ['Not collected yet', 'warn'],
    blind_spot: ['Blind spot', 'bad'],
    not_applicable: ['Outside what it tracks', 'muted'],
  };
  const KIND = {
    software_vulnerability: 'Software vulnerability', malicious_package: 'Malicious package',
    misconfiguration: 'Misconfiguration', campaign_or_technique: 'Campaign or technique',
    other: 'Other',
  };
  const TRASH = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/></svg>';
  const STAGES = [['reading', 'Reading the article'], ['researching', 'Researching the issue'],
                  ['checking', 'Checking our estate'], ['done', 'Report ready']];

  /* ------------------------------------------------------------- calls */

  async function call(path, body, method) {
    const opts = body === undefined && !method ? {} : {
      method: method || 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
      body: body === undefined ? undefined : JSON.stringify(body),
    };
    try {
      const r = await fetch(path, opts);
      let data = null;
      try { data = await r.json(); } catch { /* not JSON */ }
      return { status: r.status, data };
    } catch (err) {
      return { status: 0, data: { detail: `Could not reach the dashboard: ${err.message}` } };
    }
  }
  const detail = (res) => {
    const d = res.data && res.data.detail;
    if (typeof d === 'string') return d;
    return `The dashboard answered ${res.status}.`;
  };

  function showNotice(text) {
    notice.textContent = text || '';
    notice.hidden = !text;
  }

  /* An http(s) link from the server, or nothing. */
  function href(u) {
    try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : null; }
    catch { return null; }
  }
  function host(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return ''; } }

  /* --------------------------------------------------------------- rail */

  function badge(map, key, small) {
    const [label, tone] = map[key] || [];
    return label ? `<span class="ac-badge ${tone}${small ? ' sm' : ''}">${esc(label)}</span>` : '';
  }

  function quotaText() {
    if (!quota) return '';
    if (quota.unlimited) return `No daily limit for you · ${num(quota.used)} today`;
    return `${num(quota.left)} of ${num(quota.limit)} checks left today · resets at midnight UTC`;
  }

  function renderList() {
    quotaEl.textContent = quotaText();
    const q = (filter.value || '').trim().toLowerCase();
    const rows = checks.filter((c) => !q || `${c.title || ''} ${c.source_url || ''} ${c.owner || ''} ${c.headline || ''}`
      .toLowerCase().includes(q));
    if (!rows.length) {
      list.innerHTML = `<li class="ac-none">${checks.length ? 'Nothing matches.' : 'No articles checked yet.'}</li>`;
      return;
    }
    list.innerHTML = rows.map((c) => {
      const running = c.status === 'queued' || c.status === 'running';
      const state = running ? '<span class="ac-badge sm run">Running…</span>'
        : c.status === 'failed' ? '<span class="ac-badge sm muted">Didn’t finish</span>'
          : badge(EXPOSURE, c.exposure, true);
      const name = c.title || c.source_url || 'Pasted article';
      const asking = confirming === c.id;
      const del = c.can_delete && !asking
        ? `<button type="button" class="ac-del" data-del="${c.id}" aria-label="Delete “${esc(name)}”" title="Delete">${TRASH}</button>` : '';
      const ask = asking ? `<div class="ac-confirm" role="group" aria-label="Delete this check?">
          <span>Delete this check?</span>
          <button type="button" class="ac-yes" data-yes="${c.id}">Delete</button>
          <button type="button" class="ac-no" data-no="${c.id}">Cancel</button>
        </div>` : '';
      return `<li class="ac-li${asking ? ' is-asking' : ''}"><button type="button" class="ac-open" data-id="${c.id}"${current && current.id === c.id ? ' aria-current="true"' : ''}>
        <span class="ac-ltitle">${esc(name)}</span>
        <span class="ac-lmeta">${state}<span>${esc(c.owner || '')} · ${esc(R.when(c.created_at))}</span></span>
      </button>${del}${ask}</li>`;
    }).join('');
  }

  /* Deleting takes the check off everyone's list. It is hidden on the
     server, not erased, and still counts towards the day's allowance. */
  async function remove(id) {
    const res = await call(`/api/articles/${encodeURIComponent(id)}`, undefined, 'DELETE');
    confirming = null;
    if (res.status !== 200) { showNotice(detail(res)); renderList(); return; }
    if (current && String(current.id) === String(id)) showForm();
    await loadList();
    const first = $('.ac-open', list);
    if (first) first.focus(); else filter.focus();
  }

  async function loadList() {
    const res = await call('/api/articles');
    if (res.status !== 200) { quotaEl.textContent = detail(res); return; }
    checks = res.data.checks || [];
    quota = res.data.quota;
    renderList();
    updateGo();
  }

  /* ------------------------------------------------------------- report */

  function cites(refs) {
    return `<span class="cx-cites">${(refs || []).map((r) =>
      `<button type="button" class="bf-ref" data-ref="${esc(r)}" aria-expanded="false" title="Show the data behind this">${esc(r)}</button>`).join('')}</span>`;
  }

  function stepper(c) {
    const at = STAGES.findIndex(([k]) => k === c.stage);
    const secs = c.created_at ? Math.max(0, Math.round((Date.now() - new Date(c.created_at)) / 1000)) : 0;
    return `<ol class="ac-steps" aria-label="Progress">${STAGES.map(([k, label], i) => {
      const st = i < at ? 'done' : i === at ? 'now' : '';
      return `<li class="${st}"><span class="ac-stepdot" aria-hidden="true"></span>${esc(label)}${
        st === 'now' ? ' <span class="cx-dot" aria-hidden="true"></span>' : ''}</li>`;
    }).join('')}</ol>
    <p class="cx-usual" id="ac-elapsed">${num(secs)} s · usually one to three minutes</p>`;
  }

  function profileHtml(p) {
    if (!p) return '';
    const unconf = new Set(p.cves_unconfirmed || []);
    const cves = (p.cves || []).map((c) => unconf.has(c)
      ? `<span class="bf-unver" title="No public record confirmed this CVE">${esc(c)}</span>`
      : `<a class="bf-cve" href="#cve=${esc(c)}" title="Is Rapid7 reporting it?">${esc(c)}</a>`).join(' ');
    const products = (p.products || []).length ? `<table class="ac-table">
      <thead><tr><th>Product</th><th>Affected</th><th>Fixed</th></tr></thead><tbody>
      ${p.products.map((x) => `<tr><td><b>${esc([x.vendor, x.product].filter(Boolean).join(' '))}</b>${
        x.component ? `<div class="ac-dim">${esc(x.component)}</div>` : ''}${x.platforms ? `<div class="ac-dim">${esc(x.platforms)}</div>` : ''}</td>
        <td>${esc(x.affected || '—')}</td><td>${esc(x.fixed || '—')}</td></tr>`).join('')}
      </tbody></table>` : '';
    const pkgs = (p.packages || []).length ? `<div class="ac-row"><span>Packages</span><div>${p.packages.map((x) =>
      `<code>${esc(x.ecosystem ? `${x.ecosystem}:` : '')}${esc(x.name)}</code>${x.versions ? ` <span class="ac-dim">${esc(x.versions)}</span>` : ''}`).join('<br>')}</div></div>` : '';
    const ex = p.exploited || {};
    const exTxt = { yes: 'Yes, exploitation is reported', no: 'No exploitation reported', unknown: 'Not known' }[ex.status] || 'Not known';
    const intel = p.intel || {};
    const intelRows = [['Actor', intel.actor], ['Techniques', (intel.techniques || []).join('; ')],
      ['Targets', intel.targets], ['Abuses', (intel.abused || []).join('; ')]].filter(([, v]) => v);
    return `<section class="ac-sec">
      <h3 class="ac-h">The issue <span class="ac-kind">${esc(KIND[p.kind] || 'Other')}</span></h3>
      ${p.summary ? `<p class="ac-summary">${esc(p.summary)}</p>` : ''}
      ${cves ? `<div class="ac-row"><span>CVEs</span><div class="ac-cves">${cves}</div></div>` : ''}
      ${unconf.size ? `<p class="cx-warn">${num(unconf.size)} CVE${unconf.size === 1 ? '' : 's'} named by the AI could not be confirmed in a public record — marked <span class="bf-unver">like this</span>.</p>` : ''}
      ${products}
      ${pkgs}
      ${(p.conditions || []).length ? `<div class="ac-row"><span>Only when</span><ul class="ac-ul">${p.conditions.map((c) => `<li>${esc(c)}</li>`).join('')}</ul></div>` : ''}
      <div class="ac-row"><span>Exploited</span><div>${esc(exTxt)}${ex.basis ? ` <span class="ac-dim">— ${esc(ex.basis)}</span>` : ''}</div></div>
      ${(p.advisory_ids || []).length ? `<div class="ac-row"><span>Advisories</span><div>${p.advisory_ids.map((a) => `<code>${esc(a)}</code>`).join(' ')}</div></div>` : ''}
      ${intelRows.map(([k, v]) => `<div class="ac-row"><span>${esc(k)}</span><div>${esc(v)}</div></div>`).join('')}
      ${(p.uncertain || []).length ? `<div class="ac-row"><span>Not confirmed</span><ul class="ac-ul">${p.uncertain.map((u) => `<li>${esc(u)}</li>`).join('')}</ul></div>` : ''}
    </section>`;
  }

  function marked(m, names) {
    return m && m.text ? R.decorate(m.text, names, m.unverified) : '';
  }

  function estateHtml(e, names) {
    const points = (e.items || []).map((it) => {
      const stop = /[.?!:]$/.test(it.title.trim()) ? '' : '.';
      return `<li class="bf-item"><b>${R.decorate(it.title, names, it.unverified)}${stop}</b>
        ${R.decorate(it.text, names, it.unverified)} ${cites(it.refs)}
        <div class="bf-refbox" hidden></div></li>`;
    }).join('');
    const warn = [];
    if (e.unverified_count) {
      warn.push(`${num(e.unverified_count)} detail${e.unverified_count === 1 ? '' : 's'} ${e.unverified_count === 1 ? 'is' : 'are'} not in the data the AI was given — marked <span class="bf-unver">like this</span>. Check against the board.`);
    }
    if ((e.removed || []).length) {
      warn.push(`${num(e.removed.length)} point${e.removed.length === 1 ? ' was' : 's were'} removed because ${e.removed.length === 1 ? 'it' : 'they'} cited nothing in the data.`);
    }
    const v = e.visibility || {};
    const gaps = (v.gaps || []).map((g) => `<li>${marked(g, names)}</li>`).join('');
    const steps = (e.next_steps || []).map((s) => `<li>${marked(s, names)}</li>`).join('');
    return `
      ${points ? `<section class="ac-sec"><h3 class="ac-h">What we found in our estate</h3><ul class="cx-points">${points}</ul>
        ${warn.map((w) => `<p class="cx-warn">${w}</p>`).join('')}</section>` : ''}
      ${v.summary || gaps || v.close_gap ? `<section class="ac-sec"><h3 class="ac-h">Could the dashboard see it?</h3>
        ${v.summary ? `<p>${marked(v.summary, names)}</p>` : ''}
        ${gaps ? `<div class="ac-row"><span>Gaps</span><ul class="ac-ul">${gaps}</ul></div>` : ''}
        ${v.close_gap ? `<div class="ac-row"><span>To close it</span><div>${marked(v.close_gap, names)}</div></div>` : ''}
      </section>` : ''}
      ${steps ? `<section class="ac-sec"><h3 class="ac-h">Next steps</h3><ol class="ac-ol">${steps}</ol></section>` : ''}`;
  }

  function sourcesHtml(r, p) {
    const src = (p && p.sources) || (r && r.sources) || [];
    if (!src.length) return '';
    return `<section class="ac-sec"><h3 class="ac-h">Sources</h3><ul class="ac-sources">${src.map((s) => {
      const u = href(s.url);
      return `<li>${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(host(u))}</a>` : esc(s.url)}
        <span class="ac-dim">${esc(s.what || '')}${s.read ? '' : ' · found by web search, not opened'}</span></li>`;
    }).join('')}</ul></section>`;
  }

  function looked(log) {
    return (log || []).map((x) => `${R.decorate((R.TOOL_LABEL[x.tool] || (() => x.tool))(x.args || {}), {}, [])}${
      x.items != null ? ` <span>(${num(x.items)})</span>` : ''}`).join(' · ');
  }

  function detailsHtml(c) {
    const res = c.result || {};
    const r = res.research || {};
    const e = res.estate || {};
    const names = e.names || {};
    const secs = (e.new_sections || []).map((n) => [n, (e.facts || { sections: {} }).sections[n]]).filter(([, s]) => s);
    const bits = [c.model, c.tokens ? `${num((c.tokens.input || 0) + (c.tokens.output || 0))} tokens` : '',
      r.web_search ? `web search ${r.web_search}` : ''].filter(Boolean);
    return `<details class="cx-meta"><summary>${esc(bits.join(' · ') || 'Details')}</summary>
      <div class="cx-metabody">
        ${e.data_note ? `<p class="cx-note">${R.decorate(e.data_note, names, [])}</p>` : ''}
        ${r.error ? `<p class="cx-note">The research step reported: ${esc(r.error)}</p>` : ''}
        <div class="bf-looked">Researched: ${looked(r.looked_at) || 'the article only'}</div>
        <div class="bf-looked">Checked on the board: ${looked(e.looked_at) || 'nothing'}</div>
        ${c.article_chars ? `<div class="bf-looked">Article: ${num(c.article_chars)} characters read${c.input_kind === 'text' ? ' (pasted)' : ''}.</div>` : ''}
        ${secs.length ? `<details class="bf-data"><summary>The data it found</summary>${secs.map(([name, sec]) =>
          `<div class="bf-dsec"><b>${esc(name.replace(/_/g, ' '))}</b> — ${esc(sec.about)}
            ${sec.items.map((it) => R.factHtml({ about: '', item: R.restore(it, names) })
              .replace('<div class="bf-fabout"></div>', `<div class="bf-fabout">${esc(it.ref)}</div>`)).join('')}</div>`).join('')}</details>` : ''}
      </div></details>`;
  }

  /* Rapid7's lag, worked out on the server from the CVE dates (not the AI).
     A Rapid7 "nothing found" on a CVE a few days old is not proof yet. */
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function day(iso, withYear) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso || '');
    if (!m) return '';
    return `${Number(m[3])} ${MONTHS[Number(m[2]) - 1]}${withYear ? ` ${m[1]}` : ''}`;
  }
  const plural = (n, word) => `${num(n)} ${word}${n === 1 ? '' : 's'}`;

  function timingHtml(c) {
    const t = c.result && c.result.timing;
    if (!t) return '';
    const yr = (iso) => (iso || '').slice(0, 4) !== (t.checked_on || '').slice(0, 4);
    const snap = t.rapid7_at
      ? `Rapid7 data used: pulled ${esc(day(t.rapid7_at, yr(t.rapid7_at)))} ${esc(t.rapid7_at.slice(11, 16))} UTC${
        t.rapid7_days >= 2 ? ` — ${plural(t.rapid7_days, 'day')} old when checked, so run a refresh first next time` : ''}.`
      : 'The time of the Rapid7 data could not be read.';
    const again = c.input_kind === 'url' && href(c.source_url)
      ? `<button type="button" class="nx-btn" data-again="${esc(href(c.source_url))}">Check this article again</button>` : '';
    let title; let body; let tone = '';
    if (t.state === 'new') {
      const n = t.newest;
      const verdict = {
        affected: 'Rapid7 may find more hosts once its checks land.',
        possibly_affected: 'Rapid7 may settle this either way once its checks land.',
        not_affected: 'If this answer rests on Rapid7 finding nothing, treat it as provisional until then.',
        unknown: 'Rapid7 may be able to answer this once its checks land.',
      }[c.exposure] || '';
      tone = ' is-new';
      title = 'Rapid7 may not have caught up yet';
      body = `${esc(n.cve)} was published ${esc(day(n.published))}, ${n.days === 0 ? 'the same day as this check' : `${plural(n.days, 'day')} before this check`}.
        Rapid7 can take several days to add checks for a new CVE, and the dashboard picks them up at the next daily refresh.
        ${esc(verdict)} Check again on or after <b>${esc(day(t.recheck_on))}</b>.`;
    } else if (t.state === 'no_cve') {
      tone = ' is-new';
      title = 'No CVE yet, so nothing for Rapid7 to check';
      body = 'Rapid7 adds checks by CVE, so it will not show this until a CVE is assigned, and then usually some days later. Check again once one is published.';
    } else if (t.state === 'undated') {
      title = 'Rapid7 timing';
      body = 'No publish date was found for the CVE, so it is not clear whether Rapid7 has caught up. If it is very recent, check again in a few days.';
    } else {
      const n = t.newest;
      title = 'Rapid7 timing';
      body = `${esc(n.cve)} was published ${esc(day(n.published, true))}, ${plural(n.days, 'day')} before this check, so Rapid7 has had time to add checks.`;
      return `<section class="ac-sec ac-timing"><h3 class="ac-h">${title}</h3>
        <p class="ac-dim">${body} ${snap}</p></section>`;
    }
    return `<section class="ac-sec ac-timing${tone}"><h3 class="ac-h">${title}</h3>
      <p>${body}</p><p class="ac-dim">${snap}</p>${again ? `<div class="ac-actions">${again}</div>` : ''}</section>`;
  }

  /* ManageEngine (display only): servers lacking a patch for the article's
     CVEs, looked up when the check ran. Not part of the AI's verdict. */
  function serversHtml(c) {
    const sv = c.result && c.result.servers;
    if (!sv) return '';
    const by = Object.entries(sv.by_cve || {});
    const rows = by.map(([cve, a]) => (a.known
      ? `<li><b>${esc(cve)}</b>: ${a.servers ? `fix missing on <b>${num(a.servers)}</b> server${a.servers === 1 ? '' : 's'}` : 'fix installed on every server ManageEngine manages'}${a.kbs.length ? ` (${esc(a.kbs.slice(0, 4).join(', '))})` : ''}${a.hosts.length ? `<br><span class="ac-dim">${esc(a.hosts.slice(0, 12).join(', '))}${a.servers > 12 ? '…' : ''}</span>` : ''}</li>`
      : `<li><b>${esc(cve)}</b>: ManageEngine has no patch for it (it covers Microsoft and the third-party apps on its catalogue)</li>`)).join('');
    const at = sv.at ? ` ManageEngine data pulled ${esc(day(sv.at, false))} ${esc(String(sv.at).slice(11, 16))} UTC.` : '';
    return `<section class="ac-sec"><h3 class="ac-h">Servers (ManageEngine)</h3>
      ${rows ? `<ul class="ac-svlist">${rows}</ul>` : ''}
      <p class="ac-dim">${sv.problem ? `${esc(sv.problem)} ` : ''}Shown beside the verdict, not part of it.${at}</p></section>`;
  }

  function checkAgain(url) {
    showForm();
    selectTab('url');
    urlBox.value = url;
    urlBox.focus();
    showNotice('The link is filled in. Start the check when ready (it uses one of today’s checks).');
  }

  function followUp(c) {
    const p = c.profile || {};
    const unconf = new Set(p.cves_unconfirmed || []);
    const cves = (p.cves || []).filter((x) => !unconf.has(x));    // only confirmed ones
    const what = cves.length ? cves.slice(0, 6).join(', ')
      : (p.products || []).map((x) => [x.vendor, x.product].filter(Boolean).join(' ')).slice(0, 3).join(', ')
        || (p.packages || []).map((x) => x.name).slice(0, 6).join(', ');
    if (!what) return '';
    const q = `Are we exposed to ${what}?`.slice(0, 480);
    return `<a class="nx-btn nx-btn-ai" href="/chat#ask=${encodeURIComponent(q)}">${esc('Ask a follow-up in AI chat')}</a>`;
  }

  function renderReport() {
    const c = current;
    if (!c) { report.hidden = true; report.innerHTML = ''; return; }
    const u = href(c.source_url);
    const head = `<header class="ac-rhead">
      <h2 class="ac-rtitle">${esc(c.title || (u ? host(u) : 'Pasted article'))}</h2>
      <div class="ac-rmeta">${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(host(u))}</a> · ` : (c.input_kind === 'text' ? 'Pasted text · ' : '')}checked by ${esc(c.owner || 'someone')} · ${esc(R.when(c.created_at))}</div>
    </header>`;
    let body;
    if (c.status === 'queued' || c.status === 'running') {
      body = `<div class="ac-card">${stepper(c)}</div>`;
    } else if (c.status === 'failed') {
      body = `<div class="ac-card"><p class="cx-fail">This check didn’t finish: ${esc(c.error || 'unknown reason')}</p>
        ${c.input_kind === 'url' ? '<p class="ac-dim">If the site blocks automated readers, start a new check and paste the text.</p>' : ''}</div>
        ${profileHtml(c.profile)}${c.result ? detailsHtml(c) : ''}`;
    } else {
      const e = (c.result && c.result.estate) || {};
      const names = e.names || {};
      body = `
        <p class="ac-aimark"><span class="ac-badge muted sm">AI-written</span> From the article, public records and the board's own data. Every point cites what it rests on; anything that could not be confirmed is marked.</p>
        <div class="ac-verdicts">
          <div class="ac-verdict"><span class="ac-vlab">Are we exposed?</span>${badge(EXPOSURE, c.exposure)}</div>
          <div class="ac-verdict"><span class="ac-vlab">Would the dashboard have shown it?</span>${badge(DASHBOARD, c.dashboard)}</div>
        </div>
        <p class="cx-lead">${R.decorate(e.headline || c.headline || '', names, e.headline_unverified)}</p>
        ${estateHtml(e, names)}
        ${profileHtml(c.profile)}
        ${sourcesHtml(c.result && c.result.research, c.profile)}
        ${timingHtml(c)}
        ${serversHtml(c)}
        <div class="ac-actions">${followUp(c)}</div>
        ${detailsHtml(c)}`;
    }
    report.innerHTML = `${head}<div class="cx-ans">${body}</div>`;
    report.hidden = false;
  }

  /* --------------------------------------------------------------- flow */

  function setMode(viewing) {
    main.classList.toggle('is-empty', !viewing);
    form.hidden = viewing;
    $('#ac-new').hidden = !viewing;        // the form is already showing
  }

  function stopPolling() {
    clearTimeout(poll); poll = null;
    clearInterval(tick); tick = null;
  }

  async function open(id, { quiet } = {}) {
    stopPolling();
    const mine = ++asked;
    const res = await call(`/api/articles/${encodeURIComponent(id)}`);
    if (mine !== asked) return;            // another check was opened meanwhile
    if (res.status !== 200) {
      if (!quiet) showNotice(detail(res));
      return;
    }
    const before = current && current.id === res.data.id ? current.status : null;
    current = res.data;
    setMode(true);
    renderReport();
    renderList();
    const running = current.status === 'queued' || current.status === 'running';
    if (running) {
      tick = setInterval(() => {
        const el = $('#ac-elapsed');
        if (el && current && current.created_at) {
          const s = Math.max(0, Math.round((Date.now() - new Date(current.created_at)) / 1000));
          el.textContent = `${num(s)} s · usually one to three minutes`;
        }
      }, 1000);
      poll = setTimeout(() => open(current.id, { quiet: true }), 2500);
    } else if (before && before !== current.status) {
      loadList();                          // its verdict now shows in the rail
    }
  }

  function showForm() {
    stopPolling();
    asked += 1;                            // an answer still on its way is not shown
    current = null;
    if (location.hash) history.replaceState(null, '', location.pathname);
    showNotice('');
    renderReport();
    renderList();
    setMode(false);
    (activeTab() === 'text' ? textBox : urlBox).focus();
  }

  function activeTab() { return tabs.text.getAttribute('aria-selected') === 'true' ? 'text' : 'url'; }

  function selectTab(which) {
    for (const k of ['url', 'text']) {
      tabs[k].setAttribute('aria-selected', String(k === which));
      tabs[k].tabIndex = k === which ? 0 : -1;
      panes[k].hidden = k !== which;
    }
    store.set('articles.tab', which);
    updateGo();
  }

  function updateGo() {
    const n = textBox.value.trim().length;
    count.textContent = `${num(n)} character${n === 1 ? '' : 's'}${n && n < 200 ? ' · at least 200' : ''}`;
    const spent = quota && !quota.unlimited && quota.left <= 0;
    goText.disabled = busy || spent || n < 200;
    $('#ac-go-url').disabled = busy || spent;
  }

  async function start() {
    if (busy) return;
    const body = activeTab() === 'url' ? { url: urlBox.value.trim() }
      : { text: textBox.value, title: titleBox.value.trim() };
    if (body.url === '') { showNotice('Paste a link to the article.'); urlBox.focus(); return; }
    busy = true;
    updateGo();
    showNotice('');
    const res = await call('/api/articles', body);
    busy = false;
    updateGo();
    if (res.status !== 202) { showNotice(detail(res)); return; }
    urlBox.value = ''; textBox.value = ''; titleBox.value = '';
    updateGo();
    history.replaceState(null, '', `#check=${res.data.id}`);
    await loadList();
    open(res.data.id);
  }

  function fromHash() {
    const m = location.hash.match(/^#check=(\d+)$/);
    if (m) open(m[1]);
    return !!m;
  }

  /* ------------------------------------------------------------- events */

  form.addEventListener('submit', (e) => { e.preventDefault(); start(); });
  textBox.addEventListener('input', updateGo);
  tabs.url.addEventListener('click', () => selectTab('url'));
  tabs.text.addEventListener('click', () => selectTab('text'));
  $('.ac-tabs').addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    const next = activeTab() === 'url' ? 'text' : 'url';
    selectTab(next);
    tabs[next].focus();
  });
  $('#ac-new').addEventListener('click', showForm);
  report.addEventListener('click', (e) => {
    const b = e.target.closest('[data-again]');
    if (b) checkAgain(b.dataset.again);
  });
  list.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || confirming === null) return;
    const id = confirming;
    confirming = null;
    renderList();
    const back = $(`[data-del="${id}"]`, list);
    if (back) back.focus();
  });
  filter.addEventListener('input', () => { store.set('articles.filter', filter.value); renderList(); });
  list.addEventListener('click', (e) => {
    const del = e.target.closest('[data-del]');
    if (del) {
      confirming = Number(del.dataset.del);
      renderList();
      const yes = $(`[data-yes="${confirming}"]`, list);
      if (yes) yes.focus();
      return;
    }
    const yes = e.target.closest('[data-yes]');
    if (yes) { yes.disabled = true; remove(yes.dataset.yes); return; }
    const no = e.target.closest('[data-no]');
    if (no) {
      const id = no.dataset.no;
      confirming = null;
      renderList();
      const back = $(`[data-del="${id}"]`, list);
      if (back) back.focus();
      return;
    }
    const b = e.target.closest('button[data-id]');
    if (!b) return;
    history.replaceState(null, '', `#check=${b.dataset.id}`);
    showNotice('');
    open(b.dataset.id);
    // On a narrow screen the rail sits under the report: bring the report up.
    if (window.matchMedia('(max-width:1100px)').matches) main.scrollIntoView({ block: 'start', behavior: 'smooth' });
  });
  report.addEventListener('click', (e) => {
    const ref = e.target.closest('.bf-ref');
    if (!ref || !current) return;
    const item = ref.closest('.bf-item');
    const refbox = item.querySelector('.bf-refbox');
    const isOpen = ref.getAttribute('aria-expanded') === 'true';
    $$('.bf-ref', item).forEach((x) => x.setAttribute('aria-expanded', 'false'));
    if (isOpen) { refbox.hidden = true; return; }
    const est = (current.result && current.result.estate) || {};
    const f = R.factFor({ facts: est.facts || { sections: {} }, names: est.names || {} }, ref.dataset.ref);
    refbox.innerHTML = f ? R.factHtml(f) : '';
    refbox.hidden = !f;
    ref.setAttribute('aria-expanded', 'true');
  });
  /* #cve= links (the CVE drawer) change the hash too: only ours, or an
     emptied one, change what is shown. */
  window.addEventListener('hashchange', () => {
    if (location.hash.startsWith('#check=')) fromHash();
    else if (!location.hash && current) showForm();
  });

  selectTab(store.get('articles.tab') === 'text' ? 'text' : 'url');
  filter.value = store.get('articles.filter') || '';
  loadList();
  if (!fromHash()) setMode(false);
})();
