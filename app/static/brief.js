/* The AI's shared pieces, on every page; uses wall.js's esc.

   The AI button in the top bar is a plain link to the AI chat page (/chat):
   a full page reads better than a pop-out drawer. What is left here:

     - window.AIRender: how an answer is drawn (chat.js uses it). Kept apart
       from the page so the safeguards live in one place:
         - which row of the board each point came from (the V1 / E3 chips open
           the fact itself, with real names put back);
         - anything the model said that is NOT in the data it was given --
           marked, never silently shown as fact (app/core/brief_ai.py checks);
       Hostnames went to OpenAI as HOST-n placeholders; they are put back here.
     - links that used to open the drawer still work: <any page>#brief=workplaceit
       or #ask=<question> now opens the chat page and asks it, and `B` opens
       the chat page from anywhere. */
(() => {
  const TOOL_LABEL = {
    search_cves: (a) => `CVE search (${(a.cves || []).join(', ')})`,
    search_findings: (a) => `open findings matching “${a.text}”`,
    search_software: (a) => `installed software matching “${a.text}”`,
    software_by_kind: (a) => `installed software that looks like “${a.kind}”`,
    search_intel: (a) => `intel matching “${a.text}”${a.days ? ` (${a.days} days)` : ''}`,
    host_details: (a) => `host ${a.host}`,
    board_overview: (a) => `board overview (${a.area})`,
    vuln_trends: (a) => `vulnerability trends (${a.scope}${a.days ? `, ${a.days} days` : ''})`,
    vuln_stats: (a) => `vulnerability totals (${a.scope})`,
    search_patches: (a) => `NinjaOne patches${a.text ? ` matching “${a.text}”` : ''}`,
    software_exposure: (a) => `versions and vulnerabilities of “${a.product}”`,
    search_packages: (a) => `code dependencies for ${(a.names || []).length} package${(a.names || []).length === 1 ? '' : 's'}`,
    export_csv: (a) => `CSV export (${a.kind}${a.text ? `: “${a.text}”` : ''}${a.products ? `: ${a.products.length} products` : ''}${a.version ? ` ${a.version}` : ''}${
      a.hosts ? `: ${a.hosts.length} hosts` : ''}${a.scope && a.scope !== 'all' ? `, ${a.scope}s` : ''})`,
    analyst_findings: (a) => `the dashboard's own verdicts${a.text ? ` for “${a.text}”` : ''}${
      a.state && a.state !== 'open' ? ` (${a.state === 'any' ? 'all decisions' : a.state})` : ''}`,
    lookup_advisory: (a) => `collected advisories (${(a.ids || []).join(', ')})`,
    coverage: (a) => `tool coverage (${a.scope === 'all' ? 'all hosts' : `${a.scope}s`})`,
    supplier_watchlist: (a) => `supplier watchlist${a.text ? ` for “${a.text}”` : ''}`,
    ai_threats: (a) => `the AI threats page (${a.part})`,
    team_notes: (a) => `the team's notes${a.status && a.status !== 'any' ? ` (${a.status.replace('_', ' ')})` : ''}${a.text ? ` matching “${a.text}”` : ''}`,
    software_decisions: (a) => `software register verdicts${a.text ? ` for “${a.text}”` : ''}${a.verdict && a.verdict !== 'any' ? ` (${a.verdict})` : ''}`,
    feed_coverage: (a) => `feeds that cover “${[a.vendor, a.product].filter(Boolean).join(' ')}”`,
    os_breakdown: (a) => (a.product ? `operating systems running “${a.product}”` : 'operating systems in the inventory'),
    /* The article check's research step (articles.js shows these too). */
    find_cves: (a) => `CVEs matching “${a.text || ''}”`,
    cve_record: (a) => `public CVE records (${(a.cves || []).join(', ')})`,
    read_page: (a) => `the page ${a.url || ''}`,
    web_search: (a) => `web search (${a.searches || 0})`,
  };

  /* ------------------------------------------------------------ text */

  /* Escape first, then decorate tokens -- they are alphanumeric, so nothing
     a decoration inserts can be reached by what the model wrote. */
  function decorate(text, names, unverified) {
    const bad = new Set(unverified || []);
    let h = esc(text);
    h = h.replace(/\b(HOST|REPO)-\d+\b/g, (t) => {
      if (bad.has(t) || !names[t]) return `<span class="bf-unver" title="Not in the data the AI was given">${t}</span>`;
      return `<b class="bf-name" title="${t} — sent to the AI as a placeholder">${esc(names[t])}</b>`;
    });
    h = h.replace(/CVE-\d{4}-\d{4,7}/gi, (c) => bad.has(c.toUpperCase())
      ? `<span class="bf-unver" title="Not in the data the AI was given">${c}</span>`
      : `<a class="bf-cve" href="#cve=${c.toUpperCase()}" title="Is Rapid7 reporting it?">${c}</a>`);
    /* Numbers last, and only whole tokens, so a flagged "312" does not also
       mark the 312 inside a hostname or a CVE that is already decorated. */
    for (const n of bad) {
      if (/^\d[\d.]*$/.test(n)) {
        h = h.replace(new RegExp(`(^|[^\\w.>-])(${n.replace('.', '\\.')})(?![\\w.])`, 'g'),
          '$1<span class="bf-unver" title="Not in the data the AI was given">$2</span>');
      }
    }
    return h;
  }

  function restore(value, names) {
    if (typeof value === 'string') return value.replace(/\b(HOST|REPO)-\d+\b/g, (t) => names[t] || t);
    if (Array.isArray(value)) return value.map((v) => restore(v, names));
    if (value && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, restore(v, names)]));
    }
    return value;
  }

  function factFor(res, ref) {
    for (const sec of Object.values(res.facts.sections)) {
      const it = sec.items.find((i) => i.ref === ref);
      if (it) return { about: sec.about, item: restore(it, res.names) };
    }
    return null;
  }

  function factHtml(f) {
    const rows = Object.entries(f.item).filter(([k, v]) => k !== 'ref' && v !== null && v !== ''
      && !(Array.isArray(v) && !v.length));
    return `<div class="bf-fact"><div class="bf-fabout">${esc(f.about)}</div>${rows.map(([k, v]) =>
      `<div><span>${esc(k.replace(/_/g, ' '))}</span><b>${esc(Array.isArray(v) ? v.join(', ') : String(v))}</b></div>`).join('')}</div>`;
  }

  function when(iso) {
    if (!iso) return '';
    const d = new Date(/[zZ]|[+-]\d\d:\d\d$/.test(iso) ? iso : iso + 'Z');
    return d.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
  }

  /* The CSV was built on the server with real hostnames and arrives with the
     answer; the model only ever saw its row count. Saved from a Blob, so
     nothing about it is fetched again. The BOM makes Excel read it as UTF-8. */
  function download(x) {
    const url = URL.createObjectURL(new Blob(['\ufeff' + x.csv], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = x.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  window.AIRender = { decorate, restore, factFor, factHtml, download, when, TOOL_LABEL };

  /* ------------------------------------------- links that used to open a drawer */

  /* #brief=<area> asked for one of the drawer's briefs. The chat asks the same
     question in words, and the AI answers it from the board's own ranking
     (the board_overview tool; rule 16 in app/core/ask_ai.py). */
  const BRIEFS = {
    summary: 'Summarise today',
    soc: 'What should SOC prioritise today?',
    workplaceit: 'What should Workplace IT prioritise today?',
    servers: 'What should the server team prioritise today?',
    dev: 'What should developers prioritise today?',
  };
  const onChat = location.pathname === '/chat';

  function redirect() {
    if (onChat) return;                 // the chat page reads #ask= itself
    const a = location.hash.match(/^#ask=(.+)$/i);
    const b = location.hash.match(/^#brief=(\w+)/i);
    const question = a ? decodeURIComponent(a[1].replace(/\+/g, ' ')).trim()
      : (b ? BRIEFS[b[1].toLowerCase()] : null);
    if (question) location.replace(`/chat#ask=${encodeURIComponent(question)}`);
  }
  window.addEventListener('hashchange', redirect);
  redirect();

  document.addEventListener('keydown', (e) => {
    if (e.key.toLowerCase() !== 'b' || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    e.preventDefault();
    if (onChat) { const box = document.getElementById('ch-q'); if (box) box.focus(); }
    else location.href = '/chat';
  });
})();
