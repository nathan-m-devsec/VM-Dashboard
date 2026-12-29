/* The triage funnel (Posture) and the host map (Exposure).

   Both are drawn at the size they are shown, in plain SVG, and both keep
   "not known" visibly apart from "fine": hollow and dashed, never a colour. */

/* Redraw when the box changes width, once per frame. */
function nxvOnWidth(el, draw) {
  let w = 0, raf = 0;
  new ResizeObserver(() => {
    const now = Math.round(el.clientWidth);
    if (!now || Math.abs(now - w) < 2) return;
    w = now;
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(() => draw(w));
  }).observe(el);
}

/* ------------------------------------------------------------- the funnel */

async function nxFunnel(el, noteEl) {
  let d;
  try { d = await api('/api/funnel'); } catch (e) {
    el.innerHTML = `<div class="emptystate panel"><b>The funnel could not be read.</b> ${esc(e.message)}</div>`;
    return;
  }
  if (!d.tracked) {
    el.innerHTML = '<div class="emptystate panel"><b>No CVEs collected yet.</b> Run a refresh from the Collection page.</div>';
    return;
  }
  if (!d.inventory) {
    el.innerHTML = `<div class="emptystate panel"><b>${num(d.tracked)} CVEs collected, but no inventory to check them against.</b>
      What affects us is not known until the inventory is loaded.</div>`;
    return;
  }
  if (noteEl) {
    noteEl.textContent = d.as_of
      ? `counted in CVEs · checked ${new Date(d.as_of).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}`
      : 'counted in CVEs';
  }
  const share = (n, of) => {
    if (!of) return '';
    const p = (n / of) * 100;
    return p && p < 1 ? 'under 1%' : `${Math.round(p)}%`;
  };
  const stages = [
    { n: d.tracked, label: 'Tracked', sub: 'CVEs collected from every feed', href: '/intake' },
    { n: d.affected, label: 'Affect us', sub: `confirmed on our machines · ${share(d.affected, d.tracked)}`,
      href: '/queue#since=all&view=flat&confidence=vulnerable' },
    { n: d.exploited, label: 'Being exploited', sub: `on a known-exploited list · ${share(d.exploited, d.affected) || '0%'}`, href: '#rep-kev' },
    { n: d.first, label: 'Top of the queue', sub: 'priority 1, one per product', href: '/queue', hot: d.first > 0,
      title: `One CVE stands for each product, so fixing it usually covers the others. The queue holds ${d.queue_limit} rows at most.` },
  ];
  const out = [
    d.set_aside && `<b>${num(d.set_aside)}</b> set aside: no match to anything we run`,
    d.absent && `<b>${num(d.absent)}</b> checked and not present`,
    d.decided && `<b>${num(d.decided)}</b> accepted or closed by the team`,
  ].filter(Boolean);
  el.innerHTML = `<div class="nxf">
    <ol class="nxf-stages">${stages.map((s) => `<li>
      <a class="nxf-stage${s.hot ? ' is-hot' : ''}" href="${s.href}"${s.title ? ` title="${esc(s.title)}"` : ''}>
        <span class="nxf-n">${num(s.n)}</span><span class="nxf-l">${esc(s.label)}</span><span class="nxf-s">${esc(s.sub)}</span></a></li>`).join('')}</ol>
    <div class="nxf-band" aria-hidden="true"></div>
    <div class="nxf-foot">
      <ul class="nxf-out">${out.map((o) => `<li>${o}</li>`).join('')}<li>Band height shows order, not exact scale</li>${
        d.p1_other ? `<li><b>${num(d.p1_other)}</b> more priority 1 not shown here: no CVE on our machines</li>` : ''}</ul>
      ${d.unknown ? `<a class="nxf-unk" href="/queue#since=all&amp;view=flat&amp;confidence=unknown">
        <span class="nxf-n">${num(d.unknown)}</span>
        <span><b>No clear answer</b><span class="nxf-s">not scanned, version unknown or outside our tools${
          d.unknown_exploited ? ` · <strong>${num(d.unknown_exploited)} of them being exploited</strong>` : ''}</span></span></a>` : ''}
    </div>
  </div>`;

  const band = $('.nxf-band', el);
  nxvOnWidth(band, (W) => {
    const H = 132, mid = H / 2, col = W / 4;
    /* Log scale: 7,963 to 4 on a straight scale is a cliff and a hairline. */
    const top = Math.log10(d.tracked + 1);
    const half = (n) => (n ? Math.max(3, (Math.log10(n + 1) / top) ** 1.5 * (mid - 2)) : 1);
    const hs = stages.map((s) => half(s.n));
    let up = `M0 ${(mid - hs[0]).toFixed(1)}`, down = '';
    hs.forEach((h, i) => {
      const flat = i * col + col * 0.5, next = i < 3 ? hs[i + 1] : h, x2 = (i + 1) * col, m = (flat + x2) / 2;
      up += `L${flat.toFixed(1)} ${(mid - h).toFixed(1)}C${m.toFixed(1)} ${(mid - h).toFixed(1)} ${m.toFixed(1)} ${(mid - next).toFixed(1)} ${x2.toFixed(1)} ${(mid - next).toFixed(1)}`;
      down = `C${m.toFixed(1)} ${(mid + next).toFixed(1)} ${m.toFixed(1)} ${(mid + h).toFixed(1)} ${flat.toFixed(1)} ${(mid + h).toFixed(1)}L${(i * col).toFixed(1)} ${(mid + h).toFixed(1)}${down}`;
    });
    const path = `${up}L${W} ${(mid + hs[3]).toFixed(1)}${down}Z`;
    /* The unanswered leave the band where they stop being answered, and run
       down to their own box: they did not get narrower, they went missing. */
    const x0 = col * 1.05, y0 = mid + hs[1] * 0.9, xe = W * 0.75;
    band.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" focusable="false">
      <defs>
        <linearGradient id="nxf-g" x1="0" x2="1"><stop offset="0" stop-color="var(--accent-dim)" stop-opacity=".3"/>
          <stop offset=".45" stop-color="var(--accent)" stop-opacity=".6"/><stop offset=".72" stop-color="var(--accent)"/>
          <stop offset=".84" stop-color="var(--bad)"/></linearGradient>
        <pattern id="nxf-dots" width="12" height="8" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="var(--ink)" opacity=".34"/><circle cx="8" cy="6" r="1" fill="var(--ink)" opacity=".2"/></pattern>
        <clipPath id="nxf-c"><path d="${path}"/></clipPath></defs>
      ${d.unknown ? `<path class="nxf-leak" d="M${x0.toFixed(1)} ${y0.toFixed(1)}C${(x0 + col * 0.35).toFixed(1)} ${H - 12} ${(x0 + col * 0.6).toFixed(1)} ${H - 12} ${(x0 + col).toFixed(1)} ${H - 12}L${(xe - 14).toFixed(1)} ${H - 12}Q${xe.toFixed(1)} ${H - 12} ${xe.toFixed(1)} ${H}"/>` : ''}
      <path d="${path}" fill="url(#nxf-g)"/>
      <g clip-path="url(#nxf-c)"><rect class="nxf-flow" x="-60" y="0" width="${W + 120}" height="${H}" fill="url(#nxf-dots)"/></g>
      ${[1, 2, 3].map((i) => `<line class="nxf-tick" x1="${(i * col).toFixed(1)}" x2="${(i * col).toFixed(1)}" y1="4" y2="${H - 4}"/>`).join('')}
    </svg>`;
  });
}

/* ------------------------------------------------------------ the host map

   One hexagon per machine. nxHostMap(el, opts) returns { draw } to call again
   when the hosts, the filters or the choices change.
     hosts()    every machine            matches(a)  passes the page's filters
     scanAge(a) days, or null            staleDays   the page's own threshold
     fill()/by() the two choices         open(a)     show this machine
     kev()      /api/exploited-hosts, null while it is read, false if it failed */

const NXH_OS = [[/windows server/i, 'Windows Server'], [/windows/i, 'Windows'], [/mac ?os|os x/i, 'macOS'],
  [/linux|ubuntu|debian|red hat|centos|suse|rocky|alma/i, 'Linux']];
const NXH_GROUP = {
  site: (a) => a.site || '',
  os: (a) => (a.os ? (NXH_OS.find(([re]) => re.test(a.os)) || [0, 'Other systems'])[1] : ''),
  plane: (a) => (a.plane === 'product' ? 'Product plane' : 'Corporate plane'),
  owner: (a) => a.owner || '',
};
const NXH_NONE = { site: 'No site recorded', os: 'System not recorded', owner: 'No owner recorded' };

/* Each way of colouring: its states, worst first, and which one a host is in.
   `none` is "not known", drawn hollow whatever the choice. */
function nxhFills(o) {
  const stale = (a) => { const d = o.scanAge(a); return d == null || d >= o.staleDays; };
  const blindWhy = (a) => (o.scanAge(a) == null ? 'never assessed' : stale(a) ? `last scan ${num(o.scanAge(a))} days before the snapshot`
    : 'no agent, so a scan may have missed things');
  /* The board's own verdicts, so this agrees with the funnel and the CVE drawer. */
  const k = o.kev();
  const on = k ? k.hosts : {}, unsure = new Set(k ? k.unsure : []), known = new Set(k ? k.known : []);
  const blind = (a) => stale(a) || !a.has_agent;
  return {
    kev: {
      states: { exploit: 'Exploited CVE open', none: 'Not known', clear: 'No exploited CVE found' },
      cves: (a) => on[shortName(a.host_name)] || [],
      of: (a) => {
        const h = shortName(a.host_name);
        if (on[h]) return 'exploit';
        return !k || unsure.has(h) || !known.has(h) || blind(a) ? 'none' : 'clear';
      },
      why: (a) => {
        const h = shortName(a.host_name);
        return !k ? 'the verdicts could not be read' : !known.has(h) ? 'not in the software inventory'
          : unsure.has(h) ? 'a version could not be compared' : blindWhy(a);
      },
    },
    finding: {
      states: { exploit: 'Working exploit', critical: 'Critical finding', other: 'Lesser findings', none: 'Not known', clear: 'Rapid7 found nothing' },
      of: (a) => {
        if (a.exploits > 0) return 'exploit';
        if (a.critical_vulns > 0) return 'critical';
        if (a.total_vulns > 0) return 'other';
        /* Zero findings is only good news from a scan that could have found some. */
        return blind(a) ? 'none' : 'clear';
      },
      why: blindWhy,
    },
    agent: {
      states: { critical: 'No agent', clear: 'Insight agent installed' },
      of: (a) => (a.has_agent ? 'clear' : 'critical'),
    },
    scan: {
      states: { critical: `${o.staleDays} days or more`, none: 'Never assessed', clear: `Within ${o.staleDays} days` },
      of: (a) => (o.scanAge(a) == null ? 'none' : stale(a) ? 'critical' : 'clear'),
      why: () => 'never assessed',
    },
  };
}

function nxHostMap(el, o) {
  let fills = nxhFills(o);
  let shown = [], at = -1, picked = '';
  el.innerHTML = `<div class="nxh-key" role="group" aria-label="Highlight one state"></div>
    <div class="nxh-groups" tabindex="0" role="application" aria-label="Host map. Arrow keys move between machines, Enter opens one."></div>
    <p class="nxh-say" aria-live="polite"></p><div class="nxh-tip" hidden></div>`;
  const key = $('.nxh-key', el), box = $('.nxh-groups', el), say = $('.nxh-say', el), tip = $('.nxh-tip', el);
  const name = (a) => a.host_name || a.rapid7_id || 'Unnamed machine';
  const words = (a, f) => {
    const s = f.of(a);
    const ids = f.cves ? f.cves(a) : [];
    return `${f.states[s]}${s === 'none' && f.why ? `: ${f.why(a)}` : ''}${ids.length
      ? `: ${ids.slice(0, 3).join(', ')}${ids.length > 3 ? ` and ${num(ids.length - 3)} more` : ''}` : ''}`;
  };
  const cur = () => fills[o.fill()] || fills.kev;

  function hexes(list, cols, r, f) {
    const w = r * Math.sqrt(3), h = r * 1.5, rows = Math.ceil(list.length / cols);
    const W = cols * w + (rows > 1 ? w / 2 : 0) + 2, H = (rows - 1) * h + r * 2 + 2;
    const k = r - 1.1;
    const hex = [0, 1, 2, 3, 4, 5].map((j) => {
      const t = (Math.PI / 3) * j + Math.PI / 6;
      return [k * Math.cos(t), k * Math.sin(t)];
    });
    return `<svg width="${W.toFixed(1)}" height="${H.toFixed(1)}" aria-hidden="true" focusable="false">${list.map((a, i) => {
      const row = Math.floor(i / cols), x = 1 + w / 2 + (i % cols) * w + (row % 2 ? w / 2 : 0), y = 1 + r + row * h;
      const s = f.of(a), n = shown.push({ a, s }) - 1;
      const off = !o.matches(a) || (picked && s !== picked);
      return `<g class="nxh-h is-${s}${off ? ' is-off' : ''}" data-i="${n}" transform="translate(${x.toFixed(1)} ${y.toFixed(1)})"><polygon points="${
        hex.map((p) => p.map((v) => v.toFixed(1)).join(',')).join(' ')}"/>${
        s === 'exploit' ? `<path d="M${-k * 0.3} ${-k * 0.3}L${k * 0.3} ${k * 0.3}M${k * 0.3} ${-k * 0.3}L${-k * 0.3} ${k * 0.3}"/>`
          : s === 'critical' ? `<circle r="${(k * 0.24).toFixed(1)}"/>` : ''}</g>`;
    }).join('')}</svg>`;
  }

  function draw() {
    fills = nxhFills(o);
    const hosts = o.hosts(), f = cur(), by = NXH_GROUP[o.by()] ? o.by() : 'site';
    shown = []; at = -1; tip.hidden = true;
    if (!hosts.length) {
      key.innerHTML = '';
      box.innerHTML = '<div class="emptystate panel"><b>No machines to draw.</b> Nothing has been read from Rapid7 yet, so this is empty rather than all clear.</div>';
      return;
    }
    if (f === fills.kev && o.kev() === null) {
      key.innerHTML = '';
      box.innerHTML = '<div class="loading">Checking every machine against the exploited CVEs…</div>';
      return;
    }
    const order = Object.keys(f.states), count = {};
    const groups = new Map();
    hosts.forEach((a) => {
      const s = f.of(a), g = NXH_GROUP[by](a);
      count[s] = (count[s] || 0) + 1;
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(a);
    });
    if (picked && !count[picked]) picked = '';
    key.innerHTML = order.map((s) => `<button type="button" class="nxh-k is-${s}" data-s="${s}" aria-pressed="${picked === s}"${count[s] ? '' : ' disabled'}>
      <svg width="16" height="16" viewBox="-8 -8 16 16" aria-hidden="true"><polygon points="6,3.5 0,7 -6,3.5 -6,-3.5 0,-7 6,-3.5"/>${
        s === 'exploit' ? '<path d="M-2 -2L2 2M2 -2L-2 2"/>' : s === 'critical' ? '<circle r="1.7"/>' : ''}</svg>
      ${esc(f.states[s])} <b>${num(count[s] || 0)}</b></button>`).join('');
    const r = hosts.length > 2500 ? 5.5 : hosts.length > 900 ? 8 : 11;
    const room = Math.max(6, Math.floor((box.clientWidth - 28) / (r * Math.sqrt(3))) - 1);
    box.innerHTML = [...groups].sort((x, y) => !x[0] - !y[0] || y[1].length - x[1].length).map(([g, list]) => {
      list.sort((x, y) => order.indexOf(f.of(x)) - order.indexOf(f.of(y)) || (y.risk_score || 0) - (x.risk_score || 0)
        || name(x).localeCompare(name(y)));
      const cols = Math.min(list.length, room, Math.max(4, Math.ceil(Math.sqrt(list.length * 2.1))));
      return `<section class="nxh-g"><h3>${esc(g || NXH_NONE[by])} <span>${num(list.length)}</span></h3>${hexes(list, cols, r, f)}</section>`;
    }).join('');
  }

  function point(i) {
    const old = $('.nxh-h.is-at', box);
    if (old) old.classList.remove('is-at');
    at = i;
    const g = i < 0 ? null : $(`.nxh-h[data-i="${i}"]`, box);
    if (!g) { tip.hidden = true; return; }
    g.classList.add('is-at');
    const { a } = shown[i], f = cur();
    tip.innerHTML = `<b>${esc(name(a))}</b><span>${esc(words(a, f))}</span><span>${esc([a.os, a.ip].filter(Boolean).join(' · ') || 'System not recorded')}</span>`;
    tip.hidden = false;
    const t = g.getBoundingClientRect(), p = el.getBoundingClientRect();
    const x = t.left - p.left + t.width / 2 - tip.offsetWidth / 2, y = t.top - p.top - tip.offsetHeight - 8;
    tip.style.left = `${Math.max(4, Math.min(x, p.width - tip.offsetWidth - 4))}px`;
    tip.style.top = `${y < 0 ? t.bottom - p.top + 8 : y}px`;
  }
  /* Up and down go to the nearest machine that way, across groups. */
  function step(dx, dy) {
    if (at < 0) return 0;
    if (dx) return Math.max(0, Math.min(shown.length - 1, at + dx));
    const all = $$('.nxh-h', box), c = all[at].getBoundingClientRect();
    let best = at, bd = Infinity;
    all.forEach((g, i) => {
      const b = g.getBoundingClientRect(), v = (b.top - c.top) * dy;
      if (v < 2) return;
      const dist = v + Math.abs(b.left - c.left) * 1.5;
      if (dist < bd) { bd = dist; best = i; }
    });
    return best;
  }
  const hit = (e) => { const g = e.target.closest('.nxh-h'); return g ? Number(g.dataset.i) : -1; };
  box.addEventListener('pointermove', (e) => { const i = hit(e); if (i !== at) point(i); });
  box.addEventListener('pointerleave', () => point(-1));
  box.addEventListener('blur', () => point(-1));
  box.addEventListener('click', (e) => { const i = hit(e); if (i >= 0) { const { a } = shown[i]; point(-1); o.open(a); } });
  box.addEventListener('keydown', (e) => {
    const m = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[e.key];
    if (m && shown.length) {
      e.preventDefault();
      point(step(...m));
      say.textContent = `${name(shown[at].a)}. ${words(shown[at].a, cur())}`;
    } else if (e.key === 'Enter' && at >= 0) { e.preventDefault(); o.open(shown[at].a); }
    else if (e.key === 'Escape') point(-1);
  });
  key.addEventListener('click', (e) => {
    const b = e.target.closest('[data-s]');
    if (!b) return;
    const s = b.dataset.s;
    picked = picked === s ? '' : s;
    draw();
    const again = $(`[data-s="${s}"]`, key);
    if (again) again.focus();
  });
  nxvOnWidth(box, draw);
  return { draw };
}
