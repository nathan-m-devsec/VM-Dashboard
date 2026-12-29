/* Five pictures: patch deadlines (Queue), the software map (Software), a CVE's
   reach (its drawer), feed history (Collection) and this quarter against last
   year's (Posture). Data: app/routes/insights.py.

   Each keeps "not known" apart from "fine": hollow and dashed, never a colour. */

const nxiDay = (iso, opts) => new Date(`${iso}T12:00:00`).toLocaleDateString('en-GB',
  opts || { day: 'numeric', month: 'short', year: 'numeric' });
const nxiTime = (iso) => Date.parse(`${iso}T12:00:00Z`);
const nxiS = (n, one, many) => `${num(n)} ${n === 1 ? one : many || `${one}s`}`;
const nxiCut = (s, chars) => (s.length > chars ? `${s.slice(0, Math.max(1, chars - 1)).trimEnd()}…` : s);
function nxiFail(el, what, e) {
  el.innerHTML = `<div class="emptystate panel"><b>${what} could not be read.</b> ${esc(e && e.message ? e.message : String(e))}</div>`;
}
function nxiOnWidth(el, draw) {
  let w = 0, raf = 0;
  new ResizeObserver(() => {
    const now = Math.round(el.clientWidth);
    if (!now || Math.abs(now - w) < 2) return;
    w = now;
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(() => draw(w));
  }).observe(el);
}
/* One tooltip for a picture. text(target) gives its lines, or null for none. */
function nxiTip(root, selector, text) {
  const tip = document.createElement('div');
  tip.className = 'nxi-tip';
  tip.hidden = true;
  root.appendChild(tip);
  const hide = () => { tip.hidden = true; };
  const show = (e) => {
    const t = e.target.closest && e.target.closest(selector);
    const lines = t && text(t, e);
    if (!lines) { hide(); return; }
    tip.innerHTML = `<b>${esc(lines[0])}</b>${lines.slice(1).filter(Boolean).map((l) => `<span>${esc(l)}</span>`).join('')}`;
    tip.hidden = false;
    const r = t.getBoundingClientRect(), o = root.getBoundingClientRect();
    const x = (e.type === 'pointermove' ? e.clientX : r.left + r.width / 2) - o.left - tip.offsetWidth / 2;
    const y = r.top - o.top - tip.offsetHeight - 8;
    tip.style.left = `${Math.max(0, Math.min(x, o.width - tip.offsetWidth))}px`;
    tip.style.top = `${y < 0 && r.top < 160 ? r.bottom - o.top + 8 : y}px`;
  };
  root.addEventListener('pointermove', show);
  root.addEventListener('focusin', show);
  root.addEventListener('pointerleave', hide);
  root.addEventListener('focusout', hide);
}

/* -------------------------------------------------------- patch deadlines */

async function nxDeadlines(el, noteEl) {
  let d;
  try { d = await api('/api/deadlines'); } catch (e) { nxiFail(el, 'The deadlines', e); return; }
  if (noteEl) {
    noteEl.textContent = `CISA’s dates${d.rows.length ? ` · ${num(d.overdue)} of ${num(d.rows.length)} overdue` : ''}${d.checked ? ` · machines last checked ${nxiDay(d.checked)}` : ''}`;
  }
  const undated = d.undated.length
    ? `<p class="nxi-note">${nxiS(d.undated.length, 'more exploited CVE')} open on our machines with no date set: ${
      d.undated.slice(0, 6).map((r) => esc(r.cve_id)).join(', ')}${d.undated.length > 6 ? ` and ${num(d.undated.length - 6)} more` : ''}.</p>` : '';
  if (!d.rows.length) {
    el.innerHTML = `<div class="emptystate panel"><b>No dated exploited CVE is judged to be on our machines.</b>
      CVEs whose verdict is unknown are not in this count.</div>${undated}`;
    return;
  }
  const DAY = 864e5, today = nxiTime(d.today);
  const added = d.rows.map((r) => nxiTime(r.added || r.due));
  const first = new Date(Math.min(...added));
  const from = Date.UTC(first.getUTCFullYear(), first.getUTCMonth(), 1);
  const last = Math.max(today, ...d.rows.map((r) => nxiTime(r.due)));
  const to = last + Math.max(4 * DAY, (last - from) * 0.02);
  const at = (t) => ((t - from) / (to - from)) * 100;
  const months = [];
  for (let m = new Date(from); m.getTime() < to; m.setUTCMonth(m.getUTCMonth() + 1)) {
    months.push({ x: at(m.getTime()), label: m.toLocaleDateString('en-GB', { month: 'short', timeZone: 'UTC' }), year: m.getUTCFullYear(), jan: m.getUTCMonth() === 0 });
  }
  const every = Math.ceil(months.length / 12);
  const bar = (cls, a, b) => (b > a ? `<i class="nxd-b ${cls}" style="left:${at(a).toFixed(2)}%;width:${(at(b) - at(a)).toFixed(2)}%"></i>` : '');
  const row = (r, i) => {
    const a = nxiTime(r.added || r.due), due = nxiTime(r.due), late = r.days_left < 0;
    const state = late ? `${nxiS(-r.days_left, 'day')} overdue` : r.days_left === 0 ? 'due today' : `${nxiS(r.days_left, 'day')} left`;
    return `<button type="button" class="nxd-row${late ? ' is-late' : ''}" data-i="${i}">
      <span class="nxd-what"><b>${esc(r.cve_id)}</b><span>${esc(r.product)}</span></span>
      <span class="nxd-line">${bar('is-given', a, Math.min(due, late ? due : today))}${late ? bar('is-over', due, today) : bar('is-left', Math.max(a, today), due)}
        <i class="nxd-due" style="left:${at(due).toFixed(2)}%"></i></span>
      <span class="nxd-state"><b>${esc(state)}</b><span>${nxiS(r.hosts, 'machine')}</span></span></button>`;
  };
  el.innerHTML = `<div class="nxd">
      <div class="nxd-head" aria-hidden="true"><span></span><span class="nxd-axis">${months.filter((m, i) => i % every === 0)
        .map((m, i) => `<i${m.x > 90 ? ' class="is-end"' : ''} style="left:${m.x.toFixed(2)}%">${m.label}${m.jan || !i ? ` ${m.year}` : ''}</i>`).join('')}</span><span></span></div>
      <div class="nxd-rows"><div class="nxd-grid" aria-hidden="true"><span></span><span class="nxd-axis">${months
        .map((m) => `<i style="left:${m.x.toFixed(2)}%"></i>`).join('')}<b style="left:${at(today).toFixed(2)}%"><em>Today</em></b></span><span></span></div>
        ${d.rows.map(row).join('')}</div>
      <div class="nxi-key"><span><i class="nxd-b is-given"></i>Time CISA gave</span><span><i class="nxd-b is-over"></i>Overdue</span>
        <span><i class="nxd-b is-left"></i>Time left</span></div>
      ${undated}<p class="nxi-note">The dates bind US federal agencies. For us they are a guide to how fast CISA thinks each one needs fixing.</p></div>`;
  nxiTip($('.nxd', el), '.nxd-row', (t) => {
    const r = d.rows[Number(t.dataset.i)];
    return [`${r.cve_id} · ${r.product}`, `Added to the list ${r.added ? nxiDay(r.added) : 'on an unknown date'}`, `Fix due by ${nxiDay(r.due)}`,
      `Found on ${nxiS(r.hosts, 'machine')}, first seen here ${nxiS(r.days_open, 'day')} ago`, r.ransomware && 'Used in ransomware attacks'];
  });
  $('.nxd-rows', el).addEventListener('click', (e) => {
    const b = e.target.closest('.nxd-row');
    if (!b) return;
    const as = (r) => ({ cve_id: r.cve_id, product: r.product, asset_count: r.hosts, kev_source: r.list, plane: r.planes[0],
      age_days: r.days_open, epss_score: r.epss_score });
    nxCveDrawer(as(d.rows[Number(b.dataset.i)]), d.rows.map(as));
  });
}

/* ------------------------------------------- this quarter against last year */

async function nxKevPace(el) {
  let d;
  try { d = await api('/api/kev-pace'); } catch (e) { nxiFail(el, 'The comparison', e); return; }
  if (!d.ready || !d.now) {
    el.innerHTML = '<div class="emptystate panel"><b>Not enough of CISA’s list is held to compare.</b> It needs thirteen weeks at least.</div>';
    return;
  }
  const { now, before } = d;
  const times = before && before.added ? now.added / before.added : null;
  const verdict = !before ? 'Last year’s figure is not held.'
    : times == null ? 'None were added in the same weeks last year.'
      : times >= 1.05 ? `${times.toFixed(1)} times as many as the same weeks last year.`
        : times <= 0.95 ? `${Math.round((1 - times) * 100)}% fewer than the same weeks last year.` : 'About the same as last year.';
  const fix = now.allowed_days == null ? '' : `<div class="nxp-fix"><span class="nxp-n">${nxiS(now.allowed_days, 'day')}</span>
      <span class="nxp-l">CISA’s usual time to fix</span>${before && before.allowed_days != null && before.allowed_days !== now.allowed_days
    ? `<span class="nxp-s">was ${nxiS(before.allowed_days, 'day')} a year earlier</span>` : ''}</div>`;
  el.innerHTML = `<div class="nxp"><div class="nxp-said">
      <div><span class="nxp-n">${num(now.added)}${before ? `<small>was ${num(before.added)}</small>` : ''}</span>
        <span class="nxp-l">CVEs newly known to be exploited</span>
        <span class="nxp-s">in the 13 weeks to ${esc(nxiDay(d.end))}. ${esc(verdict)}</span></div>${fix}</div>
      <div class="nxp-chart"></div>
      <div class="nxi-key"><span><i class="nxp-k is-now"></i>Last 12 months</span><span><i class="nxp-k is-before"></i>A year earlier</span></div>
      <p class="nxi-note">Each point is the number CISA added in the 13 weeks before it. It counts what CISA confirmed, not every attack.</p></div>`;
  const box = $('.nxp-chart', el);
  const s = d.series, H = 210;
  const top = Math.max(1, ...s.flatMap((p) => [p.now || 0, p.before || 0]));
  const step = [5, 10, 20, 25, 50, 100, 200, 500].find((v) => top / v <= 4) || 1000;
  const max = Math.ceil(top / step) * step;
  let geo = null;
  nxiOnWidth(box, (W) => {
    const L = 34, R = 46, T = 12, B = 24;
    const x = (i) => L + (i / (s.length - 1)) * (W - L - R), y = (v) => T + (1 - v / max) * (H - T - B);
    /* A week not held is a gap in the line, never a zero. */
    const path = (k) => s.reduce((p, r, i) => (r[k] == null ? p : `${p}${i && s[i - 1][k] != null ? 'L' : 'M'}${x(i).toFixed(1)} ${y(r[k]).toFixed(1)}`), '');
    const ends = ['now', 'before'].map((k) => ({ k, v: s[s.length - 1][k] })).filter((r) => r.v != null);
    let seen = '';
    const labels = s.map((r, i) => {
      const m = r.date.slice(0, 7);
      if (m === seen) return '';
      const was = seen; seen = m;
      return was && Number(m.slice(5)) % (W < 560 ? 3 : 2) === 0 && x(i) < W - R
        ? `<text x="${x(i).toFixed(1)}" y="${H - 6}" text-anchor="middle">${esc(nxiDay(r.date, { month: 'short' }))}</text>` : '';
    }).join('');
    const ticks = Array.from({ length: Math.round(max / step) + 1 }, (_, i) => i * step);
    geo = { x, y, W, L, R, T, B };
    box.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="CVEs added in each 13 weeks: ${now.added} now${before ? `, ${before.added} a year earlier` : ''}">
      ${ticks.map((t) => `<line class="nxp-grid" x1="${L}" x2="${W - R}" y1="${y(t).toFixed(1)}" y2="${y(t).toFixed(1)}"/>
        <text x="${L - 8}" y="${(y(t) + 4).toFixed(1)}" text-anchor="end">${t}</text>`).join('')}${labels}
      <path class="nxp-line is-before" d="${path('before')}"/><path class="nxp-line is-now" d="${path('now')}"/>
      ${ends.map((r) => `<circle class="nxp-dot is-${r.k}" cx="${x(s.length - 1).toFixed(1)}" cy="${y(r.v).toFixed(1)}" r="4"/>
        <text class="nxp-end is-${r.k}" x="${(x(s.length - 1) + 10).toFixed(1)}" y="${(y(r.v) + 5).toFixed(1)}">${num(r.v)}</text>`).join('')}
      <g class="nxp-hover" visibility="hidden"><line y1="${T}" y2="${H - B}"/><circle class="nxp-dot is-before" r="4"/><circle class="nxp-dot is-now" r="4"/></g></svg>`;
  });
  nxiTip(box, 'svg', (svg, e) => {
    if (e.type !== 'pointermove' || !geo) return null;
    const px = e.clientX - svg.getBoundingClientRect().left;
    const i = Math.max(0, Math.min(s.length - 1, Math.round(((px - geo.L) / (geo.W - geo.L - geo.R)) * (s.length - 1))));
    const g = $('.nxp-hover', svg), r = s[i];
    g.setAttribute('visibility', 'visible');
    $('line', g).setAttribute('x1', geo.x(i)); $('line', g).setAttribute('x2', geo.x(i));
    ['now', 'before'].forEach((k) => {
      const c = $(`.is-${k}`, g);
      c.setAttribute('visibility', r[k] == null ? 'hidden' : 'inherit');
      if (r[k] != null) { c.setAttribute('cx', geo.x(i)); c.setAttribute('cy', geo.y(r[k])); }
    });
    return [`13 weeks to ${nxiDay(r.date)}`, `${r.now == null ? 'Not held' : num(r.now)} added`, `${r.before == null ? 'Not held' : num(r.before)} a year earlier`];
  });
  box.addEventListener('pointerleave', () => { const g = $('.nxp-hover', box); if (g) g.setAttribute('visibility', 'hidden'); });
}

/* ------------------------------------------------------------ software map */

const NXS_STATE = { exploit: 'Exploited CVE open', critical: 'Critical CVE open', other: 'Lesser CVEs open',
  none: 'Not known', clear: 'No open CVE found' };
const NXS_MAX = 150;

/* Squarified treemap (Bruls, Huizing, van Wijk): rows of blocks kept as near
   to square as the space allows. items: [{ n }], largest first. */
function nxsLayout(items, W, H) {
  const total = items.reduce((t, i) => t + i.n, 0);
  const out = [];
  let x = 0, y = 0, w = W, h = H, i = 0;
  const area = (n) => (n / total) * W * H;
  while (i < items.length) {
    const side = Math.min(w, h);
    let row = [], sum = 0, worst = Infinity;
    while (i < items.length) {
      const a = area(items[i].n), s = sum + a;
      const big = Math.max(row.length ? area(row[0].n) : a, a), small = a;
      const ratio = Math.max((side * side * big) / (s * s), (s * s) / (side * side * small));
      if (ratio > worst) break;
      worst = ratio; row.push(items[i]); sum = s; i += 1;
    }
    const thick = sum / side;
    let at = 0;
    row.forEach((r) => {
      const len = area(r.n) / thick;
      out.push(w >= h ? { r, x, y: y + at, w: thick, h: len } : { r, x: x + at, y, w: len, h: thick });
      at += len;
    });
    if (w >= h) { x += thick; w -= thick; } else { y += thick; h -= thick; }
    if (side <= 0) break;
  }
  return out;
}

/* open(product) shows it in the register. */
async function nxSoftwareMap(el, open) {
  let d;
  try { d = await api('/api/software-map'); } catch (e) { nxiFail(el, 'The software map', e); return; }
  const all = d.products;
  if (!all.length) {
    el.innerHTML = '<div class="emptystate panel"><b>No software to draw.</b> The inventory has not been read yet, so this is empty rather than all clear.</div>';
    return;
  }
  const count = {};
  all.forEach((p) => { count[p.state] = (count[p.state] || 0) + 1; });
  /* The widest installed, and every one with an exploited CVE however small. */
  /* "PaperCut NG/MF", but "axios" rather than "npm axios". */
  const label = (p) => (!p.vendor || /^(npm|pip|nuget|maven|go|rubygems)$/i.test(p.vendor) || p.product.toLowerCase().includes(p.vendor.toLowerCase())
    ? p.product : `${p.vendor} ${p.product}`);
  const drawn = all.filter((p, i) => i < NXS_MAX || p.state === 'exploit');
  const cut = all.length - drawn.length;
  let picked = '';
  el.innerHTML = `<div class="nxs"><div class="nxs-keys" role="group" aria-label="Highlight one state">${Object.keys(NXS_STATE).map((s) => `
      <button type="button" class="nxs-key" data-s="${s}" aria-pressed="false"${count[s] ? '' : ' disabled'}><i class="is-${s}"></i>${NXS_STATE[s]} <b>${num(count[s] || 0)}</b></button>`).join('')}</div>
    <div class="nxs-map"></div>
    <p class="nxi-note">${cut ? `The ${num(cut)} least-installed products are not drawn; none has an exploited CVE open. ` : ''}Operating-system packages
      are left out, as in the register. “No open CVE found” means none of the CVEs this board follows matched, not that the software is safe.</p></div>`;
  const map = $('.nxs-map', el);
  const paint = () => {
    $$('.nxs-block', map).forEach((b) => b.classList.toggle('is-off', !!picked && drawn[Number(b.dataset.i)].state !== picked));
    $$('.nxs-key', el).forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.s === picked)));
  };
  nxiOnWidth(map, (W) => {
    const H = W < 560 ? 620 : Math.max(420, Math.min(600, Math.round(W * 0.45)));
    map.style.height = `${H}px`;
    const items = drawn.map((p, i) => ({ n: p.hosts, p, i })).filter((r) => r.n > 0);
    map.innerHTML = nxsLayout(items, W, H).map(({ r, x, y, w, h }) => {
      const p = r.p, said = p.exploited.length ? `${nxiS(p.exploited.length, 'exploited CVE')} open` : NXS_STATE[p.state];
      const big = w > 210 && h > 130, chars = Math.floor((w - 14) / (w < 80 ? 5.8 : 6.6));
      const text = w < 58 || h < 26 ? '' : `<b>${label(p).split(' ').map((s) => `<i>${esc(nxiCut(s, big ? Math.floor(chars * 0.55) : chars))}</i>`).join(' ')}</b>${
        h >= 60 && w >= 92 ? `<span>${esc(nxiCut(nxiS(p.hosts, 'machine'), chars))}</span>` : ''}${
        h >= 78 && w >= 150 && p.state !== 'clear' ? `<span>${esc(nxiCut(said, chars))}</span>` : ''}`;
      return `<button type="button" class="nxs-block is-${p.state}${big ? ' is-big' : w < 80 ? ' is-small' : ''}" data-i="${r.i}" style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px;width:${Math.max(3, w - 2).toFixed(1)}px;height:${Math.max(3, h - 2).toFixed(1)}px"
        aria-label="${esc(`${label(p)}, ${nxiS(p.hosts, 'machine')}, ${said}`)}">${text}</button>`;
    }).join('');
    paint();
  });
  nxiTip($('.nxs', el), '.nxs-block', (t) => {
    const p = drawn[Number(t.dataset.i)];
    return [`${label(p)}`, `On ${nxiS(p.hosts, 'machine')}`,
      p.exploited.length ? `Exploited: ${p.exploited.slice(0, 3).join(', ')}${p.exploited.length > 3 ? ` and ${num(p.exploited.length - 3)} more` : ''}` : NXS_STATE[p.state],
      p.cves ? `${nxiS(p.cves, 'open CVE')} in all` : '', p.unknown ? `${nxiS(p.unknown, 'CVE')} not known either way` : '', 'Click to see it in the register'];
  });
  $('.nxs', el).addEventListener('click', (e) => {
    const k = e.target.closest('.nxs-key'), b = e.target.closest('.nxs-block');
    if (k) { picked = picked === k.dataset.s ? '' : k.dataset.s; paint(); }
    if (b) open(drawn[Number(b.dataset.i)]);
  });
}

/* ------------------------------------------------------------ feed history */

async function nxFeedHistory(el, noteEl) {
  let d;
  try { d = await api('/api/feed-history'); } catch (e) { nxiFail(el, 'The feed history', e); return; }
  if (!d.feeds.length) {
    el.innerHTML = '<div class="emptystate panel"><b>No feed has been read yet.</b> Run a refresh to start the record.</div>';
    return;
  }
  const days = [];
  for (let t = nxiTime(d.start); t <= nxiTime(d.end); t += 864e5) days.push(new Date(t).toISOString().slice(0, 10));
  const kind = (f, day) => (f.days[day] ? f.days[day].status : !d.since || day < d.since ? 'before' : 'missed');
  const WORD = { ok: 'Read', partial: 'Partly read', error: 'Failed', missed: 'Not run', before: 'Before records began' };
  const feeds = d.feeds.map((f) => {
    const n = { ok: 0, partial: 0, error: 0, missed: 0, before: 0 };
    days.forEach((day) => { n[kind(f, day)] += 1; });
    return { ...f, n };
  }).sort((a, b) => b.n.error - a.n.error || b.n.partial - a.n.partial || a.name.localeCompare(b.name));
  const bad = feeds.filter((f) => f.n.error || f.n.partial).length;
  const latest = feeds.map((f) => f.last_run || '').sort().pop();
  if (noteEl) {
    noteEl.textContent = `last ${days.length} days · ${bad ? `${num(bad)} of ${nxiS(feeds.length, 'feed')} had trouble` : 'no failures recorded'}${
      latest && latest < d.end ? ` · nothing read since ${nxiDay(latest)}` : ''}`;
  }
  const said = (f) => {
    const ran = f.n.ok + f.n.partial + f.n.error;
    const parts = [f.n.error && `failed ${nxiS(f.n.error, 'day')}`, f.n.partial && `partly read ${nxiS(f.n.partial, 'day')}`].filter(Boolean);
    return parts.length ? parts.join(', ') : ran ? `read on all ${nxiS(ran, 'day')} it ran` : 'did not run in this time';
  };
  el.innerHTML = `<div class="nxf2"><div class="nxi-key">
      <span><i class="nxq is-ok"></i>Read</span><span><i class="nxq is-partial"></i>Partly read</span><span><i class="nxq is-error"></i>Failed</span>
      <span><i class="nxq is-missed"></i>Not run</span><span><i class="nxq is-before"></i>Before records began</span></div>
    <div class="nxq-ends" aria-hidden="true"><span></span><span><i>${esc(nxiDay(d.start, { day: 'numeric', month: 'short' }))}</i><i>Today</i></span><span></span></div>
    <div class="nxq-rows">${feeds.map((f, i) => `<div class="nxq-row">
      <span class="nxq-name">${esc(f.name)}</span>
      <span class="nxq-bars" data-f="${i}" role="img" aria-label="${esc(`${f.name}: ${said(f)}; not run on ${nxiS(f.n.missed, 'day')}`)}">${days.map((day) => `<i class="nxq is-${kind(f, day)}" data-d="${day}"></i>`).join('')}</span>
      <span class="nxq-said${f.n.error ? ' is-bad' : f.n.partial ? ' is-part' : ''}">${esc(nxCap(said(f)))}</span></div>`).join('')}</div>
    ${d.simulated ? `<p class="nxi-note nxq-sim">Demo data: the bars from ${esc(nxiDay(d.simulated[0]))} to ${esc(nxiDay(d.simulated[1]))} are made up, to show how this looks once it has some history.</p>` : ''}
    <p class="nxi-note">${d.off.length ? `Switched off, so not shown: ${d.off.map(esc).join(', ')}. ` : ''}Recorded each time a feed is read. If one ran more than once in a day, the last run counts.</p></div>`;
  clip($('.nxq-rows', el), { height: 380, label: 'feeds', count: feeds.length });
  nxiTip($('.nxf2', el), '.nxq-bars .nxq', (t) => {
    const f = feeds[Number(t.parentNode.dataset.f)], day = t.dataset.d, k = kind(f, day), run = f.days[day];
    return [f.name, nxiDay(day, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }),
      `${WORD[k]}${run && k !== 'error' ? `: ${nxiS(run.items, 'item')}` : ''}`,
      k === 'error' && day === f.last_run && f.error ? nxiCut(f.error, 120) : ''];
  });
}

/* ------------------------------------------------- where a CVE is, in its drawer */

/* CVE -> software -> site -> machines, from the drawer's own list of hosts, so
   the two cannot disagree. Where it IS, never how an attacker would move. */
function nxReach(el, d) {
  if (!el || !d.hosts.length) return;
  const NO_SITE = 'No site recorded', NO_SW = 'Software not recorded';
  const tally = (key, keep, rest) => {
    const m = new Map();
    d.hosts.forEach((h) => { const k = key(h); m.set(k, (m.get(k) || 0) + 1); });
    const names = [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([k]) => k);
    if (names.length <= keep) return { names, of: key };
    const top = names.slice(0, keep - 1), more = `${num(names.length - top.length)} more ${rest}`;
    return { names: [...top, more], of: (h) => (top.includes(key(h)) ? key(h) : more) };
  };
  const sw = tally((h) => String(h.product || NO_SW).replace(' (not in the software inventory)', ''), 4, 'products');
  const site = tally((h) => h.site || NO_SITE, 7, 'sites');
  const total = d.hosts.length;
  const flows = new Map(), swN = new Map(), siteN = new Map();
  d.hosts.forEach((h) => {
    const a = sw.of(h), b = site.of(h), k = JSON.stringify([a, b]);
    flows.set(k, (flows.get(k) || 0) + 1);
    swN.set(a, (swN.get(a) || 0) + 1);
    siteN.set(b, (siteN.get(b) || 0) + 1);
  });
  const siteHosts = (s) => d.hosts.filter((h) => site.of(h) === s).map((h) => h.hostname);
  el.innerHTML = '<p class="nx-cvlabel">Where it is</p><div class="nxr"></div><p class="nx-dnote"></p>';
  const box = $('.nxr', el);
  nxiOnWidth(box, (W) => {
    /* The CVE is already the drawer's title, so a phone drops that box first. */
    const narrow = W < 430, SITE = 74, SW = 50;
    const H = Math.max(site.names.length * SITE, sw.names.length * SW);
    const cw = narrow ? 0 : 122, sx = narrow ? 0 : cw + 20;
    const sWide = narrow ? 96 : Math.min(140, W * 0.21), tx = sx + sWide + (narrow ? 24 : 30), tw = W - tx - 1;
    const share = (n) => Math.max(2, (n / total) * Math.min(38, H * 0.4));
    const place = (names) => new Map(names.map((n, i) => [n, (H / names.length) * (i + 0.5)]));
    const sy = place(sw.names), ty = place(site.names);
    const curve = (x1, y1, x2, y2, n) => {
      const m = (x1 + x2) / 2;
      return `<path class="nxr-flow" stroke-width="${share(n).toFixed(1)}" d="M${x1.toFixed(1)} ${y1.toFixed(1)}C${m.toFixed(1)} ${y1.toFixed(1)} ${m.toFixed(1)} ${y2.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}"/>`;
    };
    /* A name over two lines before it is cut short. */
    const lines = (name, chars) => {
      const out = [''];
      name.split(' ').forEach((w) => {
        const joined = `${out[out.length - 1]} ${w}`.trim();
        if (joined.length <= chars || !out[out.length - 1]) out[out.length - 1] = joined; else out.push(w);
      });
      return (out.length > 2 ? [out[0], out.slice(1).join(' ')] : out).map((l) => nxiCut(l, chars));
    };
    const node = (x, y, w, name, cls) => {
      const ls = lines(name, Math.floor((w - 16) / 6.7));
      return `<g class="nxr-node ${cls}"><title>${esc(name)}</title><rect x="${x.toFixed(1)}" y="${(y - 21).toFixed(1)}" width="${w.toFixed(1)}" height="42" rx="7"/>
        ${ls.map((l, k) => `<text x="${(x + 9).toFixed(1)}" y="${(y + 4 + (k - (ls.length - 1) / 2) * 14).toFixed(1)}">${esc(l)}</text>`).join('')}</g>`;
    };
    /* A dot is one machine, until there are too many to draw: then each stands
       for the same round number everywhere, and the note says which. */
    const per = Math.max(1, Math.floor((tw - 18) / 7)), room = per * 4;
    const most = Math.max(...siteN.values());
    const each = most <= room ? 1 : [2, 5, 10, 20, 50, 100, 200, 500, 1000].find((v) => most / v <= room) || Math.ceil(most / room);
    const siteNode = (s) => {
      const names = siteHosts(s), top = ty.get(s) - 33, n = Math.ceil(names.length / each);
      return `<g class="nxr-node${s === NO_SITE ? ' is-none' : ''}"><title>${esc(names.slice(0, 20).join(', '))}${names.length > 20 ? ` and ${num(names.length - 20)} more` : ''}</title>
        <rect x="${tx.toFixed(1)}" y="${top.toFixed(1)}" width="${tw.toFixed(1)}" height="66" rx="7"/>
        <text x="${(tx + 9).toFixed(1)}" y="${(top + 18).toFixed(1)}">${esc(nxiCut(s, Math.floor((tw - 46) / 6.1)))}</text>
        <text class="nxr-count" x="${(tx + tw - 9).toFixed(1)}" y="${(top + 18).toFixed(1)}" text-anchor="end">${num(names.length)}</text>
        ${Array.from({ length: n }, (_, i) => `<circle class="nxr-dot" cx="${(tx + 12 + (i % per) * 7).toFixed(1)}" cy="${(top + 30 + Math.floor(i / per) * 7).toFixed(1)}" r="2.5"/>`).join('')}</g>`;
    };
    box.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(`${d.cve_id} is in ${sw.names.join(', ')}, at ${
      site.names.map((s) => `${s} (${nxiS(siteN.get(s), 'machine')})`).join(', ')}`)}">
      ${narrow ? '' : sw.names.map((n) => curve(cw, H / 2, sx, sy.get(n), swN.get(n))).join('')}
      ${[...flows].map(([k, n]) => { const [a, b] = JSON.parse(k); return curve(sx + sWide, sy.get(a), tx, ty.get(b), n); }).join('')}
      ${narrow ? '' : node(0, H / 2, cw, d.cve_id, 'is-cve')}
      ${sw.names.map((n) => node(sx, sy.get(n), sWide, n, n === NO_SW ? 'is-none' : '')).join('')}
      ${site.names.map(siteNode).join('')}</svg>`;
    $('.nx-dnote', el).textContent = `The software it is in, then the sites and their machines. ${each === 1 ? 'One dot is one machine.'
      : `One dot is up to ${num(each)} machines.`} This is where it is, not how an attacker could move.`;
  });
}
