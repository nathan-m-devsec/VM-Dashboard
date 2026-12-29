/* Spotlight, KEV calendar and coverage pictograph. Uses wall.js's helpers
   (api, esc, num). Function declarations only, so a page that links this file
   twice comes to no harm. */

/* "2026-12-13" -> "13 Dec 2026". Noon, so no time zone can move the date. */
function nxAccDay(iso, opts) {
  return new Date(`${iso}T12:00:00`).toLocaleDateString('en-GB', opts || { day: 'numeric', month: 'short', year: 'numeric' });
}
function nxAccIso(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
function nxAccFailed(el, what, e) {
  el.innerHTML = `<p class="nxa-empty" role="status">Could not load ${esc(what)}: ${esc(e && e.message ? e.message : e)}</p>`;
}

/* ------------------------------------------------------------ KEV calendar */

async function nxKevCalendar(el) {
  if (!el) return;
  let data;
  try { data = await api('/api/kev-calendar'); } catch (e) { nxAccFailed(el, 'the calendar', e); return; }
  nxKevDraw(el, data);
}

function nxKevDraw(el, data) {
  if (!data.collected_to) {
    el.innerHTML = '<p class="nxa-empty">The known-exploited list has not been collected yet, so there are no days to show.</p>';
    return;
  }
  const byDate = new Map(data.days.map((d) => [d.date, d]));
  const patch = new Set(data.patch_tuesdays);
  const cells = [];
  for (let d = new Date(`${data.start}T12:00:00`); nxAccIso(d) <= data.end; d.setDate(d.getDate() + 1)) {
    const iso = nxAccIso(d);
    cells.push({ iso, hit: byDate.get(iso), patch: patch.has(iso), unknown: iso > data.collected_to && !byDate.has(iso) });
  }
  const level = (n) => (n >= 5 ? 4 : n >= 3 ? 3 : n);

  const words = (c) => {
    const parts = [nxAccDay(c.iso, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' })];
    if (c.unknown) parts.push('Not collected yet');
    else if (!c.hit) parts.push('No CVEs added');
    else {
      const ours = new Set(c.hit.ours);
      parts.push(`${num(c.hit.count)} ${c.hit.count === 1 ? 'CVE' : 'CVEs'} added`);
      parts.push(c.hit.cves.map((id) => (ours.has(id) ? `${id} (open on our hosts)` : id)).join(', ')
        + (c.hit.count > c.hit.cves.length ? ` and ${num(c.hit.count - c.hit.cves.length)} more` : ''));
      parts.push(c.hit.ours.length ? `${num(c.hit.ours.length)} open on our hosts` : 'None open on our hosts');
    }
    if (c.patch) parts.push('Patch Tuesday');
    return parts;
  };

  const hatch = `nxk-hatch-${el.id || 'c'}`;
  const defs = `<defs><pattern id="${hatch}" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
    <line class="nxk-hatch" x1="1" y1="0" x2="1" y2="4"/></pattern></defs>`;
  const square = (cls, x, y, s, style) => `<rect class="${cls}" x="${x}" y="${y}" width="${s}" height="${s}" rx="2"${style ? ` style="${style}"` : ''}/>`;
  const mark = (c, x, y, s) => (c.hit && c.hit.ours.length
    ? `<rect class="nxk-ours" x="${x + 0.75}" y="${y + 0.75}" width="${s - 1.5}" height="${s - 1.5}" rx="1.5"/>` : '')
    + (c.patch ? `<circle class="nxk-pt" cx="${x + s / 2}" cy="${y + s / 2}" r="${Math.max(2, s / 6)}"/>` : '');
  const key = (inner, label) => `<span class="nxk-key"><svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">${inner}</svg>${label}</span>`;

  const note = data.collected_basis === 'entries'
    ? `The latest collection did not succeed. Known to ${esc(nxAccDay(data.collected_to))} from the entries held; later days are not known.`
    : data.collected_to < data.end
      ? `Collected to ${esc(nxAccDay(data.collected_to))}. Later days are not known.`
      : `Collected to ${esc(nxAccDay(data.collected_to))}.`;

  el.innerHTML = `<div class="nxk">
    <p class="nxk-sum"><b>${num(data.total)}</b> ${data.total === 1 ? 'CVE' : 'CVEs'} added to the known-exploited list in the last year ·
      <b>${num(data.ours_total)}</b> open on our hosts</p>
    <div class="nxk-scroll"></div>
    <div class="nxk-legend">
      <span class="nxk-key">Added in a day:</span>
      ${key(square('nxk-c nxk-0', 0, 0, 12), 'none')}
      ${key(square('nxk-c nxk-1', 0, 0, 12), '1')}
      ${key(square('nxk-c nxk-2', 0, 0, 12), '2')}
      ${key(square('nxk-c nxk-3', 0, 0, 12), '3–4')}
      ${key(square('nxk-c nxk-4', 0, 0, 12), '5 or more')}
      ${key(`${square('nxk-c nxk-0', 0, 0, 12)}<rect class="nxk-ours" x=".75" y=".75" width="10.5" height="10.5" rx="1.5"/>`, 'open on our hosts')}
      ${key(`${square('nxk-c nxk-0', 0, 0, 12)}<circle class="nxk-pt" cx="6" cy="6" r="2"/>`, 'Patch Tuesday')}
      ${key(`<defs><pattern id="${hatch}-k" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line class="nxk-hatch" x1="1" y1="0" x2="1" y2="4"/></pattern></defs>
        ${square('nxk-c nxk-unknown', 0, 0, 12, `fill:url(#${hatch}-k)`)}`, 'not collected yet')}
    </div>
    <p class="nxk-note">${note}</p>
    <div class="nxk-tip" hidden></div>
  </div>`;

  const root = el.querySelector('.nxk');
  const holder = el.querySelector('.nxk-scroll');
  const tip = el.querySelector('.nxk-tip');
  const weeks = Math.ceil(cells.length / 7);
  let current = cells.length - 1;
  let width = 0;

  const hide = () => { tip.hidden = true; };
  const show = (i, rect) => {
    const [head, ...rest] = words(cells[i]);
    tip.innerHTML = `<b>${esc(head)}</b>${rest.map((t) => `<span>${esc(t)}</span>`).join('')}`;
    tip.hidden = false;
    const r = rect.getBoundingClientRect(), o = root.getBoundingClientRect();
    const x = r.left - o.left + r.width / 2 - tip.offsetWidth / 2;
    const y = r.top - o.top - tip.offsetHeight - 8;
    tip.style.left = `${Math.max(0, Math.min(x, o.width - tip.offsetWidth))}px`;
    tip.style.top = `${y < 0 ? r.bottom - o.top + 8 : y}px`;
  };

  const grid = () => {
    width = holder.clientWidth || 480;
    const left = 30, top = 18, gap = 3;
    const step = Math.max(13, Math.min(22, Math.floor((width - left) / weeks)));
    const s = step - gap;
    const W = left + weeks * step, H = top + 7 * step;
    let months = '', last = '', lastX = -99;
    for (let w = 0; w < weeks; w += 1) {
      const sunday = cells[Math.min(w * 7 + 6, cells.length - 1)].iso;
      const m = sunday.slice(0, 7);
      const x = left + w * step;
      if (m !== last && x - lastX >= 28) {
        months += `<text class="nxk-lab" x="${x}" y="11">${esc(nxAccDay(sunday, { month: 'short' }))}</text>`;
        lastX = x;
      }
      last = m;
    }
    const rows = [['Mon', 0], ['Wed', 2], ['Fri', 4]].map(([t, r]) =>
      `<text class="nxk-lab" x="0" y="${top + r * step + s / 2 + 4}">${t}</text>`).join('');
    const squares = cells.map((c, i) => {
      const x = left + Math.floor(i / 7) * step, y = top + (i % 7) * step;
      const cls = c.unknown ? 'nxk-c nxk-unknown' : `nxk-c nxk-${level(c.hit ? c.hit.count : 0)}`;
      return `<g class="nxk-day" data-i="${i}" role="img" tabindex="${i === current ? 0 : -1}" aria-label="${esc(words(c).join('. '))}">
        ${square(cls, x, y, s, c.unknown ? `fill:url(#${hatch})` : '')}${mark(c, x, y, s)}</g>`;
    }).join('');
    holder.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="group"
      aria-label="Known-exploited additions by day, last year. Use the arrow keys to move between days.">${defs}${months}${rows}${squares}</svg>`;
  };
  grid();

  const dayOf = (e) => e.target.closest('.nxk-day');
  holder.addEventListener('pointerover', (e) => { const g = dayOf(e); if (g) show(Number(g.dataset.i), g); });
  holder.addEventListener('pointerleave', hide);
  holder.addEventListener('focusin', (e) => {
    const g = dayOf(e);
    if (!g) return;
    holder.querySelector('.nxk-day[tabindex="0"]')?.setAttribute('tabindex', '-1');
    current = Number(g.dataset.i);
    g.setAttribute('tabindex', '0');
    show(current, g);
  });
  holder.addEventListener('focusout', hide);
  holder.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { hide(); return; }
    const move = { ArrowUp: -1, ArrowDown: 1, ArrowLeft: -7, ArrowRight: 7 }[e.key];
    const to = e.key === 'Home' ? 0 : e.key === 'End' ? cells.length - 1 : move ? current + move : null;
    if (to == null) return;
    e.preventDefault();
    if (to >= 0 && to < cells.length) holder.querySelector(`.nxk-day[data-i="${to}"]`)?.focus();
  });
  if (el._nxkWatch) el._nxkWatch.disconnect();
  if (window.ResizeObserver) {
    el._nxkWatch = new ResizeObserver(() => {
      if (holder.clientWidth && Math.abs(holder.clientWidth - width) > 4) { hide(); grid(); }
    });
    el._nxkWatch.observe(holder);
  }
}

/* --------------------------------------------------------------- spotlight */

async function nxSpotlight(el) {
  if (!el) return;
  let data;
  try { data = await api('/api/spotlight'); } catch (e) { nxAccFailed(el, 'the spotlight', e); return; }
  const s = data.spotlight;
  if (!s) {
    el.innerHTML = `<div class="nxs"><p class="nxs-eyebrow">Today's spotlight</p>
      <p class="nxs-calm">${data.assessed ? 'Nothing at top priority' : 'Nothing has been assessed yet'}</p>
      <p class="nxs-desc">${data.assessed
    ? 'No open P1 action and no known-exploited CVE is showing on our hosts.'
    : 'There are no findings, so it is not known whether anything needs attention.'}</p></div>`;
    return;
  }
  const fig = (label, value, note, cls) => `<div class="nxs-fig${cls ? ` ${cls}` : ''}"><dt>${label}</dt>
    <dd><b>${value}</b>${note ? `<span>${note}</span>` : ''}</dd></div>`;
  const estates = s.estates.length > 1
    ? s.estates.map((e) => `${esc(e.label)} ${num(e.hosts)}`).join(' · ')
    : esc(s.estates[0] ? s.estates[0].label : 'Estate not recorded');
  const due = s.due_date
    ? fig('CISA due date', esc(nxAccDay(s.due_date)),
      s.overdue_days ? `overdue by ${num(s.overdue_days)} ${s.overdue_days === 1 ? 'day' : 'days'}` : '',
      s.overdue_days ? 'is-bad' : '')
    : fig('CISA due date', 'Not recorded', '', 'is-none');
  const url = /^https?:\/\//i.test(s.url || '') ? s.url : null;

  el.innerHTML = `<div class="nxs">
    <p class="nxs-eyebrow">Today's spotlight</p>
    <p class="nxs-id">${esc(s.cve_id)}</p>
    <p class="nxs-product">${esc(s.product || 'Product not recorded')}</p>
    <p class="nxs-desc">${esc(s.description || 'No description recorded.')}</p>
    ${s.ransomware ? '<p class="nxs-flag"><span aria-hidden="true">▲</span> Known ransomware use</p>'
    : '<p class="nxs-quiet">No ransomware use recorded</p>'}
    <dl class="nxs-figs">
      ${fig('Hosts affected', num(s.hosts), estates)}
      ${s.cvss == null ? fig('CVSS', 'Not scored yet', '', 'is-none')
    : fig('CVSS', esc(Number(s.cvss).toFixed(1)), s.cvss_source ? `scored by ${esc(s.cvss_source)}` : 'out of 10')}
      ${s.epss_pct == null ? fig('EPSS', 'Not scored yet', '', 'is-none')
    : fig('EPSS', esc(s.epss_pct), 'chance of exploitation in 30 days')}
      ${due}
    </dl>
    ${nxSpotHistory(s.history)}
    <div class="nxs-actions">
      <button type="button" class="nx-btn" data-spotlight-cve="${esc(s.cve_id)}">See affected hosts</button>
      ${url ? `<a class="nxs-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Vendor advisory <span aria-hidden="true">↗</span></a>`
    : '<span class="nxs-quiet">No advisory link recorded</span>'}
    </div>
  </div>`;
}

/* The EPSS history, points placed by date and drawn from zero. */
function nxSpotHistory(history) {
  if (!history || history.length < 2) {
    return '<div class="nxs-hist"><p class="nxs-quiet">EPSS history: Not enough history yet</p></div>';
  }
  const t = history.map((h) => Date.parse(`${h.date}T00:00:00Z`));
  const top = Math.max(...history.map((h) => h.score)) || 1;
  const first = history[0], last = history[history.length - 1];
  const high = history.reduce((a, b) => (b.score > a.score ? b : a));
  const pts = history.map((h, i) => `${(((t[i] - t[0]) / (t[t.length - 1] - t[0])) * 300).toFixed(1)} ${(58 - (h.score / top) * 52).toFixed(1)}`);
  const label = `EPSS from ${first.pct} on ${nxAccDay(first.date)} to ${last.pct} on ${nxAccDay(last.date)}, highest ${high.pct}`;
  return `<div class="nxs-hist">
    <p class="nxs-histhead"><span>EPSS history</span><span>highest ${esc(high.pct)}</span></p>
    <svg class="nxs-chart" viewBox="0 0 300 60" preserveAspectRatio="none" role="img" aria-label="${esc(label)}">
      <line class="nxs-base" x1="0" x2="300" y1="58" y2="58"/>
      <path class="nxs-area" d="M${pts.join('L')}L300 58L0 58Z"/>
      <path class="nxs-line" d="M${pts.join('L')}"/>
    </svg>
    <p class="nxs-histfoot"><span>${esc(nxAccDay(first.date))} · ${esc(first.pct)}</span><span>${esc(nxAccDay(last.date))} · ${esc(last.pct)}</span></p>
  </div>`;
}

/* -------------------------------------------------------------- pictograph */

/* Ten icons filled in proportion.
     have/total  whole numbers; either null when the source has not been read
     label       the rest of the sentence: "machines have the Insight agent"
     icon        "computer" (default)
     why         what to say when the numbers are not known */
function nxPeople(el, { have, total, label, icon, why } = {}) {
  if (!el) return;
  const say = (text) => { el.innerHTML = `<div class="nxp"><p class="nxp-none">${esc(text)}</p><p class="nxp-sub">${esc(label)}</p></div>`; };
  if (have == null || total == null) { say(why || 'Not known yet'); return; }
  if (!total) { say('No machines to count'); return; }

  let tens = Math.round((have / total) * 100) / 10;
  /* Rounding must not say "all" or "none" when that is not so. */
  if (have < total) tens = Math.min(tens, 9.9);
  if (have > 0) tens = Math.max(tens, 0.1);
  const shapes = {
    computer: '<rect x="2" y="3" width="16" height="11" rx="1.5"/><path d="M7.5 17.5h5M10 14v3.5"/>',
  };
  const shape = shapes[icon] || shapes.computer;
  const icons = Array.from({ length: 10 }, (_, i) => {
    const part = Math.max(0, Math.min(1, tens - i));
    const clip = `nxp-${el.id || 'c'}-${i}`;
    return `<svg width="22" height="22" viewBox="0 0 20 20"><g class="nxp-off">${shape}</g>${part
      ? `<clipPath id="${clip}"><rect x="0" y="0" width="${(1 + part * 18).toFixed(2)}" height="20"/></clipPath>
         <g class="nxp-on" clip-path="url(#${clip})">${shape}</g>` : ''}</svg>`;
  }).join('');
  el.innerHTML = `<div class="nxp">
    <div class="nxp-icons" aria-hidden="true">${icons}</div>
    <p class="nxp-say"><b>${tens} in 10</b> ${esc(label)}</p>
    <p class="nxp-sub">${num(have)} of ${num(total)} · ${num(total - have)} without</p>
  </div>`;
}
