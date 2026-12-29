/* Which tools know each machine (Coverage) and the share card (a CVE's drawer).
   The card's data: app/routes/toolkit.py. Helpers nxi* are in insights.js. */

async function tkCopy(text, btn) {
  const was = btn.textContent;
  try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; } catch { btn.textContent = 'Could not copy'; }
  setTimeout(() => { btn.textContent = was; }, 1800);
}

/* ------------------------------------------------- which tools know a machine

   nxOverlap(el, o) returns { draw }.
     rows()    machines in scope      tools   [{ key, name, has(row), read() }]
     picked()  '' or a combination    pick(k) choose one ('' for none)
   A combination is the tools' keys joined with '+', or 'none'. */
const TKO_MAX = 14;
const tkoKey = (row, tools) => tools.filter((t) => t.read() && t.has(row)).map((t) => t.key).join('+') || 'none';
const tkoWords = (key, tools) => (key === 'none' ? 'No tool: only seen on the network'
  : `${key.split('+').map((k) => (tools.find((t) => t.key === k) || { name: k }).name).join(' + ')}${key.includes('+') ? '' : ' only'}`);
function nxOverlap(el, o) {
  el.addEventListener('click', (e) => {
    const b = e.target.closest('.tko-col');
    if (b) o.pick(o.picked() === b.dataset.k ? '' : b.dataset.k);
  });
  function draw() {
    const rows = o.rows(), tools = o.tools.filter((t) => t.read()), missing = o.tools.filter((t) => !t.read());
    const gap = missing.length ? `<p class="nxi-note">Not read, so left out: ${missing.map((t) => esc(t.name)).join(', ')}. A machine only they know is not here.</p>` : '';
    if (!rows.length || tools.length < 2) {
      el.innerHTML = `<div class="emptystate panel"><b>${rows.length ? 'Two tools are needed to compare.' : 'No machines match the filters.'}</b></div>${gap}`;
      return;
    }
    const by = new Map();
    rows.forEach((r) => { const k = tkoKey(r, tools); by.set(k, (by.get(k) || 0) + 1); });
    const all = [...by].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const cols = all.slice(0, TKO_MAX), rest = all.slice(TKO_MAX);
    const max = cols[0][1], one = all.filter(([k]) => k !== 'none' && !k.includes('+')).reduce((n, r) => n + r[1], 0);
    const every = by.get(tools.map((t) => t.key).join('+')) || 0;
    const totals = tools.map((t) => rows.filter((r) => t.has(r)).length);
    const at = $('.tko-scroll', el) ? $('.tko-scroll', el).scrollLeft : 0, held = document.activeElement && el.contains(document.activeElement) ? document.activeElement.dataset.k : null;
    el.innerHTML = `<div class="tko-said"><div><span class="nxp-n">${num(one)}</span><span class="nxp-l">${one === 1 ? 'machine is' : 'machines are'} known to one tool only</span>
          <span class="nxp-s">If that tool misses something, nothing else would show it.</span></div>
        <div><span class="nxp-n">${num(every)}</span><span class="nxp-l">${every === 1 ? 'is' : 'are'} known to all ${num(tools.length)}</span>
          <span class="nxp-s">of ${nxiS(rows.length, 'machine')}. Some tools only cover servers or only endpoints, so all ${num(tools.length)} is not the goal.</span></div></div>
      <div class="tko"><div class="tko-tools"><span class="tko-gap" aria-hidden="true"></span>${tools.map((t, i) => `<div class="tko-tool"><b>${esc(t.name)}</b>
          <span class="tko-tot"><i style="width:${((totals[i] / rows.length) * 100).toFixed(1)}%"></i></span><em>${num(totals[i])}</em></div>`).join('')}</div>
        <div class="tko-scroll">${cols.map(([k, n]) => {
          const on = k === 'none' ? [] : k.split('+'), idx = tools.map((t, i) => (on.includes(t.key) ? i : -1)).filter((i) => i >= 0);
          const lo = idx[0], hi = idx[idx.length - 1];
          return `<button type="button" class="tko-col${on.length === 1 ? ' is-one' : on.length ? '' : ' is-zero'}" data-k="${k}" aria-pressed="${o.picked() === k}" aria-label="${esc(`${nxiS(n, 'machine')}: ${tkoWords(k, tools)}`)}" title="${esc(tkoWords(k, tools))}">
            <span class="tko-up"><em>${num(n)}</em><i style="height:${Math.max(1.5, (n / max) * 78).toFixed(1)}%"></i></span>
            <span class="tko-dots">${tools.map((t) => `<i class="${on.includes(t.key) ? 'is-on' : ''}"></i>`).join('')}${
              idx.length > 1 ? `<s style="top:${lo * 34 + 17}px;height:${(hi - lo) * 34}px"></s>` : ''}</span></button>`;
        }).join('')}</div></div>
      <div class="nxi-key"><span><i class="tko-k is-one"></i>One tool only</span><span><i class="tko-k"></i>Two or more</span><span>Choose a bar to list its machines below</span></div>
      ${rest.length ? `<p class="nxi-note">${nxiS(rest.length, 'smaller combination')} not drawn, covering ${nxiS(rest.reduce((n, r) => n + r[1], 0), 'machine')}.</p>` : ''}${gap}`;
    $('.tko-scroll', el).scrollLeft = at;
    if (held) { const b = $(`.tko-col[data-k="${CSS.escape(held)}"]`, el); if (b) b.focus({ preventScroll: true }); }
  }
  return { draw };
}

/* ------------------------------------------------------------- share card */

/* One CVE as a picture, drawn here in the browser: nothing is uploaded, and no
   machine is named. `d` is the drawer's own answer, so the counts match. */
const TKS = { W: 1200, H: 675, bg: '#17191C', panel: '#22262A', rule: '#3E444B', ink: '#EEF1F3', ink2: '#AAB2BA', bad: '#F07565', accent: '#4FBEC6', warn: '#D9A03A' };
function tksWrap(g, text, width, lines) {
  const out = [];
  let line = '';
  for (const word of String(text).split(/\s+/)) {
    if (g.measureText(`${line} ${word}`).width > width && line) { out.push(line); line = word; } else line = line ? `${line} ${word}` : word;
  }
  out.push(line);
  if (out.length <= lines) return out;
  let end = out[lines - 1];
  while (end && g.measureText(`${end}…`).width > width) end = end.slice(0, -1);
  return [...out.slice(0, lines - 1), `${end.trimEnd()}…`];
}
function tksFacts(c, d) {
  const n = `${num(d.total)}${d.count_is_a_floor ? '+' : ''}`;
  const late = c.days_left != null && c.days_left < 0;
  return [{ n, l: d.total === 1 && !d.count_is_a_floor ? 'machine affected' : 'machines affected', hot: d.total > 0 },
    c.days_left == null ? { n: 'None', l: 'CISA deadline' }
      : { n: nxiS(Math.abs(c.days_left), 'day'), l: late ? 'past CISA’s deadline' : 'to CISA’s deadline', hot: late },
    /* 0.9999 rounds to 100%, which nobody claims. */
    { n: c.epss == null ? 'Not known' : c.epss >= 0.9995 ? '>99.9%' : fmtEpss(c.epss), l: '30-day attack chance (EPSS)' }];
}
function tksDraw(canvas, c, d) {
  const { W, H } = TKS, k = 2, P = 64;
  canvas.width = W * k; canvas.height = H * k;
  const g = canvas.getContext('2d');
  g.scale(k, k);
  const font = (w, px) => { g.font = `${w} ${px}px Inter, system-ui, sans-serif`; };
  const text = (s, x, y, color) => { g.fillStyle = color; g.fillText(s, x, y); };
  g.textBaseline = 'alphabetic';
  g.fillStyle = TKS.bg; g.fillRect(0, 0, W, H);
  g.fillStyle = c.exploited ? TKS.bad : TKS.accent; g.fillRect(0, 0, W, 8);
  /* The board's shield. */
  g.save(); g.translate(P - 6, 44); g.scale(1.3, 1.3); g.strokeStyle = TKS.accent; g.lineWidth = 2.4; g.lineJoin = 'round'; g.lineCap = 'round';
  g.stroke(new Path2D('M16 4l10 3.8v7.2c0 6.2-4.2 11.4-10 13-5.8-1.6-10-6.8-10-13V7.8z')); g.stroke(new Path2D('M11.5 16l3.2 3.2 6-6.2')); g.restore();
  font(600, 24); text('Exposure Dashboard', P + 46, 73, TKS.ink2);
  let right = W - P;
  [c.ransomware && 'Used in ransomware', c.exploited && 'Known exploited'].filter(Boolean).forEach((s) => {
    font(600, 20);
    const w = g.measureText(s).width + 32;
    g.strokeStyle = TKS.bad; g.lineWidth = 2; g.beginPath(); g.roundRect(right - w, 45, w, 40, 8); g.stroke();
    text(s, right - w + 16, 72, TKS.bad);
    right -= w + 12;
  });
  let size = 92;
  do { font(700, size); size -= 4; } while (g.measureText(c.cve_id).width > W - P * 2);
  text(c.cve_id, P - 4, 206, TKS.ink);
  font(600, 34); text(tksWrap(g, c.product, W - P * 2, 1)[0], P, 262, TKS.accent);
  font(400, 26);
  tksWrap(g, c.summary || 'No description is held for this CVE.', W - P * 2, 3).forEach((s, i) => text(s, P, 314 + i * 37, TKS.ink2));
  const col = (W - P * 2 + 24) / 3;
  tksFacts(c, d).forEach((f, i) => {
    const x = P + i * col;
    g.fillStyle = TKS.panel; g.beginPath(); g.roundRect(x, 426, col - 24, 142, 14); g.fill();
    font(700, 52); text(tksWrap(g, f.n, col - 72, 1)[0], x + 24, 494, f.hot ? TKS.bad : TKS.ink);
    font(500, 19); text(tksWrap(g, f.l, col - 60, 1)[0], x + 24, 536, TKS.ink2);
  });
  font(500, 20);
  text(c.checked ? `Machines last checked ${nxiDay(c.checked)}` : 'Machines not checked yet', P, 624, TKS.ink2);
  if (c.mock) { const s = 'Fictional demo data'; text(s, W - P - g.measureText(s).width, 624, TKS.warn); }
}
function nxShareCard(d, from) {
  nxModal(`Share ${d.cve_id}`, async (body) => {
    body.classList.add('tks');
    body.innerHTML = '<div class="loading">Drawing…</div>';
    let c;
    try {
      [c] = await Promise.all([api(`/api/cve-card/${encodeURIComponent(d.cve_id)}`), ...[400, 500, 600, 700].map((w) => document.fonts.load(`${w} 40px Inter`))]);
    } catch (e) { nxiFail(body, 'The card', e); return; }
    const said = `${c.cve_id}, ${c.product}. ${tksFacts(c, d).map((f) => `${f.n} ${f.l}`).join('. ')}. ${c.checked ? `Machines last checked ${nxiDay(c.checked)}.` : ''}${c.mock ? ' Fictional demo data.' : ''}`;
    body.innerHTML = `<canvas class="tks-pic" role="img" aria-label="${esc(said)}"></canvas>
      <div class="tks-acts"><button type="button" class="nx-btn nx-btn-primary" data-do="copy">Copy picture</button>
        <button type="button" class="nx-btn" data-do="save">Download</button><button type="button" class="nx-btn" data-do="text">Copy as text</button></div>
      <p class="nxi-note">It names no machines, but it does show how many are affected, so think about who you send it to.</p>`;
    const canvas = $('canvas', body);
    tksDraw(canvas, c, d);
    const blob = () => new Promise((ok, no) => { canvas.toBlob((b) => (b ? ok(b) : no(new Error('no picture'))), 'image/png'); });
    $('.tks-acts', body).addEventListener('click', async (e) => {
      const b = e.target.closest('[data-do]');
      if (!b) return;
      if (b.dataset.do === 'text') { tkCopy(said, b); return; }
      if (b.dataset.do === 'save') {
        const a = document.createElement('a'), url = URL.createObjectURL(await blob());
        a.href = url; a.download = `${c.cve_id}.png`; a.click();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        return;
      }
      try {
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob() })]);
        b.textContent = 'Copied';
      } catch { b.textContent = 'Could not copy: use Download'; }
      setTimeout(() => { b.textContent = 'Copy picture'; }, 2200);
    });
  }, from).classList.add('tks-dlg');
}
/* look.js calls this once the drawer has its answer. */
function nxShareButton(drawer, d) {
  const box = $('.nx-cvactions', drawer);
  if (!box) return;
  const b = document.createElement('button');
  b.type = 'button'; b.className = 'nx-btn'; b.textContent = 'Share card';
  b.addEventListener('click', () => nxShareCard(d, b));
  box.appendChild(b);
}
