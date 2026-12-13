/* AI chat -- a conversation with the board's AI (the /chat page).

   Uses wall.js's $, $$, esc, num and brief.js's window.AIRender, so the
   safeguards are the drawer's own: the source chips open the fact behind each
   point (with real names), anything the AI said that is not in its data is
   marked, and CSVs download from the answer that made them.

   Laid out like a chat client: an answer reads as
   prose -- headline, then points with their source chips -- and everything
   ABOUT it (what it searched, the model, data notes, the raw data) is folded
   into one "Details" line beneath.

   The conversation lives in the dashboard's memory (app/core/ask_chat.py),
   never on disk. This tab keeps only its id, in sessionStorage, so a reload
   redraws it and closing the tab lets it go. */
(() => {
  const thread = document.getElementById('ch-thread');
  if (!thread || !window.AIRender) return;
  const R = window.AIRender;
  const KEY = 'chat.conversation';
  const ss = {
    get() { try { return sessionStorage.getItem(KEY); } catch { return null; } },
    set(v) {
      try { if (v) sessionStorage.setItem(KEY, v); else sessionStorage.removeItem(KEY); }
      catch { /* private window */ }
    },
  };
  const main = $('#ch-main');
  const form = $('#ch-form');
  const box = $('#ch-q');
  const sendBtn = $('#ch-send');
  const meta = $('#ch-meta');
  const hist = $('#ch-hist');
  const starters = $('#ch-starters');
  const notice = $('#ch-notice');
  let view = null;      // {conversation_id, turns, names, facts, turns_left, max_turns, idle_hours}
  let pending = null;   // the question being answered
  let t0 = 0;
  let tick = null;

  /* fetch rather than wall.js's api(): the page needs the status code -- a
     404 means the conversation ended, not that something broke. */
  async function call(path, body) {
    const opts = body === undefined ? {} : {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
      body: JSON.stringify(body),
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
  const detail = (res) => (res.data && res.data.detail) || `The dashboard answered ${res.status}.`;

  function showNotice(text) {
    notice.textContent = text;
    notice.hidden = !text;
  }

  /* ------------------------------------------------------------- render */

  function looked(t, names) {
    const l = t.looked_at || [];
    if (!l.length) return '<div class="bf-looked">Searched: nothing new — answered from the conversation so far.</div>';
    return `<div class="bf-looked">Searched: ${l.map((x) =>
      `${R.decorate((R.TOOL_LABEL[x.tool] || (() => x.tool))(x.args || {}), names, [])} <span>(${num(x.items)})</span>`).join(' · ')}</div>`;
  }

  function found(t, names) {
    const secs = (t.new_sections || []).map((n) => [n, view.facts.sections[n]]).filter(([, s]) => s);
    if (!secs.length) return '';
    return `<details class="bf-data"><summary>The data it found</summary>${secs.map(([name, sec]) =>
      `<div class="bf-dsec"><b>${esc(name.replace(/_/g, ' '))}</b> — ${esc(sec.about)}
        ${sec.items.map((it) => R.factHtml({ about: '', item: R.restore(it, names) })
          .replace('<div class="bf-fabout"></div>', `<div class="bf-fabout">${esc(it.ref)}</div>`)).join('')}</div>`).join('')}</details>`;
  }

  /* Everything about an answer, folded: one quiet line until opened. */
  function details(t, names) {
    const n = (t.looked_at || []).length;
    const bits = [n ? `Searched ${num(n)} source${n === 1 ? '' : 's'}` : 'From the conversation so far',
                  t.model || '', t.cached ? 'answered earlier' : (t.elapsed_s != null ? `${t.elapsed_s}s` : '')];
    return `<details class="cx-meta"><summary>${esc(bits.filter(Boolean).join(' · '))}</summary>
      <div class="cx-metabody">
        ${t.data_note ? `<p class="cx-note">${R.decorate(t.data_note, names, [])}</p>` : ''}
        ${looked(t, names)}
        ${t.generated_at ? `<div class="bf-looked">Written ${esc(R.when(t.generated_at))} from the board's data.</div>` : ''}
        ${found(t, names)}
      </div></details>`;
  }

  /* A CSV as an attachment, not a form. */
  function files(t) {
    return (t.exports || []).map((x, i) => `
      <div class="cx-file">
        <svg class="cx-ficon" viewBox="0 0 20 20" width="20" height="20" aria-hidden="true" focusable="false">
          <path d="M5 2.5h6.5L15 6v11.5H5z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>
          <path d="M11.5 2.5V6H15M7.5 10h5M7.5 12.5h5M7.5 15h3" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>
        </svg>
        <div class="cx-fbody">
          <div class="cx-fname">${esc(x.filename)}</div>
          <div class="cx-fmeta">${num(x.rows)} row${x.rows === 1 ? '' : 's'} · CSV · real hostnames, made on this machine</div>
          ${x.note ? `<div class="cx-fnote">${esc(x.note)}</div>` : ''}
        </div>
        <button type="button" class="cx-dl bf-dl" data-i="${i}">Download</button>
      </div>`).join('');
  }

  function cites(refs) {
    return `<span class="cx-cites">${refs.map((r) =>
      `<button type="button" class="bf-ref" data-ref="${esc(r)}" aria-expanded="false" title="Show the data behind this">${esc(r)}</button>`).join('')}</span>`;
  }

  function answer(t) {
    const names = view.names || {};
    if (!t.ok) {
      return `<p class="cx-fail">The AI couldn't answer: ${esc(t.error)}</p>${files(t)}${details(t, names)}`;
    }
    const points = (t.items || []).map((it) => {
      const stop = /[.?!:]$/.test(it.title.trim()) ? '' : '.';
      return `<li class="bf-item"><b>${R.decorate(it.title, names, it.unverified)}${stop}</b>
        ${R.decorate(it.text, names, it.unverified)} ${cites(it.refs)}
        <div class="bf-refbox" hidden></div></li>`;
    }).join('');
    const warn = [];
    if (t.unverified_count) {
      warn.push(`${num(t.unverified_count)} detail${t.unverified_count === 1 ? '' : 's'} above ${t.unverified_count === 1 ? 'is' : 'are'} not in the data the AI was given — marked <span class="bf-unver">like this</span>. Check against the board.`);
    }
    if (t.removed && t.removed.length) {
      warn.push(`${num(t.removed.length)} point${t.removed.length === 1 ? ' was' : 's were'} removed because ${t.removed.length === 1 ? 'it' : 'they'} cited nothing in the data.`);
    }
    return `
      <p class="cx-lead">${R.decorate(t.headline, names, t.headline_unverified)}</p>
      ${points ? `<ul class="cx-points">${points}</ul>` : ''}
      ${warn.map((w) => `<p class="cx-warn">${w}</p>`).join('')}
      ${files(t)}
      ${details(t, names)}`;
  }

  function turnHtml(question, body, i) {
    return `<div class="cx-turn"${i === null ? '' : ` data-i="${i}"`}>
      <div class="cx-user"><div class="cx-said">${esc(question)}</div></div>
      <div class="cx-ans">${body}</div>
    </div>`;
  }

  function waitText() {
    return `Searching the board… ${Math.round((Date.now() - t0) / 1000)}s`;
  }

  function render() {
    const turns = view ? view.turns : [];
    thread.innerHTML = turns.map((t, i) => turnHtml(t.question, answer(t), i)).join('')
      + (pending ? turnHtml(pending, `<div class="cx-thinking"><span class="cx-dot" aria-hidden="true"></span>
          <span id="ch-wait">${waitText()}</span> <span class="cx-usual">usually 15–40 s</span></div>`, null) : '');
    const empty = !turns.length && !pending;
    main.classList.toggle('is-empty', empty);
    starters.hidden = !empty;
    meta.textContent = view && turns.length
      ? `${num(turns.length)} of ${num(view.max_turns)} questions · ends after ${num(view.idle_hours)} h idle`
      : 'No questions yet';
    if (hist) hist.innerHTML = turns.map((t, i) =>
      `<li><button type="button" data-turn="${i}" title="${esc(t.question)}">${esc(t.question)}</button></li>`).join('');
    const full = !!view && view.turns_left <= 0;
    box.disabled = !!pending || full;
    sendBtn.disabled = box.disabled || box.value.trim().length < 3;
    box.placeholder = full ? 'This conversation is full. Start a new one.'
      : (turns.length || pending ? 'Ask a follow-up…' : 'Ask about the estate…');
  }

  function scrollLatest() {
    const last = thread.lastElementChild;
    if (last) last.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }

  /* The box grows with what is typed, to a point, like a chat client's. */
  function grow() {
    box.style.height = 'auto';
    box.style.height = `${Math.min(box.scrollHeight, 200)}px`;
    // The arrow lights up only once there is something to send.
    sendBtn.disabled = box.disabled || box.value.trim().length < 3;
  }

  /* --------------------------------------------------------------- flow */

  async function send(q) {
    q = String(q || '').trim().replace(/\s+/g, ' ');
    if (q.length < 3 || pending) return;
    pending = q;
    t0 = Date.now();
    showNotice('');
    box.value = '';
    grow();
    render();
    scrollLatest();
    tick = setInterval(() => {
      const w = $('#ch-wait');
      if (w) w.textContent = waitText();
    }, 1000);
    const res = await call('/api/chat/send', { question: q, conversation_id: view ? view.conversation_id : null });
    clearInterval(tick);
    pending = null;
    if (res.status === 200) {
      view = res.data;
      ss.set(view.conversation_id);
    } else {
      box.value = q;                      // nothing is lost: send it again
      grow();
      if (res.status === 404) { view = null; ss.set(null); }
      showNotice(detail(res));
    }
    render();
    scrollLatest();
    box.focus();
  }

  async function fromHash() {
    /* /chat#ask=<question> asks it, in a new conversation: a link that can go
       in Teams ("what should Workplace IT prioritise today?"), and where the old
       #brief= / #ask= links on any page now land (brief.js). Asked, not just
       filled in -- following the link IS the request, as it was with the
       drawer. An earlier conversation is left to expire, not deleted.
       Asked only when the link was followed from one of this dashboard's own
       pages (the AI summary buttons, the drawer). From anywhere else -- an
       email, Teams, another site -- the question is filled in and waits for
       Enter, so nobody else's link can spend on the AI or put words in the
       chat. */
    const m = location.hash.match(/^#ask=(.+)$/i);
    if (!m) return false;
    let q;
    try { q = decodeURIComponent(m[1].replace(/\+/g, ' ')).trim(); } catch (e) { q = ''; }
    history.replaceState(null, '', location.pathname);
    if (q.length < 3 || pending) return false;
    view = null;
    ss.set(null);
    render();
    if (fromThisDashboard()) { send(q); return true; }
    box.value = q.slice(0, box.maxLength > 0 ? box.maxLength : q.length);
    grow();
    box.focus();
    return true;
  }

  function fromThisDashboard() {
    try { return !!document.referrer && new URL(document.referrer).origin === location.origin; }
    catch (e) { return false; }
  }

  async function load() {
    if (await fromHash()) return;
    const id = ss.get();
    if (id) {
      const res = await call(`/api/chat/${encodeURIComponent(id)}`);
      if (res.status === 200) view = res.data;
      else { ss.set(null); if (res.status === 404) showNotice(detail(res)); }
    }
    render();
    if (!view) box.focus();
  }

  form.addEventListener('submit', (e) => { e.preventDefault(); send(box.value); });
  box.addEventListener('input', grow);
  box.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(box.value); }
  });
  starters.addEventListener('click', (e) => {
    const b = e.target.closest('.cx-chip');
    if (b) send(b.textContent);
  });
  if (hist) hist.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-turn]');
    const turn = b && thread.querySelector(`.cx-turn[data-i="${b.dataset.turn}"]`);
    if (turn) turn.scrollIntoView({ block: 'start', behavior: 'smooth' });
  });
  $('#ch-new').addEventListener('click', async () => {
    if (pending) return;
    if (view) await call(`/api/chat/${encodeURIComponent(view.conversation_id)}/forget`, {});
    view = null;
    ss.set(null);
    showNotice('');
    render();
    box.focus();
  });
  thread.addEventListener('click', (e) => {
    const ref = e.target.closest('.bf-ref');
    if (ref) {
      const item = ref.closest('.bf-item');
      const refbox = item.querySelector('.bf-refbox');
      const open = ref.getAttribute('aria-expanded') === 'true';
      $$('.bf-ref', item).forEach((x) => x.setAttribute('aria-expanded', 'false'));
      if (open) { refbox.hidden = true; return; }
      const f = R.factFor({ facts: view.facts, names: view.names }, ref.dataset.ref);
      refbox.innerHTML = f ? R.factHtml(f) : '';
      refbox.hidden = !f;
      ref.setAttribute('aria-expanded', 'true');
      return;
    }
    const dl = e.target.closest('.bf-dl');
    if (dl) {
      const t = view.turns[+dl.closest('.cx-turn').dataset.i];
      if (t && t.exports) R.download(t.exports[+dl.dataset.i]);
    }
  });
  window.addEventListener('hashchange', fromHash);
  load();
})();
