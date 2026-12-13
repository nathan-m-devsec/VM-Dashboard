/* Move to a new server: the Collection page's export and import (app/core/transfer.py).

   The zip is ~90 MB and Cloudflare caps one request's size, so the upload goes
   in pieces, each sent to the offset the server says it is up to: a piece that
   fails is sent again, and a 409 says where to carry on from. The check and the
   import run on the server; this page polls /api/transfer/status for them. */
(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  if (!$('#tx-details')) return;

  const PIECE = 16 * 1024 * 1024;
  const RETRIES = 4;
  const ACTIVE = ['exporting', 'checking', 'importing'];
  const HDR = { 'X-Requested-With': 'fetch' };

  const ROWS = [
    ['made', 'Made', null],
    ['last_full_refresh', 'Last full refresh', 'when'],
    ['triage_decisions', 'Triage decisions'],
    ['software_verdicts', 'Software verdicts'],
    ['software_dependencies', 'Software dependencies'],
    ['referrals', 'Referrals'],
    ['reinstated_items', 'Reinstated items'],
    ['tracked_events', 'Tracked events'],
    ['tracked_notes', 'Tracked-event notes'],
    ['raising_versions', 'Raising-to matrix versions'],
    ['suppliers', 'Suppliers on the watchlist'],
    ['asset_notes', 'Asset notes'],
    ['trend_days', 'Trend days'],
    ['first_seen_dates', 'First-seen dates'],
    ['cves', 'CVEs on the board'],
    ['hosts', 'Hosts in the estate'],
  ];

  let STATUS = null;
  let UPLOADING = false;
  let timer = null;

  const fmtN = (n) => (n === null || n === undefined) ? '—' : Number(n).toLocaleString();
  const fmtMB = (b) => `${(b / 1e6).toLocaleString(undefined, { maximumFractionDigits: 0 })} MB`;
  const fmtWhen = (v) => v ? String(v).replace('T', ' ').slice(0, 16) + ' UTC' : '—';

  function say(el, text, kind) {
    el.textContent = text || '';
    el.className = 'tx-msg' + (kind ? ' ' + kind : '');
  }

  async function call(method, url, body) {
    const opts = { method, headers: { ...HDR } };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const r = await fetch(url, opts);
    let data = {};
    try { data = await r.json(); } catch (_) { /* an empty or non-JSON body */ }
    if (!r.ok) throw Object.assign(new Error(data.detail || `The server said ${r.status}.`), { data, status: r.status });
    return data;
  }

  async function load() {
    try {
      STATUS = await call('GET', '/api/transfer/status');
    } catch (e) {
      $('#tx-state').textContent = 'Could not ask the server: ' + e.message;
      return;
    }
    if (STATUS.admin === false) {
      // Export and import are the dashboard admin's only (app/core/admins.py).
      $('#tx-note').textContent = '· admin only';
      $('#tx-state').textContent = STATUS.reason;
      ['#tx-export', '#tx-pick', '#tx-go', '#tx-cancel'].forEach((id) => {
        const el = $(id);
        if (el) el.disabled = true;
      });
      const save = $('#tx-save');
      if (save) save.hidden = true;
      return;
    }
    paint();
    const phase = STATUS.job.phase;
    clearTimeout(timer);
    if (ACTIVE.includes(phase)) timer = setTimeout(load, 1500);
  }

  function paint() {
    const s = STATUS, job = s.job, imp = s.import;

    // The heading's note, and opening the section on a server waiting for history.
    const note = $('#tx-note');
    if (imp.imported) note.textContent = `· history imported ${fmtWhen(imp.imported.at)} by ${imp.imported.by}`;
    else if (imp.open) note.textContent = '· this server is ready to take an import';
    else note.textContent = '';
    if (imp.open && !imp.imported && !paint.opened) {
      $('#tx-details').open = true;
      paint.opened = true;
    }

    // 1. export
    const exportMsg = $('#tx-export-msg');
    const save = $('#tx-save');
    $('#tx-export').disabled = ACTIVE.includes(job.phase) || job.phase === 'ready' || UPLOADING ||
      !!s.refresh_running;
    if (job.phase === 'exporting') {
      say(exportMsg, 'Copying the database and packing the zip (under a minute)…');
    } else if (job.phase === 'exported' && job.result) {
      say(exportMsg, `Ready: ${job.result.name}, ${fmtMB(job.result.bytes)}. ` +
          `${fmtN(job.result.summary.triage_decisions)} triage decisions, ` +
          `${fmtN(job.result.summary.asset_notes)} asset notes, ` +
          `${fmtN(job.result.summary.trend_days)} trend days.`, 'good');
    } else if (job.phase === 'failed' && !job.id) {
      say(exportMsg, job.error, 'bad');
    } else if (s.refresh_running) {
      say(exportMsg, `'${s.refresh_running}' is running: export once it has finished.`);
    } else if (!exportMsg.classList.contains('bad')) {
      say(exportMsg, '');
    }
    const latest = s.exports[0];
    if (latest && job.phase !== 'exporting') {
      save.hidden = false;
      save.href = `/api/transfer/download/${encodeURIComponent(latest.name)}`;
      save.textContent = `Save ${latest.name} (${fmtMB(latest.bytes)})`;
    } else {
      save.hidden = true;
    }

    // 2. import
    const state = $('#tx-state');
    const msg = $('#tx-import-msg');
    const pick = $('#tx-pick');
    if (!imp.open) {
      state.textContent = imp.reason;
    } else if (imp.imported) {
      state.textContent = `History was imported ${fmtWhen(imp.imported.at)} by ${imp.imported.by}, ` +
        `from an export made ${fmtWhen(imp.imported.export_made_at)}. Nobody has made a ` +
        'decision here since, so a different export can still replace it.';
    } else {
      state.textContent = 'This server holds no decisions of its own yet, so it can take the ' +
        'history from the old machine. Choose the zip you downloaded there.';
    }
    pick.disabled = !imp.open || UPLOADING || ACTIVE.includes(job.phase) || job.phase === 'ready';

    if (UPLOADING) return;                  // the upload loop draws its own progress
    $('#tx-progress').hidden = job.phase !== 'checking';
    if (job.phase === 'checking') {
      $('#tx-bar').removeAttribute('value');           // indeterminate while the server checks
      $('#tx-pct').textContent = 'checking';
      say(msg, 'Uploaded. Checking every file against its checksum and opening the database…');
    } else if (job.phase === 'importing') {
      say(msg, 'Importing into the live database. The dashboard keeps working meanwhile.');
    } else if (job.phase === 'done' && job.result) {
      say(msg, `Imported. Now run a full refresh at the top of this page to bring everything ` +
          `current.`, 'good');
    } else if (job.phase === 'failed' && job.id) {
      say(msg, job.error, 'bad');
    } else if (!msg.classList.contains('bad')) {
      say(msg, '');
    }

    const compare = $('#tx-compare');
    compare.hidden = job.phase !== 'ready';
    if (job.phase === 'ready' && job.upload) drawCompare(job.upload, s.this_server || {});
    $('#tx-go').disabled = job.phase !== 'ready' || !imp.open || !!s.refresh_running;
    if (job.phase === 'ready' && s.refresh_running) {
      say(msg, `'${s.refresh_running}' is running: import once it has finished.`);
    }
  }

  function drawCompare(upload, mine) {
    const body = $('#tx-rows');
    body.textContent = '';
    for (const [key, label, kind] of ROWS) {
      const tr = document.createElement('tr');
      const th = document.createElement('td');
      th.textContent = label;
      const a = document.createElement('td');
      const b = document.createElement('td');
      if (key === 'made') {
        a.textContent = `${fmtWhen(upload.manifest.made_at)} by ${upload.manifest.made_by || '—'}`;
        b.textContent = '—';
      } else if (kind === 'when') {
        a.textContent = fmtWhen(upload.summary[key]);
        b.textContent = fmtWhen(mine[key]);
      } else {
        a.textContent = fmtN(upload.summary[key]);
        b.textContent = fmtN(mine[key]);
      }
      tr.append(th, a, b);
      body.append(tr);
    }
  }

  // ---------------------------------------------------------------- actions

  $('#tx-export').addEventListener('click', async () => {
    const btn = $('#tx-export');
    btn.disabled = true;
    say($('#tx-export-msg'), 'Starting…');
    try {
      await call('POST', '/api/transfer/export');
    } catch (e) {
      say($('#tx-export-msg'), e.message, 'bad');
      btn.disabled = false;
      return;
    }
    load();
  });

  $('#tx-pick').addEventListener('click', () => $('#tx-file').click());

  $('#tx-file').addEventListener('change', async () => {
    const file = $('#tx-file').files[0];
    $('#tx-file').value = '';
    if (file) await upload(file);
  });

  async function upload(file) {
    const msg = $('#tx-import-msg');
    if (!/\.zip$/i.test(file.name)) {
      say(msg, 'That is not a zip. Choose the exposure-dashboard-history file from the old machine.', 'bad');
      return;
    }
    UPLOADING = true;
    $('#tx-pick').disabled = true;
    $('#tx-compare').hidden = true;
    $('#tx-progress').hidden = false;
    const bar = $('#tx-bar'), pct = $('#tx-pct');
    bar.value = 0;
    say(msg, `Uploading ${file.name} (${fmtMB(file.size)})…`);
    try {
      const { id } = await call('POST', '/api/transfer/upload', { size: file.size });
      let offset = 0, failures = 0;
      while (offset < file.size) {
        const piece = file.slice(offset, offset + PIECE);
        let r;
        try {
          r = await fetch(`/api/transfer/upload/${id}/${offset}`, {
            method: 'PUT',
            headers: { ...HDR, 'Content-Type': 'application/octet-stream' },
            body: piece,
          });
        } catch (_) {
          r = null;                             // the network dropped: send it again
        }
        if (r && r.ok) {
          offset += piece.size;
          failures = 0;
        } else if (r && r.status === 409) {
          const data = await r.json().catch(() => ({}));
          if (typeof data.received !== 'number') throw new Error(data.detail || 'The upload was refused.');
          offset = data.received;               // carry on from where the server is
        } else {
          if (r && r.status < 500) {
            const data = await r.json().catch(() => ({}));
            throw new Error(data.detail || `The server said ${r.status}.`);
          }
          if (++failures > RETRIES) throw new Error('The upload kept failing. Check the connection and try again.');
          await new Promise((res) => setTimeout(res, 1000 * failures));
        }
        bar.value = Math.round((offset / file.size) * 100);
        pct.textContent = `${fmtMB(offset)} of ${fmtMB(file.size)}`;
      }
    } catch (e) {
      say(msg, e.message, 'bad');
      UPLOADING = false;
      $('#tx-progress').hidden = true;
      load();
      return;
    }
    UPLOADING = false;
    load();
  }

  $('#tx-go').addEventListener('click', async () => {
    const job = STATUS && STATUS.job;
    if (!job || job.phase !== 'ready') return;
    const made = job.upload ? fmtWhen(job.upload.manifest.made_at) : 'the upload';
    if (!confirm(`Replace this server's database with the history exported ${made}?\n\n` +
                 'This server\'s own copy is set aside first.')) return;
    $('#tx-go').disabled = true;
    try {
      await call('POST', `/api/transfer/import/${job.id}`);
    } catch (e) {
      say($('#tx-import-msg'), e.message, 'bad');
      $('#tx-go').disabled = false;
      return;
    }
    load();
  });

  $('#tx-cancel').addEventListener('click', async () => {
    try { await call('POST', '/api/transfer/cancel'); } catch (e) { say($('#tx-import-msg'), e.message, 'bad'); }
    load();
  });

  load();
})();
