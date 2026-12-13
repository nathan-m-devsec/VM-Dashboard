# Exposure Dashboard: contributor notes (for people and AI assistants)

Vulnerability and exposure triage: threat intelligence joined with asset
inventory and tool coverage. One process, two codebases (`app/` FastAPI, `vm/`
Flask mounted at `/vmapi`), read-only against every source. Start with
[README.md](README.md), then [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md);
local setup is in [docs/SETUP.md](docs/SETUP.md), the server in
[docs/DEPLOY.md](docs/DEPLOY.md).

## Hard rules

- **Read-only, advisory only.** Nothing here remediates a host, raises a
  ticket, notifies anyone or writes to any system outside this app. Vendor
  clients use GET (Checkmarx: GraphQL queries only, enforced in code). Keep it
  that way; there is deliberately no ticketing integration.
- **No secrets in code, the repo, logs or chat.** Credentials are read only
  through `vm/secrets_store.py` (secret file, then `SECRET__<SERVICE>__<KEY>`
  in the environment, then the OS keychain under `exposure-dashboard/<service>`).
  `.env.example` lists every key, with no values. If a real value is ever
  committed, it must be rotated.
- **No live data in the repo or the image.** Data lives in `EW_DATA_DIR` and
  `EW_VM_CACHE_DIR` (volumes on a server). With real sources connected it holds
  real hostnames, IPs and per-host findings. Demo and test data is fictional:
  hosts like `edi-uk-0007` or `ACMEUK-LAP-DEMO-123`, RFC 5737 addresses
  (192.0.2.x, 198.51.100.x, 203.0.113.x), emails at `example.com`.
- **Not all of the vm-cache is a cache.** `annotations.json`, `history.json`
  and `first_seen_*.json` are built up over time and cannot be re-fetched;
  never clear the folder wholesale. Moving to a new machine carries them with
  the database: Collection page, "Move to a new server"
  (`app/core/transfer.py`), or `python -m app.jobs.cutover` as the fallback.
- **One uvicorn worker.** SQLite and the in-process scheduler and refresh
  threads require it.
- **What the AI sends:** board data only, hostnames and repository names as
  `HOST-n` / `REPO-n`, never IP addresses, OpenAI Responses API with
  `store: false`. Sending real hostnames is a data-governance decision
  (`EW_BRIEF_SEND_HOSTNAMES`), not a code change. Check any new field a tool
  sends for personal or client data before adding it.
- **Identity is the server's decision.** Who made a triage decision comes
  from `app/core/identity.current_user()`: the OS account (or `EW_OPERATOR`)
  on a laptop, the Cloudflare Access user on a server (`EW_ACCESS_IDENTITY`).
  Never take it from the request body.

## Working on it

```bash
.venv\Scripts\python.exe -m seed.mock_assets   # fictional demo estate
.venv\Scripts\python.exe -m app.main           # http://127.0.0.1:8020
.venv\Scripts\python.exe -m pytest -q          # tests/ + vm/tests/
```

- Python changes need a restart; templates, CSS and JS are live on reload.
- **Never restart while a refresh runs** (`GET /api/run/status`): the job dies
  with the process and leaves a "running" row behind.
- Run tests with the data folders pointed somewhere disposable
  (`EW_DATA_DIR`, `EW_DB_PATH`, `EW_VM_CACHE_DIR`) and
  `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`.
- The acceptance tests skip when no server is on 8020, and tests that read a
  real database (`live_data` fixture) skip where there is none, as on the CI
  runner. A green CI run says nothing about either set.
- CI (`.github/workflows/ci.yml`) runs the suite on Linux and the clean-clone
  `docker compose up --build` check on every push. It must never start a real
  refresh (`EW_AUTO_REFRESH=false`) or use a secret.
- `tests/conftest.py` stubs the daily database copy, so tests never copy a
  real database. Tests that start a step must use routes that 404 after the
  guard (`/api/run/not-a-real-step`), never a real step.

## The refresh

`app/jobs/morning.py`: `run_full` (vendor caches, the estate sweep, the
dependency inventory, the pipeline, the console sweeps, the checks and the
Patch Tuesday breakdown; the daily schedule runs it), `run_morning` (the first
part), `run_stage` (any one step). The order is the feature: see
ARCHITECTURE.md. Each records its progress on its own `job_run` row
(`{"progress": ..., "done": [...]}`), which `GET /api/run/live` turns into the
Collection page's live view. The pipeline, estate sweep, reconcile and console
sweeps share a file lock (`app/core/heavyjob.py`).

One refresh at a time, enforced at the moment of the request:
`app/core/runguard.py` (a `job_run` check alone only sees a job once it has
written its row, so a double click could start two). Any new way of starting a
job must claim the slot and release it when the job ends. At start-up only the
server holding `app/core/instance.py`'s lock closes runs a dead process left
"running"; never make that unconditional.

## Conventions

- **Say what is not known.** "Not scanned" must never look like "scanned,
  found nothing"; a list cut short says how many were cut. This is the board's
  whole character.
- **CSP is enforced** and a violation fails silently (the button just stops
  working): every inline `<script>` carries `nonce="{{ csp_nonce }}"`; no
  inline event handlers anywhere, including in JS-built HTML (use
  `addEventListener` or a delegated listener with a `data-` attribute); no
  `eval`, `new Function` or string timers. Check a change with `EW_CSP=report`.
- **CSRF:** every non-GET request needs `X-Requested-With: fetch`. `api()` in
  `static/wall.js` and `vmPost()` in `static/vm.js` add it; a raw `fetch()`
  must add it itself.
- `$`, `$$`, `num` and `esc` are declared in `static/wall.js`. Redeclaring one
  in a page script is a SyntaxError that silently kills the page.
- Pass values into JS with `| tojson`, never bare `{{ }}`.
- Never use a CSS class or variable without defining it; tests check both.
- A new static file goes in `VERSIONED_ASSETS` (`app/main.py`) and is linked
  with `?v=`, or browsers cache it stale for a year.
- Every page has one visually hidden `<h1>` from `base.html` (its title
  block); tile heads are `<h2>`. Every form control needs a label or
  `aria-label`.
- No user-typed regex runs server-side.
- Talking to the Rapid7 console: use `rapid7_console._client()` and `_g()`,
  which apply the optional certificate pin (`EW_RAPID7_CONSOLE_CA`).

## Where things are

| | |
|---|---|
| Settings | `app/config.py` (every `EW_*` variable), `.env.example` |
| Pages and APIs | `app/main.py`, `app/routes/`, `app/templates/` |
| Collectors and jobs | `app/collectors/`, `app/jobs/` |
| Lanes, gates, resolver | `app/core/lanes.py`, `app/jobs/resolve.py`, `app/core/confidence.py` |
| AI chat | `app/core/ask_ai.py`, `ask_tools.py`, `ask_chat.py` |
| Vendor integrations | `vm/` (`server.py` is the Flask app) |
| Kit the inventory cannot see | `config/declared_estate.json` |
| Demo data | `seed/mock_assets.py`, `seed/watchlist.csv` |
