# Developing locally

The app is developed on Windows with Python 3.14. Everything here also works on
macOS/Linux with the usual path changes (`.venv/bin/python`, `cp`).

## Install

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Always use the virtualenv's Python (`.venv\Scripts\python.exe`); a system Python
will not have the dependencies.

## Demo data

```powershell
.venv\Scripts\python.exe -m seed.mock_assets
```

loads the fictional "Acme" estate (600 hosts, coverage tables, a supplier
watchlist) into the database `EW_DB_PATH` names. It is idempotent: run it again
to reset the estate. With `EW_MOCK_INVENTORY=true` (the template's default) the
pages show a "Mock data" badge.

## Configure

Edit `.env` (it is git-ignored). Every setting is listed, with a comment, in
[`.env.example`](../.env.example). Locally:

- **Keep live data out of synced folders** (OneDrive, Dropbox) once real
  sources are connected. Point `EW_DB_PATH`, `EW_DATA_DIR` and
  `EW_VM_CACHE_DIR` somewhere local, for example under
  `C:\Users\<you>\AppData\Local\Exposure Dashboard\`.
- **Keep the checkout itself out of OneDrive** too (e.g.
  `C:\Users\<you>\code\`): OneDrive's folder permissions can stop git from
  deleting directories.
- **Keep `EW_AUTO_REFRESH=false`** while developing. Otherwise every restart
  can start a full refresh.

### Credentials

The app reads each credential through `vm/secrets_store.py`, which tries, in
order: a secret file, a `SECRET__<SERVICE>__<KEY>` environment variable (or line
in `.env`), then the OS keychain (service names prefixed `exposure-dashboard/`).
On Windows the simplest is the keychain (Windows Credential Manager), using the
setup scripts, which prompt without echoing:

| Source | Script |
|---|---|
| Rapid7 InsightVM console | `vm\set_rapid7_console_key.py` |
| Freshservice | `vm\set_freshservice_key.py` |
| ManageEngine | `vm\set_manageengine_key.py` |
| Checkmarx One | `vm\set_checkmarx_key.py` |
| OpenAI (AI features) | `vm\set_openai_key.py` |
| VulnCheck | `vm\set_vulncheck_key.py` |

NVD and GitHub keys go in `.env` (`EW_NVD_API_KEY`, `EW_GITHUB_TOKEN`).
NinjaOne and CrowdStrike can go in `.env` as `SECRET__NINJA__CLIENT_ID` /
`SECRET__NINJA__CLIENT_SECRET` and `SECRET__CROWDSTRIKE_EU__CLIENT_ID` /
`SECRET__CROWDSTRIKE_EU__CLIENT_SECRET`.

Any source without credentials is simply reported as not configured; nothing
else fails.

### Network

- The **Rapid7 console** is usually on an internal network; from a laptop that
  means the VPN. Without it, the estate sweep, reconcile and the console sweeps
  fail (the Collection page warns before starting them).
- If the console uses a self-signed certificate, set `EW_RAPID7_CONSOLE_CA` to
  its PEM (and optionally `EW_RAPID7_CONSOLE_SHA256`). Unset, the console is
  verified against the system trust store.
- On a network that inspects outbound TLS with its own CA, `truststore` makes
  Python use the OS certificate store, which normally trusts that CA already.

## Run

```powershell
.venv\Scripts\python.exe -m app.main
```

or `powershell -NoProfile -File start_server.ps1`, which runs the server in its
own window (close the window to stop it; run it again to restart, and it asks
first while a refresh is running).

Then open <http://127.0.0.1:8020>. Template, CSS and JS changes are live on the
next page load; Python changes need a restart. Never restart while a refresh is
running (check the Collection page, or `/api/run/status`): the in-process job
dies with the server.

To refresh the data, use **Run full refresh** on the Collection page, or a
single step from its tile. From a terminal:

```bash
curl -X POST -H "X-Requested-With: fetch" http://127.0.0.1:8020/api/run/full
```

## Test

```powershell
.venv\Scripts\python.exe -m pytest -q
```

Both suites (`tests/` and `vm/tests/`) run from that one command, about 3,700
tests. Vendor APIs are faked; no credentials or network are needed. The
acceptance tests hit a running server on 8020 and skip when it is not up, and
tests that read a real database skip where there is none (as on the CI runner).
Two acceptance tests that write to a live database are deselected by default
(`pytest.ini`, marker `mutates_live_data`).

To keep a test run away from any real data, point the data folders at a
throwaway location first, for example:

```powershell
$env:EW_DATA_DIR = "$env:TEMP\ed-test\data"
$env:EW_DB_PATH = "$env:TEMP\ed-test\data\exposurewall.db"
$env:EW_VM_CACHE_DIR = "$env:TEMP\ed-test\vm-cache"
$env:PYTHON_KEYRING_BACKEND = "keyring.backends.null.Keyring"
.venv\Scripts\python.exe -m pytest -q
```

## Conventions

See [CLAUDE.md](../CLAUDE.md) for the rules the code follows (CSP, CSRF, CSS,
accessibility, "say what is not known").
