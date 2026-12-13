# Deploying

The app runs as one Docker container. A typical server layout:

- **Host:** a small Linux VM (about 2 vCPU, 4 GB RAM, 40 GB disk) with Docker,
  a service user, and the app under `/opt/<app>/`.
- **Way in:** an authenticating reverse proxy or tunnel, so nothing is exposed
  publicly. The app is built for Cloudflare Tunnel + Cloudflare Access (SSO),
  whose signed token it verifies to know who each request is.
- **Updates:** CI (`.github/workflows/ci.yml`) tests and builds the container on
  a hosted runner; a deploy job (for example a self-hosted runner on the VM)
  can then pull, rebuild and check health.

## The container

| File | What it does |
|---|---|
| `Dockerfile` | `python:3.14-slim`; installs `requirements.lock` (pinned, hashed); adds an optional TLS-inspection CA from `certs/`; runs as a non-root user (uid 10001); `uvicorn app.main:app` on `0.0.0.0:8020` with **one worker**; healthcheck on `/healthz` |
| `docker-compose.yml` | one service, `restart: unless-stopped`; reads its environment from `${ENV_FILE:-.env}`; two named volumes; publishes `127.0.0.1:8020` only (the proxy or tunnel connects locally) |
| `.dockerignore` | keeps `.env`, data, exports, tests and local notes out of the build context |

**One worker is not a tuning choice.** The scheduler and the refresh jobs run
inside the process, and the database is SQLite. Two workers would mean two
schedulers racing for one database.

### The automatic check (CI)

`.github/workflows/ci.yml` runs on every push and pull request, on a fresh
GitHub-hosted Linux machine, using no secrets and no data:

- **Tests:** the whole suite on Linux. Tests that need a live database skip
  there, saying why (`tests/conftest.py`, `live_data`).
- **Container:** a clean-clone readiness test. It copies `.env.example` to
  `.env` with automatic refresh off, runs `docker compose up --build`, waits
  for the container to report healthy, and checks `/healthz` and three pages
  answer.
- **Audit:** `pip-audit` checks every pinned package in `requirements.lock`
  against the Python vulnerability database. A known vulnerability fails the
  run. It also runs on its own every Monday (only this job), so a CVE published
  in a quiet week still turns the run red. To accept one that has no fix yet,
  add `--ignore-vuln <ID>` to the step with a comment saying why.

A deploy job goes after these, so a red run never reaches the server.

### Try it from a clean clone (demo)

```bash
git clone <repo> && cd <repo>
cp .env.example .env            # demo defaults: mock inventory on, auto refresh off
docker compose up --build -d    # then http://127.0.0.1:8020
docker compose exec dashboard python -m seed.mock_assets   # the fictional Acme estate
```

Without the seed it starts with an empty database. Press **Run full refresh**
on the Collection page (or set `EW_AUTO_REFRESH=true` and let the start-up
catch-up run) to collect the public feeds and any configured sources.

## On the server

```bash
cd /opt/<app>/src               # the checkout the deploy job updates
ENV_FILE=/opt/<app>/.env.deploy docker compose up -d --build
docker compose ps               # health: "healthy" after about a minute
docker compose logs -f          # the app logs to stdout
```

### The deploy job

Beyond pulling and running `docker compose up -d --build` with the server's
`ENV_FILE`, it must:

- **Wait while a refresh is running.** A deploy restarts the container, and a
  refresh runs inside it. `curl -s http://127.0.0.1:8020/api/run/status` shows
  `"running": null` and `"starting": null` when it is safe. Poll until then.
- **Never remove the volumes:** no `docker compose down -v`, no
  `docker volume prune`. They hold the database and the history below; the
  image can always be rebuilt, they cannot.
- **Queue:** a `concurrency` group, so two merges never deploy at once.
- **Check health afterwards:** `docker compose ps` shows `healthy`, or
  `/healthz` returns 200.

### Moving an existing installation: bring the history across

A new container starts empty. A refresh refills everything that comes from
the vendor APIs, but not what people and one-off jobs have built up:

- **In the database:** every triage decision (accepted risks, software
  verdicts, reinstated items, each with who made it and why), the supplier
  watchlist, and backfilled CVE history.
- **In the vuln-management cache:** notes, status and tickets against assets
  (`annotations.json`), the daily points behind the trend charts
  (`history.json`), per-asset daily counts (`host_snapshots.json`), and when
  each failing patch was first seen (`first_seen_*.json`).

It is done from the browser, on the Collection page, under **Move to a new
server** (`app/core/transfer.py`):

1. **Start the new server** and let a first full refresh run.
2. **On the old installation**, Collection page: **Download history**. One
   zip holding the database, those files and a checksum for each. It holds
   live estate data: keep it on trusted storage only. Stop making decisions on
   the old installation from here.
3. **On the new server**, Collection page: **Choose the zip**. It uploads in
   pieces, checks every file against its checksum, and shows what the upload
   holds beside what the server holds. **Import into this server** copies it
   into the live database; the server's own copy is set aside first in
   `/data/transfer/`.
4. **Run a full refresh** to bring the imported board current.

Only `EW_TRANSFER_ADMINS` may export or import on a server. The import is
refused while a refresh runs, and once anybody has made a decision on the
server, so it can never overwrite work done there.

**Fallback:** `python -m app.jobs.cutover` on the old installation writes the
same data as a folder with `SHA256SUMS`; on the server, with the container
stopped, check it (`sha256sum -c SHA256SUMS`), delete `exposurewall.db-wal` and
`-shm` from the `dashboard-data` volume, copy `exposurewall.db` into it and the
`vm-cache/` files into `dashboard-vmcache`, `chown 10001:10001` them, and start
it again.

### The environment file

The server's env file (e.g. `/opt/<app>/.env.deploy`) holds the real values,
readable by the service user only, and never goes in Git. Its keys are exactly
those in [`.env.example`](../.env.example). For a server, set:

| Setting | Server value | Why |
|---|---|---|
| `EW_AUTO_REFRESH` | `true` | the daily full refresh, plus a catch-up after restarts |
| `EW_MOCK_INVENTORY` | `false` | real data |
| `EW_ACCESS_IDENTITY` | `true` | record each decision against the person Cloudflare Access signed in |
| `EW_ACCESS_TEAM_DOMAIN` | e.g. `acme.cloudflareaccess.com` | with the AUD, what Access's signed token is verified against. **Required**: with `EW_ACCESS_IDENTITY=true` the server will not start without both, and a request without a verified token is refused (401) |
| `EW_ACCESS_AUD` | the Access application's AUD tag | from the Cloudflare dashboard (Access, Applications, the app) |
| `EW_ACCESS_EMAIL_DOMAIN` | your email domain | `firstname.lastname@<domain>` is shown as a name |
| `EW_ALLOWED_HOSTS` | optional: the public hostname | the names the dashboard answers on. Empty answers any name (the proxy is the gate); set, anything else gets 400 |
| `EW_TRANSFER_ADMINS` | the emails allowed to export/import | empty = nobody |
| `EW_RAPID7_CONSOLE_URL` | the console's URL, e.g. `https://rapid7-console.example.com:3780` | the server must reach it directly |
| `EW_RAPID7_CONSOLE_CA` | optional: path to the console's PEM | pins a self-signed console certificate (see below) |
| `EW_OPERATOR` | leave empty | a laptop setting; ignored where Access names people |
| `EW_AI_DAILY_TOKEN_BUDGET` | optional, default `3000000` | AI tokens per UTC day across every feature; `0` turns the limit off |
| every `SECRET__…` | service-account credentials | not personal ones, so nothing breaks when someone moves on |

The data paths (`EW_DB_PATH`, `EW_DATA_DIR`, `EW_VM_CACHE_DIR`) are fixed by
`docker-compose.yml` to the volumes; whatever the env file says about them is
overridden.

### Volumes

| Volume | Mounted at | Holds |
|---|---|---|
| `dashboard-data` | `/data` | the database, three daily copies of it, job locks, and `transfer/` (history exports, and the server's own copy set aside before an import) |
| `dashboard-vmcache` | `/vm-cache` | the vuln-management caches, and the notes, trend history and first-seen dates a refresh cannot rebuild |

Both survive rebuilds and redeploys. They hold live estate data (hostnames,
IPs, per-host findings), so treat the host's disk accordingly. The three daily
database copies sit on the same volume as the database: they protect against
corruption, not against losing the host, so back the host up too.

### TLS inspection

If the server's network re-signs outbound HTTPS with its own CA, put that CA
(PEM, `*.crt`) in `certs/` before building
([`certs/README.md`](../certs/README.md)). Without it, every external feed fails
its certificate check. `.crt` and `.pem` files there are git-ignored, so place
the file on the build host.

### The Rapid7 console

- It is usually internal (port 3780): the host needs a direct route to it.
- **Certificate.** With `EW_RAPID7_CONSOLE_CA` unset, the console is verified
  against the system trust store like any HTTPS site. A console with a
  self-signed certificate needs its PEM placed on the host (or in `config/`)
  and `EW_RAPID7_CONSOLE_CA` pointing at it; `EW_RAPID7_CONSOLE_SHA256` adds an
  out-of-band fingerprint cross-check. Both halves honour the same pin, so a
  new server sends the console password only to the real console.
  `EW_RAPID7_ALLOW_TOFU=true` would allow trust-on-first-use pinning instead;
  leave it unset.
- If the console's certificate is replaced, replace the PEM (and the
  fingerprint, if set).
- The estate sweep also reads the console's **asset groups** and tags: a host
  is on the product plane when it is in a group, or carries a tag, whose name
  says production (for example `Prod - DemoApp` or
  `Domain - prod.demoapp.example`). Non-prod and pre-prod do not count. If the groups
  cannot be read, the plane comes from the tags alone and the sweep still
  finishes.

## Health and operations

- `GET /healthz` returns 200 with the last refresh's age and whether automatic
  refresh is on. It never calls a vendor API.
- The **Collection** page shows whether the board is current, a live view of
  any refresh, and which step failed and why.
- **Refresh banner:** every page shows a red strip when the last full refresh
  had a failed step, amber for a warning or skip. With automatic refresh on it
  also turns red when no full refresh has finished for 26 hours.
- **Never restart the container mid-refresh** (check the Collection page or
  `GET /api/run/status`): the job runs in-process and dies with it. At the
  next start its run is closed as abandoned, and the start-up catch-up runs it
  again if the day's scheduled refresh has not completed.

## Before go-live

1. **Network:** confirm the host can reach the Rapid7 console, and whether
   outbound HTTPS goes through TLS inspection (see above).
2. **The Access AUD tag and team domain** into the env file. Without them the
   container will not start (the log names both settings). Afterwards
   `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8020/api/decisions`
   prints 401 and `/healthz` prints 200.
3. **Memory:** the console sweeps load large JSON caches. Watch the first full
   refresh (`docker stats`).
4. **Dependencies** are pinned with hashes in `requirements.lock` (the
   Dockerfile installs that, not `requirements.txt`), so rebuilds are
   repeatable. To move a version, edit `requirements.txt` and regenerate the
   lock with the command at the top of that file.

## Integration notes

### Outbound access

The server needs HTTPS out to the public feeds (NVD, CISA, FIRST EPSS, GitHub,
vendor advisory sites, OSV) and to each configured vendor API. For the AI
features, `api.openai.com`. The article check's link reader also needs to reach
public news sites; if outbound traffic is allow-listed, link checks fail with a
message asking for the text instead. The link reader refuses private, internal
and cloud-metadata addresses however the link is written or redirected.

### ManageEngine (server patching)

- **Credentials.** `SECRET__MANAGEENGINE__CLIENT_ID`, `__CLIENT_SECRET` and
  `__REFRESH_TOKEN`: a Zoho Self Client with READ-only scopes
  (`PatchManagerPlusCloud.Common.READ, .PatchMgmt.READ, .SOM.READ,
  .restapi.READ`). The refresh token can be minted with
  `vm/set_manageengine_key.py`. Without them the step fails with a plain
  message and the pages say ManageEngine is not set up.
- **Proxy.** Calls go direct by default. If outbound HTTPS must go through a
  proxy, set `EW_MANAGEENGINE_USE_PROXY=true` (it then uses `HTTPS_PROXY`).
- **Rate limits.** The daily pull is a few dozen calls. Zoho limits access
  tokens per refresh token; one is reused for its hour. Two installations
  sharing one refresh token share that limit.
- **Display only.** Nothing ManageEngine says changes the board's verdicts,
  counts or KEV figures.

### CrowdStrike (sensor coverage)

- **Credentials.** `SECRET__CROWDSTRIKE_EU__CLIENT_ID` and `__CLIENT_SECRET`:
  a Falcon API client with read scopes only; never Real Time Response,
  containment or any write scope. Without them the refresh step says "not set
  up" without failing the run.
- **What is kept.** Host name, platform, OS, sensor version, first and last
  seen, status, reduced functionality mode and domain. No IPs, users or
  detections, and nothing from CrowdStrike is sent to the AI.
- **Falcon Intelligence.** Titles, links, dates and tags only, never report
  text (licensed content).

### The article check and other AI features

- **Web search** is off by default (`EW_ARTICLE_WEB_SEARCH=false`). Switch it
  on only if your API key allows it and your data policy agrees.
- **Restarts** cut off a running check; it shows as "Interrupted" and does not
  count towards the day.
- **AI budget.** `EW_AI_DAILY_TOKEN_BUDGET` covers every AI feature together.

### Who people are

- On a laptop a person is their OS login (`EW_OPERATOR` can override it). On a
  server with `EW_ACCESS_IDENTITY=true` it is the email Cloudflare Access signed
  in, shown as a name made from it. Decisions imported from a laptop keep the
  laptop's login as their author.
- The article check's unlimited list (`EW_ARTICLE_CHECK_UNLIMITED`): on a
  server only email addresses in it count.
