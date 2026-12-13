# Exposure Dashboard v2

Version 2 replaces the original Exposure Dashboard published on GitHub. It brings asset exposure, vulnerability triage, patching, and coverage into one dashboard.

Vulnerability and exposure triage in one web app. It joins **threat
intelligence** (NVD, CISA KEV, VulnCheck KEV, EPSS, GitHub advisories, vendor
PSIRT feeds and security news) with **asset inventory and tool coverage** from
the tools a security team already runs (Rapid7 InsightVM, CrowdStrike Falcon,
NinjaOne, ManageEngine Patch Manager Plus, Freshservice, Checkmarx One), and
answers one question per CVE: *does this apply to us, on which hosts, and how
sure are we?*

**Read-only and advisory.** It never remediates, raises tickets or notifies
anyone, and only ever reads from the tools it connects to (the Checkmarx client
refuses any GraphQL operation that is not a query).

> The demo uses a fictional Acme estate. Hosts, scanner results, and incident actions are synthetic. Public advisory and CVE information comes from live feeds. The NemesIIS demonstration combines public reporting for CVE-2026-142748 with a fictional Acme response.

## Screenshots

### Posture

[![Posture overview with the NemesIIS exercise, estate health, and response priorities](docs/screenshots/01-posture.jpg)](docs/screenshots/01-posture.jpg)

| Incident response | Estate visibility |
| --- | --- |
| [![NemesIIS tracked event showing three fictional response notes](docs/screenshots/02-tracked-incident.jpg)](docs/screenshots/02-tracked-incident.jpg) | [![Exposure inventory and the fictional compromised IIS host's findings](docs/screenshots/03-host-exposure.jpg)](docs/screenshots/03-host-exposure.jpg) |
| **Tracked incident** · The fictional response timeline | **Host exposure** · Per-host findings and remediation |
| [![Estate coverage across scanner, lifecycle, patching and sensor data](docs/screenshots/04-estate-coverage.jpg)](docs/screenshots/04-estate-coverage.jpg) | [![December Patch Tuesday breakdown with NemesIIS and demo exposure counts](docs/screenshots/05-patch-tuesday.jpg)](docs/screenshots/05-patch-tuesday.jpg) |
| **Estate coverage** · Scanner, patching and sensor gaps | **Patch Tuesday** · Microsoft's release alongside demo exposure |
| [![Server patching queue with fictional IIS updates outstanding](docs/screenshots/06-server-patching.jpg)](docs/screenshots/06-server-patching.jpg) | [![Software advisories matched to the fictional dependency inventory](docs/screenshots/07-package-advisories.jpg)](docs/screenshots/07-package-advisories.jpg) |
| **Server patching** · Outstanding updates and installation status | **Dependency advisories** · Public advisories matched by package name |
| [![Collection health and public feed results](docs/screenshots/08-feed-collection.jpg)](docs/screenshots/08-feed-collection.jpg) | [![Prioritised vulnerability action queue with impact and ownership](docs/screenshots/09-action-queue.jpg)](docs/screenshots/09-action-queue.jpg) |
| **Collection** · Feed freshness and refresh status | **Action queue** · Ranked vulnerability triage |

[Browse the full-size screenshots](docs/screenshots/)

## What it does

- **Collects** public feeds on a schedule: NVD, CISA KEV, VulnCheck KEV, EPSS,
  GitHub advisories (including malware advisories), Microsoft MSRC, Red Hat,
  Ubuntu, Amazon Linux, Kubernetes, CISA CSAF, vendor PSIRT RSS feeds (Cisco,
  Palo Alto Networks, SonicWall, Jenkins, Chrome, Oracle) and security news.
- **Files every item through lanes** (`app/core/lanes.py`): vendor advisory,
  supplier watchlist, KEV/EPSS, AI intel, malicious package, situational and
  general news. Each lane has its own gate; a dropped item stays readable in
  Intake with the reason it was dropped.
- **Resolves each (CVE, plane)** against the estate (`app/jobs/resolve.py`,
  `app/core/confidence.py`) into one of five states, three of which are
  explicit unknowns. "Not scanned" never reads as "scanned, found nothing".
  Version comparison understands distribution backports (RPM epoch/release,
  Debian/Ubuntu builds), third-party builds (deb.sury.org PHP), Java vendor
  builds and Windows servicing lines; where no comparison can decide, the
  scanner's own per-host verdict decides and is labelled as the scanner's.
- **Ranks an action queue** (`app/jobs/score.py`) weighing the verdict, KEV
  membership and age, ransomware use, EPSS, CVSS, CVE age and host count.
- **Shows coverage honestly**: which hosts have an agent or a credentialed
  scan, which products the toolset can fingerprint at all, which vendors have
  no machine-readable advisory feed wired, and which suppliers cannot be
  watched by name (`config/declared_estate.json` declares kit the scanner
  cannot see).
- **Vulnerability-management pages** (`vm/`, Flask): Rapid7 exposure by host,
  scanner sweeps (aged, new, Patch Tuesday, fix resolution), endpoint patching
  from NinjaOne (with patch-cycle analysis), server patching from ManageEngine,
  CrowdStrike sensor coverage, Freshservice asset reconciliation, Checkmarx
  package inventory and an OSV malicious-version sweep.
- **Patch Tuesday** breakdown per month from Microsoft's CVRF data, with the
  estate's open-host count tracked at day 0 / +7 / +14 / +30.
- **Tracked events**: follow one flaw across every source (articles, KEV, EPSS
  movements, the NVD record, estate exposure over time), with team notes.
- **AI features (optional, OpenAI)**: a chat over 20+ read-only board tools,
  an article check, package names read from news, and Patch Tuesday write-ups.
  Hostnames and repo names go out as `HOST-n` / `REPO-n` placeholders, IP
  addresses never, with `store: false` and a daily token budget.
- **History export/import** between machines (`app/core/transfer.py`), with
  checksums, refused during a refresh or once decisions exist on the target.

## Architecture

One process, two applications:

```
uvicorn (one worker)
└── FastAPI app (app/)          threat intel: collectors, lanes, resolver, queue,
    │                           Jinja pages, JSON API, SQLite (WAL) via SQLAlchemy
    └── /vmapi -> Flask app (vm/) vuln management: vendor API clients, JSON caches
```

- **Data:** one SQLite database plus JSON caches, in folders set by
  `EW_DATA_DIR` / `EW_DB_PATH` / `EW_VM_CACHE_DIR` (Docker volumes on a server).
  None of it is committed.
- **Refresh:** an in-process job runner (`app/jobs/morning.py`) runs the full
  refresh in a fixed order (vendor caches, estate sweep, dependency inventory,
  collect-and-resolve, sweeps, checks), one refresh at a time
  (`app/core/runguard.py`) with a shared lock for heavy jobs. APScheduler runs
  it daily when `EW_AUTO_REFRESH=true`.
- **Security:** CSP with per-response nonces, CSRF header on every write,
  host-header allow-list, request-size caps, log-injection-safe logging, no
  access log, pinned Rapid7 console certificate (optional), identity from a
  verified Cloudflare Access JWT on a server.

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start (demo mode, no API keys)

Use the [Windows demo guide](docs/HOME.md) to reproduce the screenshots, including the fictional NemesIIS response and the public-feed refresh.

Demo mode loads a fictional 600-host "Acme" estate (`seed/mock_assets.py`):
offices in three regions, a cloud production plane, colo kit, a supplier
watchlist and coverage tables. The seed command only writes local demo data.

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start_home.ps1 -Seed
& '.\Launch Dashboard.cmd'
```

After seeding, double-click **Launch Dashboard.cmd** to open the demo in your default browser.

**Docker:**

```bash
cp .env.example .env
docker compose up --build -d
docker compose exec dashboard python -m seed.mock_assets
# http://127.0.0.1:8020
```

The estate, site coverage, supplier watchlist, and reference pages are available from the seed. On **Collection**, run **Collect and re-resolve** to bring in public NVD, CISA KEV, EPSS, GitHub and vendor data. Run **Patch Tuesday breakdown** to load Microsoft's monthly release. Integration sources that require credentials report their configuration status separately.

## Configuration

Every setting, URL and secret is listed, with a comment and no real values, in
[`.env.example`](.env.example). Settings are `EW_*` environment variables
(`app/config.py`). Secrets are read by `vm/secrets_store.py` from a mounted
secret file, then `SECRET__<SERVICE>__<KEY>` in the environment, then the OS
keychain (`vm/set_*_key.py` store them there on a laptop).

| Source | Needs |
|---|---|
| NVD, CISA KEV, EPSS, GitHub, vendor feeds | nothing (NVD and GitHub keys raise rate limits) |
| VulnCheck KEV | `EW_VULNCHECK_API_KEY` |
| Rapid7 InsightVM console | `EW_RAPID7_CONSOLE_URL` + console credentials; optional `EW_RAPID7_CONSOLE_CA` pin |
| NinjaOne, Freshservice, ManageEngine, CrowdStrike, Checkmarx One | read-only API clients (`SECRET__...`) |
| OpenAI (AI features) | `SECRET__OPENAI__API_KEY` |

## Tests

```bash
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q
```

About 3,700 tests across `tests/` and `vm/tests/`; vendor APIs are faked, so
no network or credentials are needed. Tests that need a running server or a
real database skip when there is none. CI (`.github/workflows/ci.yml`) runs the
suite on Linux, a clean-clone `docker compose up --build` health check, and
`pip-audit` against the hashed lock file.

## Docs

| | |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How it is built: the two halves, the data, the refresh, the resolver |
| [docs/SETUP.md](docs/SETUP.md) | Developing locally: install, credentials, running, tests |
| [docs/DEPLOY.md](docs/DEPLOY.md) | The container, a server behind an authenticating proxy, volumes, first run |
| [.env.example](.env.example) | Every setting, URL and secret the app reads (no values) |
| [CLAUDE.md](CLAUDE.md) | Contributor rules and conventions (written for AI assistants too) |

## Repository layout

```
app/            threat-intel half (FastAPI): routes, jobs, collectors, core logic, templates, static
vm/             vuln-management half (Flask, mounted at /vmapi): vendor integrations
config/         declared estate (kit the inventory cannot see), bundled-library CVE ranges
seed/           demo estate, demo supplier watchlist, reference content for the AI-threats page
tests/          threat-intel tests      vm/tests/   vuln-management tests
docs/           architecture, setup, deploy
certs/          optional TLS-inspection CA for the container (not committed)
.github/        CI: tests, container check and dependency audit
```

Never committed: `.env` (or any real secret), live data and caches, exports.
See `.gitignore`.
