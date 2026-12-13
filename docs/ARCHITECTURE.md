# Architecture

One process serves two applications that started life separately and are kept
as separate codebases.

```
uvicorn (one worker), port 8020
└── FastAPI app (app/main.py)
    ├── / (Posture), /queue, /intake, /supply, /ai ... threat-intel pages (Jinja)
    ├── /vm/exposure, /vm/patching, /patch-tuesday ... vuln-management pages (Jinja)
    ├── /collection                                     data currency + refresh
    ├── /chat                                           AI chat over the board
    ├── /api/...                                        JSON for the threat-intel pages
    ├── /static/...                                     CSS and JS
    └── /vmapi/  ──► Flask app (vm/server.py), mounted as WSGI, JSON only
```

| | Threat intel (`app/`) | Vuln management (`vm/`) |
|---|---|---|
| Stack | FastAPI, SQLAlchemy, httpx | Flask, requests |
| Data | SQLite (WAL) database | JSON cache files |
| Sources | NVD, CISA KEV, VulnCheck KEV, EPSS, GitHub advisories, MSRC, Red Hat, Ubuntu, Amazon Linux, Kubernetes, CISA CSAF, vendor PSIRT feeds, security news, the Rapid7 console (estate inventory) | the Rapid7 console (asset records and sweeps), NinjaOne, Freshservice, ManageEngine, CrowdStrike, Checkmarx One, OSV |

**`app/vm_mount.py` is the one seam between them.** It puts `vm/` on
`sys.path` and mounts the Flask app at `/vmapi`. The vuln-management pages are
Jinja templates in `app/templates/vm/`, styled like the rest, that call
`/vmapi` from the browser. Three deliberate exceptions, each explained where it
occurs: `app/routes/software.py` and `app/routes/fixes.py` read the VM caches
directly (the per-host Solutions views need each host's Windows release, which
only the VM half's inventory records), and `app/jobs/morning.py` calls the VM
refresh functions directly rather than making HTTP requests to itself.

## Data

Everything the app writes goes to two folders, both set by environment
variables and both outside the code:

| Variable | Holds | In Docker |
|---|---|---|
| `EW_DB_PATH` / `EW_DATA_DIR` | the SQLite database, three daily copies of it, job locks | volume at `/data` |
| `EW_VM_CACHE_DIR` | the vuln-management JSON caches (and a trust-on-first-use console pin, if enabled) | volume at `/vm-cache` |

With real sources connected this is live estate data: hostnames, IP addresses
and per-host findings. It is never committed and never baked into an image.
None of it is a source of truth; a full refresh rebuilds all of it from the
vendor APIs.

**Demo mode.** `seed/mock_assets.py` writes a fictional 600-host estate into
the same tables (`asset`, `coverage`, `advisory_coverage`, `vendor`). Every
seeded row's `source_system` carries a `seed-` prefix, so mock rows can never
pass for a real integration's, and the inventory job purges them when real data
arrives. `EW_MOCK_INVENTORY=true` shows the "Mock data" badge.

Retention (`app/jobs/retention.py`, at the start of every full refresh, after
the backup): EPSS scores 45 days (each CVE's newest kept), news and advisories a
year (kept for good if an analyst reinstated one, it has an action or an AI
package mention, it is on a tracked event's timeline, or its CVE is still a
finding; tracked events and their notes are never pruned), `job_run` and
`ai_usage` a year, and the VM drawer caches (`ttl__*.json`) a week. Everything
else is replaced each run or is reference data.

The exception is what people and one-off jobs built up: decisions, the
supplier watchlist, backfilled CVE history, asset notes, trend history,
first-seen dates. Those move to a new machine from the Collection page ("Move
to a new server", `app/core/transfer.py`): a zip downloaded on the old machine
is uploaded in pieces on the new one, checked against per-file checksums, and
copied into the live database with SQLite's backup API. It is refused during a
refresh, and once anyone has decided anything on the new machine.

## The refresh

Collection is a set of jobs in `app/jobs/`, run in-process on threads. Each
records itself in the `job_run` table before it starts, so progress survives a
page reload and a crash leaves a visible trace.

**The full refresh** (`app/jobs/morning.py`, `run_full`) runs its steps in a
fixed order, because the order is the feature:

| Steps | What | Why here |
|---|---|---|
| NinjaOne, Freshservice, ManageEngine, CrowdStrike | vendor caches | independent; a failure leaves yesterday's cache in place |
| Rapid7 estate sweep (console) | loads the estate | every count downstream is per host; also writes the VM pages' asset records, scoped by NinjaOne's roster |
| Checkmarx packages | the dependency inventory | the next two read it |
| Collect and re-resolve (the pipeline) | collect every feed, enrich, match against the estate, score the queue | includes the malicious-package lane, which matches malware advisories against the dependency inventory |
| Malicious version sweep (OSV) | | reads the same inventory |
| Reconcile against the console | compares the board's verdicts with Rapid7's | last of the morning steps, so both sides are current |
| Aged, Patch Tuesday and New vulns sweeps, then fix resolution | console sweeps | after the pipeline, never during it (see the lock below) |
| End-of-life check | | reads the estate; its dates feed the re-resolve |
| Re-resolve with today's Rapid7 | | the pipeline resolved with the previous reports; resolve again once both are current |
| Absence audit, accuracy check | | read what the re-resolve produced |
| Patch Tuesday breakdown | | reads the re-resolved board and the day's Patch Tuesday sweep |

- A failed step does not stop the rest; each reports its own outcome.
- **Daily** at `EW_SCHEDULED_HOUR` in `EW_SCHEDULED_TIMEZONE`, the scheduler
  runs the full refresh when `EW_AUTO_REFRESH=true`. It also catches up at
  start-up, and checks every half hour, if the last full refresh is more than
  `EW_CATCHUP_AFTER_HOURS` old.
- The **morning refresh** (`run_morning`) is the first part without the sweeps
  and checks.
- Any single step can be run on its own from the Collection page
  (`POST /api/run/stage/<key>`), recorded the same way.
- The estate sweep, reconcile and the console sweeps need the Rapid7 console,
  which is normally on an internal network.

**One refresh at a time, from the first click** (`app/core/runguard.py`). A
start request claims the one refresh slot synchronously, before it returns,
and the job's thread releases it when it ends. A double click, two people, or
the schedule meeting a button press is refused at once (409), by name. The
`job_run` check stays as well, for a job started from a terminal.

**One heavy job at a time.** The pipeline, the estate sweep, reconcile and the
console sweeps share a file lock (`app/core/heavyjob.py`,
`vm/server.py:_heavy_job`): a sweep run during the NVD pull loses its console
read to timeouts, and two estate sweeps writing the database at once crawl.

**Runs a dead server left behind.** Jobs run inside the server process, so at
start-up the server closes any `job_run` row a previous process left
"running" (`app/main.py:_abandon_orphaned_runs`). Only the one server holding
the data folder's server lock does this (`app/core/instance.py`): a second copy
started beside a running one must leave its live runs alone. Command-line runs
(trigger "manual") are never touched.

**One worker, always.** SQLite has one writer, and the scheduler and the refresh
threads live inside the process. A second uvicorn worker would run a second
scheduler and race the first for the database.

## How a feed item reaches the board

`app/core/lanes.py`: every collected item is seen by every lane that applies,
and each lane has its own gate. Seven lanes (`vendor_advisory`, `watchlist`,
`kev_epss`, `ai_intel`, `malicious_package`, `situational`, `general_news`);
three may drop an item (`vendor_advisory`, `general_news`,
`malicious_package`), four never do. A dropped item stays readable in Intake
with its reason.

CISA's advisories come from CISA's CSAF repository on GitHub
(`psirt_rss.CisaCsafCollector`: IT and OT/ICS, the newest 40, every CVE each
names). The supplier watchlist matches items by supplier name and aliases
(`app/core/matching.py`); aliases that are ordinary English words are either
qualified (`QUALIFIED_ALIASES`) or, when no distinctive form exists, recorded
as accepted blind spots that the Supply chain page shows as their own state.

### The resolver

The resolver (`app/jobs/resolve.py`, `app/core/confidence.py`) gives every
(CVE, plane) one of five states, three of which are unknowns: "not detected" is
never reported as "safe" without positive evidence of coverage.
`config/declared_estate.json` lists kit the scanner inventory cannot see
(network gear and appliances without an agent) so its advisories still reach
the board.

- **Distribution builds.** A package a Linux distribution built (an RPM with
  its `el`/`amzn`/`fc` tag, or anything Ubuntu or Debian shipped) is judged
  only by that distribution's own advisory range for that exact package
  (`confidence.is_distro_build`): its version carries backported fixes, so
  upstream's fixed versions say nothing about it. An RPM epoch is compared only
  when the fix states one too (`versions.rpm_evr_compare`). An RPM build is
  judged by the fix for its own minor stream where one exists
  (`confidence._clearing_fixes`).
- **Third-party builds.** A distribution's fix never decides a third-party
  build of the same package (deb.sury.org's PHP, `eol.is_third_party_build`).
  Such a build is judged as the upstream release it packages
  (`confidence._as_upstream`), and cleared only on a branch the advisory
  assessed (`confidence._branch_assessed`).
- **Java.** Temurin and Azul installs are judged as the Java SE release they
  are, against Oracle's ranges (`matching.java_build_version`,
  `confidence._as_java_se`); other Java builds stay with the scanner.
- **Windows.** A release channel ("1607", "25H2") decides nothing on its own:
  Windows is fixed by cumulative update, which a channel cannot show, so the
  scanner's check settles those hosts. MSRC files SQL Server per servicing
  line (`msrc._sql_server_ranges`).
- **Vendors without fixed versions.** Where a vendor enumerates affected
  releases instead (Cisco's CSAF files, `psirt_rss._cisco_affected`), a listed
  release is affected, a newer unlisted one is not, and an older one stays
  unknown.
- **The scanner as tie-breaker.** Where no version comparison can decide a
  host, Rapid7's own report decides it (`scanner_reports.py`: per-host
  verdicts and sweeps, at most 72 hours old), labelled as Rapid7's. A host the
  comparison did decide keeps its verdict, so reconcile still compares two
  independent judgements, and the scanner's silence never makes anything "not
  affected".
- **Product naming.** An OS name never matches its applications
  (`matching._OS_KEY`), a product's companion ("... Copilot") is not the
  product (`matching.COMPANION_PRODUCTS`), phone-only CPE entries never clear a
  desktop install (`matching.MOBILE_TARGET_SW`), and CPE names are stored
  unescaped (`matching.split_cpe`).
- **Floors, not guesses.** Where the scanner counts more hosts than any source
  names, the count is shown as a floor ("53+", `count_is_a_floor`).
  End-of-life dates (from endoflife.date, `eol.runtime_release`) name
  undecided hosts on a dead release ("Present, unsupported release") without
  inventing a verdict.

The queue (`app/jobs/score.py`) takes the highest-scoring finding per product,
counting the product's other CVEs on its row. The score
(`resolve._finding_score`) weighs the verdict, exploited-list membership and how
recently it was added, ransomware use, EPSS, CVSS, how new the CVE is and host
count (log scale); the weights add up to 1.0. A CVE's description and date are
NVD's wherever the board holds NVD's record (`collect.prefer_nvd_text`).

Hosts are counted by short name throughout (`hostnames.short_host`: no DNS
suffix, no inventory " (address)" suffix, an IP address kept whole), so one
machine inventoried under two spellings counts once. Rapid7 keeps an asset per
agent, so a reinstalled agent leaves an old record behind; the refresh keeps one
record per machine (`vm/rapid7_assets.one_per_machine`), matching on short name
and hardware UUID, never on name alone.

**Accuracy check.** Every full refresh ends by comparing every KEV finding with
Rapid7's reports and walking PHP hosts one by one (`app/jobs/accuracy_check.py`);
the Collection page shows red, amber or green. `tests/test_known_answers.py`
rebuilds known-wrong cases as one estate and runs the real resolver over it.

## The AI features

`app/core/ask_ai.py`, `ask_tools.py`, `ask_chat.py`: OpenAI's Responses API
with `store: false`, over read-only tools that query the board (findings and
sweeps, a CVE's records and verdicts, collected items, tool coverage, installed
software by name or kind, the software register, the supplier watchlist,
patches, trends, the queue). Hostnames and repository names are sent as
`HOST-n` / `REPO-n` placeholders, IP addresses never; a hostname typed into a
note goes as its placeholder and an address as `[address]`. Conversations are
held in memory for the session only.

Software bundled inside other software is found from the file paths Rapid7
reports (`search_install_paths`). Paths can carry client, project and user
names, so the match runs on the board and the model gets only `HOST-n`, the
host type, labels from a fixed list (recycle bin, backup, package cache,
container layer) and version digits.

Other AI steps, each switchable and each sending only public text: package
names read out of security news (`EW_AI_PACKAGE_NEWS`), tracked-event alias
checks and "what changed" summaries (`EW_AI_TRACKED_EVENTS`; every point must
quote its article word for word), Patch Tuesday write-ups
(`EW_AI_PATCH_TUESDAY`) and the article check. A daily token budget
(`EW_AI_DAILY_TOKEN_BUDGET`) covers every feature.

## Tracked events

`/tracked`, `app/core/tracked_events.py`, `app/routes/tracked.py`. Follows one
flaw across every source. An event is a name and its anchors: CVE ids, names
the press uses, and products. The pipeline's last stage gathers, for every open
event: articles and advisories naming a CVE; KEV listings; EPSS crossing
10/50/90% or jumping 20 points; the NVD record; and the estate's exposure,
recorded each day it changes. Notes are the team's record, kept for good,
edited or hidden only by their author, with ticket references picked out to be
searched. Trending offers CVEs that 3+ sources, one of them the press, wrote
about in 48 hours.

## Escalation rules

`app/core/raising.py` and `app/routes/raising.py` supply response-team guidance to the queue, Patching and Patch Tuesday.
The matrix groups areas by severity level, with a list of recipients and/or "raise
a ticket", with an optional note. The whole matrix is one JSON document; every
save is a new version with who saved it and a summary of what changed, and an
old version can be restored. A save carrying an older `base_version` than the
newest is refused (409). Level: the first level whose rules match (on CISA
KEV, a CVSS threshold, a headline calling it a zero-day). Area: each host goes
to the first area whose hostname patterns match (`fnmatch`, case-blind), else
whose planes include the host's plane.

## Patch Tuesday

`/patch-tuesday`, `app/core/patch_tuesday.py`, `app/routes/patch_tuesday.py`.
One breakdown per Microsoft monthly release:

- reads Microsoft's CVRF document for each month: every CVE Microsoft assigned
  itself, counts of what the document carries for others, CVEs added after
  release day and non-trivial revisions; a month is re-read while Microsoft
  revises it;
- takes ZDI's monthly review from its feed and BleepingComputer's Patch
  Tuesday item from the board;
- counts the estate's hosts from Rapid7's Patch Tuesday sweep: per CVE, per
  product family and per raising-to area;
- records the day's open-host count per month: the day 0 / +7 / +14 / +30
  line, which cannot be rebuilt later;
- optionally asks the AI for a headline, up to five quoted points and "what to
  do first" (only from rule-ranked candidates), only when its inputs change.

## Endpoint and server patching

**NinjaOne** (`vm/ninja_patches.py`, `vm/ninja_cycles.py`): device patch state,
plus patch cycles worked out from install history (Patch Tuesday to Patch
Tuesday, OS updates only) and each device's policy schedule read from the
policy name, since the API has no read for policy patch settings. Devices to
look at: on a disabled or offline policy, no policy, a server on a workstation
policy, or no OS update in either cycle while recently seen.

**ManageEngine** Patch Manager Plus Cloud (`vm/manage_engine.py`,
`app/core/server_patch.py`), read-only OAuth: fleet summary, scanned machines,
the agent roster, deployment tasks and every machine's missing patches through
the bulk report endpoint. **Complete or nothing:** every list is checked
against the total the API reports, and a pull with under 80% of the last one's
machines is refused, so a half-read estate is never stored as current. CVEs are
looked up through the API (which patch fixes them) and matched against the
cached pull. Display only: nothing here changes verdicts, counts or the queue.

**CrowdStrike** (`vm/crowdstrike.py`): sensor coverage (host, platform, sensor
version, last seen, reduced functionality mode), unmanaged machines from the
Assets API, and Falcon Intelligence titles and links (never report text).
Read scopes only.

## Security

- **Read-only** against every vendor API; the Checkmarx client refuses any
  GraphQL operation that is not a query.
- **No authentication in the app.** It expects to sit behind an authenticating
  proxy (for example Cloudflare Tunnel + Cloudflare Access with SSO).
- **Who did what** (`app/core/identity.py`): every triage decision records the
  person who made it, decided by the server, never taken from the request body.
  On a laptop that is the OS account (or `EW_OPERATOR`). On a server
  (`EW_ACCESS_IDENTITY=true`) it is the person Cloudflare Access signed in,
  from Access's signed token only (verified against the team's keys, audience
  and issuer pinned): `firstname.lastname@example.com` becomes "Firstname
  Lastname". A request without a verified token is refused (401), only
  `/healthz` is answered without one, and the server will not start without
  `EW_ACCESS_TEAM_DOMAIN` and `EW_ACCESS_AUD`.
- **Admin-only transfer.** History export, import and the VM backup download
  are limited to `EW_TRANSFER_ADMINS` on a server (empty = nobody).
- **Host check** (`allowed_hosts()` in `app/main.py`): a request addressed to a
  name the dashboard does not answer on gets 400, which stops DNS rebinding.
- **CSRF:** every write needs `X-Requested-With: fetch`, and so do the GETs
  that reach the Rapid7 console. The shared `api()` helper sends it.
- Request bodies are capped (`app/core/bodylimit.py`), and typed text is
  bounded.
- **Rapid7 console TLS.** By default the console is verified against the
  system trust store like any HTTPS site. A console with a self-signed
  certificate is pinned by pointing `EW_RAPID7_CONSOLE_CA` at its PEM
  (optionally cross-checked against `EW_RAPID7_CONSOLE_SHA256`); both halves
  honour the same pin. Verification is never turned off.
- Errors shown on a page name the kind of failure, not the library's text
  (which can carry internal addresses); the detail goes to the log.
- Feed and advisory links are kept only if they are http(s), and advisory links
  only on known advisory hosts, checked by parsing the URL.
- CSV exports prefix cells Excel would run as a formula.
- API answers carry `Cache-Control: no-store`. No access log (it records query
  strings, which name hosts).
- **What can reach the internet from the AI.** The chat, tracked events and
  Patch Tuesday write-ups have no web access: the model sees only what the
  board's tools return. The article check's research step is the exception: it
  may fetch the article's own page and links in the article or in CVE records,
  and OpenAI's web search only with `EW_ARTICLE_WEB_SEARCH=true` (off by
  default). Both reads go through one fetcher (`app/core/article_fetch.py`),
  which refuses private, internal and cloud-metadata addresses.
- Log lines cannot be forged: `vm/logsafe.py` escapes CR, LF, NEL, U+2028/2029
  and ESC in any logged value, for every logger in the process.
- Content-Security-Policy enforced with per-response script nonces; no inline
  handlers anywhere. API docs (`/docs`, `/openapi.json`) are off unless
  `EW_API_DOCS=true`.
- Secrets: never in code or the repo. `vm/secrets_store.py` reads a mounted
  secret file, then `SECRET__<SERVICE>__<KEY>` from the environment, then the
  OS keychain (keychain entries are namespaced `exposure-dashboard/<service>`).
- Container: `apt-get upgrade` on every build, non-root user, every Linux
  capability dropped, `no-new-privileges`, rotated logs, dependencies installed
  from a hashed lock file.

## Page structure

`main.NAV` groups pages by what someone comes to do, not by source:

- **Posture** (`/`): status cards (exposure, patching, coverage,
  known-exploited, end of life), each a link to the page that owns it; the top
  of the action queue; this month's Patch Tuesday; trends (each tile opens the
  rows behind its line); an optional AI summary and PDF export.
- **Act:** Queue (the ranked action queue, then the tracked threats), Tracked
  events, Patching (endpoints and servers), Exposure, Coverage.
- **Intel:** Intel, Supply chain, AI threats, Patch Tuesday, Article check, AI
  chat.
- **Evidence & admin:** Collection (is the board current, full refresh, moving
  the history), Intake (every item and why it landed where it did), Sweeps,
  Software.

Older paths (`/wall`, `/analyst`, `/vm`, `/vm/overview`, `/vm/reports`) answer
308 to their new homes, keeping the query.
