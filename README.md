# VM Dashboard — vulnerability & patch management, in one pane

A local-first security dashboard that aggregates **four tools a security team
actually juggles** — NinjaOne (endpoint patching), ManageEngine Patch Manager
Plus (server patching), Rapid7 InsightVM (vulnerability exposure), and
Freshservice (asset lifecycle) — into a single triage-focused UI.

Built as a real operational tool for a security team; published here with all
data replaced by a generated demo estate ("Acme Group").

![Python](https://img.shields.io/badge/python-3.10+-blue) ![Flask](https://img.shields.io/badge/flask-3.x-lightgrey) ![Frontend](https://img.shields.io/badge/frontend-vanilla%20JS%2C%20no%20build%20step-green)

## Screenshots

**Overview & reporting** — the cross-source "what needs attention today", and period-over-period trend reports with an auto-generated executive summary.

| Overview | Reports |
|---|---|
| ![Overview — cross-source what-needs-attention-today](docs/screenshots/overview.png) | ![Reports — trends and auto-generated executive summary](docs/screenshots/reports.png) |

**Exposure & coverage** — per-asset Rapid7 risk, and the two-lane coverage cross-check (endpoints → NinjaOne, servers → ManageEngine) that surfaces anything Rapid7 can see but no tool is patching.

| Exposure | Agent coverage |
|---|---|
| ![Exposure — per-asset Rapid7 risk, region and criticality](docs/screenshots/exposure.png) | ![Agent coverage — two-lane gap detection across NinjaOne and ManageEngine](docs/screenshots/coverage.png) |

**Cleanup & release tracking** — long-open findings grouped for a decision, and findings tracked against each month's Patch Tuesday wave.

| Aged vulnerabilities | Patch Tuesday |
|---|---|
| ![Aged vulnerabilities — long-open findings grouped by product with a top-5 oldest chart](docs/screenshots/aged.png) | ![Patch Tuesday — findings sliced by monthly release cycle](docs/screenshots/patch-tuesday.png) |

**Deployment-cycle awareness** — ManageEngine's auto-deploy schedules as a first-class view, so you can check whether a vulnerable app is already queued to patch before raising a ticket.

![Patch cycles — ManageEngine auto-deploy schedules by platform and day](docs/screenshots/cycles.png)

## Quick start (demo mode — no credentials needed)

```
pip install -r requirements.txt
python seed_demo_data.py     # generates a realistic fake estate into cache/
python app.py                # -> http://127.0.0.1:8000
```

Every view renders from the seeded cache: overview KPIs, per-asset patch
triage with true "days outstanding" aging, per-update rollups, ManageEngine
deployment cycles, Rapid7 exposure, cross-tool agent-coverage gap detection,
30 days of trend history, and exportable reports (CSV / PDF).

## What it does

- **Per-asset patch triage** — one row per problem per machine (missed /
  failed / pending-reboot), with first-seen tracking so a chronically failing
  update reads *"failing 23 days"* even when the tool resets its own timestamps
  on every retry.
- **Per-update rollup** — the axis flip: group by KB/bulletin to see "this
  update is missing on 41 machines", with an escalation rule (failing ≥ 1 week
  → flagged to raise), clipboard/CSV hand-off lists, and annotations that
  suppress already-raised items.
- **Two-lane coverage check** — endpoints should be in the endpoint tool,
  servers in the server tool; anything Rapid7 can see that *neither* tool
  patches is surfaced as a real gap (asset-lifecycle states from Freshservice
  keep retired machines out of the gap list).
- **Deployment-cycle awareness** — ManageEngine's auto-deploy schedules are
  first-class: check whether a vulnerable app on a specific server is already
  queued in a patch cycle before raising a ticket.
- **Trends** — daily snapshots per source; sparklines and report charts show
  whether the estate is getting better or worse.
- **Aged-vulnerability cleanup** — a fleet-wide on-prem console sweep grouped
  by vulnerability, so "what's been open 2+ years and needs a decision"
  (patch, risk-accept, decommission) is one worklist instead of a per-asset hunt.
- **Patch Tuesday tracking** — the same sweep sliced by release cycle instead
  of age: which findings actually showed up as part of this month's wave vs.
  something older only just detected on a device.

## Architecture

```
dashboard.html      single-file frontend: vanilla JS + CSS custom properties,
                    light/dark themes, no build step, no CDN dependencies
app.py              Flask backend — serves the page + JSON APIs from a local cache
cache.py            atomic file-based JSON cache (the only state store)
trends.py           first-seen tracking + daily history snapshots
ninja_patches.py    NinjaOne reader        (read-only OAuth)
manage_engine.py    ManageEngine reader    (read-only OAuth; bulk endpoints only —
                    per-device sweeps are rate-limited by the vendor, so the
                    reader is deliberately bulk + lazy on-demand)
rapid7_assets.py    Rapid7 cloud reader    (multi-region, read-only API key)
rapid7_console.py   Rapid7 on-prem console reader (certificate-pinned TLS; per-asset
                    detail plus the fleet-wide aged-vulnerability / Patch Tuesday sweeps)
freshservice.py     Freshservice asset-state reader
refresh_cache.py    scheduled refresh entrypoint (Task Scheduler / cron)
seed_demo_data.py   demo-mode estate generator (what you're looking at)
```

Design decisions worth noting:

- **Cache-first**: the UI never calls a vendor API on navigation. Refreshes are
  scheduled (or explicit) and rate-limited per source; an empty/throttled pull
  keeps the previous cache instead of clobbering it.
- **Honest data**: offline machines show *offline*, never a stale uptime; data
  the API can't provide is labelled as such in the UI rather than guessed.
- **Deterministic security logic**: escalation rules, coverage lanes and aging
  are explicit code, so every flagged item is explainable to the team being
  asked to act on it.

## Security posture

- **Read-only** API scopes everywhere; the dashboard cannot change anything in
  any source system.
- **No secrets in code or config** — credentials live in the OS credential
  store (Windows Credential Manager / macOS Keychain via `python-keyring`);
  `me_test.py` / `ninja_test.py` mint short-lived tokens from it at runtime.
- Self-signed internal endpoints use **certificate pinning** (trust-on-first-use
  SHA-256 fingerprint), not disabled TLS verification.
- Binds to `127.0.0.1` only; the cache directory (which would hold real asset
  data in production) is git-ignored.

## Tests

```
pip install -r requirements-dev.txt
pytest
```

Unit tests cover the logic that's easy to get subtly wrong: first-seen/aging
tracking (a chronically-failing update must not look "fresh" just because the
tool retried it), the Patch Tuesday + rollout-grace date math behind the
"raise" escalation, and the patch-vs-manual-fix classification heuristic.

## Connecting real sources (optional)

Each reader documents the credentials it expects in the OS keyring. Store the
relevant API keys/OAuth secrets, then run `python refresh_cache.py` — sources
without credentials are skipped independently. Demo data and real data use the
same cache format.
