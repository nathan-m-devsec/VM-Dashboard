"""
VM Dashboard - local backend
============================

A tiny web server that runs ONLY on your laptop.

It does two things:
  1. Serves the dashboard page (dashboard.html) at  http://127.0.0.1:8000
  2. Provides the data the page asks for          at  http://127.0.0.1:8000/api/patches

All four sources are LIVE (NinjaOne, ManageEngine, Rapid7, Freshservice) via their
reader modules (ninja_patches.py, manage_engine.py, rapid7_assets.py, freshservice.py),
served from the local cache. The fetch_* functions below are SAMPLE data only — a
first-run fallback so the page renders before any refresh has happened.

To run:   python3 app.py        (use 'python' instead of 'python3' on Windows)
To stop:  press Ctrl + C in the terminal
"""

from flask import Flask, jsonify, send_from_directory, request
import os
import json
import datetime
import cache
import trends
from rapid7_assets import fetch_assets
from ninja_patches import fetch_ninja_inventory

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
HOST = "127.0.0.1"   # localhost only - your machine can reach it, nobody else.
PORT = 8000          # change this if 8000 is already in use (e.g. 8050)

# Freshness: flag cached data as "stale" once it's older than this.
CACHE_TTL_HOURS = 6
# Rate-limit guard: refuse a manual refresh if the last one was more recent
# than this, so the Refresh button can't hammer the API.
MIN_REFRESH_MINUTES = 30
# Server-side TTL for lazy on-demand lookups (one device/patch/vuln drill-down),
# so reopening the same item moments later is instant instead of re-hitting the
# vendor API or on-prem console.
LAZY_TTL_SECONDS = 30 * 60

app = Flask(__name__)
HERE = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# DATA SOURCES
# ---------------------------------------------------------------------------
# Each function below returns a list of patch records in ONE shared shape (schema),
# no matter which system they came from. The fields are:
#
#   asset      - the machine name
#   os         - operating system
#   dept       - department / group
#   patch      - the patch or KB number
#   cve        - the related CVE id
#   sev        - "critical" | "high" | "medium" | "low"
#   status     - "reboot"  (patch applied, waiting for restart)
#              | "missed"  (never deployed, no attempt recorded)
#              | "failed"  (deployment attempted but errored)
#   age        - days the item has been outstanding in that status
#   error      - error text (only for failed installs; otherwise None)
#   source     - "rapid7" | "ninjaone" | "manageengine"
#   last_seen  - days since the device last checked in (DATA FRESHNESS).
#                In real data this would be a timestamp; here it is days-ago to
#                keep things simple. If this number is large, the patch status
#                for this machine may be STALE and should NOT be trusted - the
#                dashboard flags it rather than pretending the machine is fine.
#                (All records for the same machine share the same last_seen.)
#
# One machine can have SEVERAL records (several vulnerabilities, in different
# states). The dashboard groups them by asset for the asset view.
#
# These return SAMPLE data — used only as a first-run fallback before any real
# refresh has populated the cache. The live integrations are the reader modules.
# ---------------------------------------------------------------------------

def fetch_ninjaone():
    """SAMPLE fallback only — real NinjaOne data comes from ninja_patches.py."""
    return [
        # laptop-343: four vulns across three states, seen recently (trustworthy).
        {"asset": "laptop-343", "os": "Win 11 23H2", "dept": "Engineering",
         "patch": "KB5034441", "cve": "CVE-2024-1709", "sev": "critical",
         "status": "reboot", "age": 2, "error": None, "source": "ninjaone", "last_seen": 1},
        {"asset": "laptop-343", "os": "Win 11 23H2", "dept": "Engineering",
         "patch": "KB5034843", "cve": "CVE-2024-21893", "sev": "high",
         "status": "reboot", "age": 2, "error": None, "source": "ninjaone", "last_seen": 1},
        {"asset": "laptop-343", "os": "Win 11 23H2", "dept": "Engineering",
         "patch": "KB5036206", "cve": "CVE-2024-23897", "sev": "high",
         "status": "missed", "age": 9, "error": None, "source": "ninjaone", "last_seen": 1},
        {"asset": "laptop-343", "os": "Win 11 23H2", "dept": "Engineering",
         "patch": "KB5035845", "cve": "CVE-2024-0204", "sev": "high",
         "status": "failed", "age": 4,
         "error": "0x800f0831 - CBS_E_FILE_TYPE_NOT_SUPPORTED", "source": "ninjaone", "last_seen": 1},

        {"asset": "ws-finance-14", "os": "Win 11 22H2", "dept": "Finance",
         "patch": "KB5034441", "cve": "CVE-2024-1709", "sev": "critical",
         "status": "reboot", "age": 3, "error": None, "source": "ninjaone", "last_seen": 0},
        {"asset": "ws-dev-04", "os": "Win 11 23H2", "dept": "Engineering",
         "patch": "KB5034843", "cve": "CVE-2023-22527", "sev": "high",
         "status": "reboot", "age": 1, "error": None, "source": "ninjaone", "last_seen": 2},
        # ws-hr-08: staged 16 days ago and still not rebooted -> OVERDUE reboot.
        # We have seen it recently (last_seen 4), so this is a real reboot gap,
        # not a visibility problem - someone just needs to restart it.
        {"asset": "ws-hr-08", "os": "Win 10 21H2", "dept": "HR",
         "patch": "KB5033372", "cve": "CVE-2024-1403", "sev": "medium",
         "status": "reboot", "age": 16, "error": None, "source": "ninjaone", "last_seen": 4},

        {"asset": "ws-finance-31", "os": "Win 10 21H2", "dept": "Finance",
         "patch": "KB5034441", "cve": "CVE-2024-1709", "sev": "critical",
         "status": "missed", "age": 18, "error": None, "source": "ninjaone", "last_seen": 1},
        # laptop-exec-02: two missing CRITICAL patches AND not seen for 12 days.
        # This is the dangerous case - the data is stale, so "two missing" might
        # be the least of it. The dashboard flags the staleness.
        {"asset": "laptop-exec-02", "os": "Win 11 22H2", "dept": "Executive",
         "patch": "KB5034768", "cve": "CVE-2024-21762", "sev": "critical",
         "status": "missed", "age": 21, "error": None, "source": "ninjaone", "last_seen": 12},
        {"asset": "laptop-exec-02", "os": "Win 11 22H2", "dept": "Executive",
         "patch": "KB5034441", "cve": "CVE-2024-1709", "sev": "critical",
         "status": "missed", "age": 21, "error": None, "source": "ninjaone", "last_seen": 12},

        {"asset": "ws-finance-09", "os": "Win 10 21H2", "dept": "Finance",
         "patch": "KB5034441", "cve": "CVE-2024-1709", "sev": "critical",
         "status": "failed", "age": 6,
         "error": "0x80070652 - install already in progress", "source": "ninjaone", "last_seen": 3},
        {"asset": "ws-sales-08", "os": "Win 10 22H2", "dept": "Sales",
         "patch": "KB5034843", "cve": "CVE-2024-21893", "sev": "high",
         "status": "failed", "age": 3,
         "error": "0x80242016 - installer paused", "source": "ninjaone", "last_seen": 2},
    ]


def fetch_manageengine():
    """SAMPLE fallback only — real ManageEngine (Patch Manager Plus) data comes from
    manage_engine.py (PatchManagerPlusCloud.*.READ scopes, bulk endpoints)."""
    return [
        {"asset": "srv-dc-02", "os": "Win Server 2019", "dept": "Infra",
         "patch": "KB5034768", "cve": "CVE-2024-21762", "sev": "critical",
         "status": "reboot", "age": 2, "error": None, "source": "manageengine", "last_seen": 0},
        {"asset": "srv-dc-02", "os": "Win Server 2019", "dept": "Infra",
         "patch": "KB5035845", "cve": "CVE-2024-0204", "sev": "high",
         "status": "reboot", "age": 2, "error": None, "source": "manageengine", "last_seen": 0},

        {"asset": "app-srv-07", "os": "Win Server 2022", "dept": "Infra",
         "patch": "KB5036206", "cve": "CVE-2024-23897", "sev": "high",
         "status": "reboot", "age": 7, "error": None, "source": "manageengine", "last_seen": 1},
        # file-srv-04: missing patch 30 days, and we have not heard from it in 35.
        # We genuinely cannot trust anything about this box - flagged stale.
        {"asset": "file-srv-04", "os": "Win Server 2016", "dept": "Infra",
         "patch": "KB5034843", "cve": "CVE-2023-40044", "sev": "medium",
         "status": "missed", "age": 30, "error": None, "source": "manageengine", "last_seen": 35},

        {"asset": "ws-hr-11", "os": "Win 10 21H2", "dept": "HR",
         "patch": "KB5034768", "cve": "CVE-2024-21762", "sev": "critical",
         "status": "failed", "age": 8,
         "error": "Insufficient disk space (< 2 GB free)", "source": "manageengine", "last_seen": 5},
        {"asset": "app-srv-12", "os": "Win Server 2022", "dept": "Infra",
         "patch": "KB5035845", "cve": "CVE-2024-0204", "sev": "high",
         "status": "failed", "age": 4,
         "error": "0x800f0831 - CBS_E_FILE_TYPE_NOT_SUPPORTED", "source": "manageengine", "last_seen": 2},
    ]


def fetch_rapid7():
    """
    FAKE for now. Later (optional): use InsightVM read-only data to confirm a CVE
    is genuinely exposed on an asset. Authenticate with the X-Api-Key header using
    a read-only user key read from the environment.
    """
    return [
        {"asset": "vpn-gw-01", "os": "Pulse Secure", "dept": "Infra",
         "patch": "vendor-fix-9.1R16", "cve": "CVE-2023-46805", "sev": "critical",
         "status": "missed", "age": 12, "error": None, "source": "rapid7", "last_seen": 8},
    ]


def get_all_patches():
    """Combine every source into one list in the shared shape."""
    patches = []
    patches.extend(fetch_ninjaone())
    patches.extend(fetch_manageengine())
    patches.extend(fetch_rapid7())
    return patches


# ---------------------------------------------------------------------------
# ROUTES (the addresses the browser can ask for)
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    """Serve the dashboard page."""
    return send_from_directory(HERE, "dashboard.html")


@app.route("/vendor/<path:filename>")
def vendor(filename):
    """Serve the locally-bundled JS libraries (jsPDF) - no external CDN at runtime."""
    return send_from_directory(os.path.join(HERE, "vendor"), filename)


@app.route("/api/patches")
def api_patches():
    """Per-asset patch state from cache: NinjaOne (IT Ops endpoints) merged with
    ManageEngine (ServerOps DC estate, per-asset records from the dcapi fleet feed).
    Every row carries its own `source`; the page scopes views with it. Sample data
    only until the FIRST real source has been refreshed."""
    nj_at, ninja = cache.load("ninja_patches")
    me_at, me = cache.load("manageengine_patches")
    combined = (ninja or []) + (me or [])
    if combined:
        fetched_at = max([t for t in (nj_at, me_at) if t], default=None)
        return jsonify({"source": "cache", "fetched_at": fetched_at,
                        "ninja_at": nj_at, "manageengine_at": me_at, "patches": combined})
    return jsonify({"source": "sample", "fetched_at": None, "patches": get_all_patches()})


@app.route("/api/me-updates")
def api_me_updates():
    """ManageEngine (ServerOps) per-patch outstanding rollup + KPI summary, from cache.
    Fleet-wide counts (missing/failed per patch), not per-asset rows. Empty until the
    first ManageEngine refresh has run."""
    fetched_at, rollup = cache.load("manageengine_updates")
    age = cache.age_seconds(fetched_at)
    stale = (age is None) or (age > CACHE_TTL_HOURS * 3600)
    return jsonify({"fetched_at": fetched_at, "stale": stale, "updates": rollup or []})


@app.route("/api/me-cycles")
def api_me_cycles():
    """ManageEngine (ServerOps) deployment cycles (Automate Patch Deployment tasks), from
    cache — cycle name, platform, day, target count. Empty until the first refresh."""
    fetched_at, cycles = cache.load("manageengine_cycles")
    return jsonify({"fetched_at": fetched_at, "cycles": cycles or []})


@app.route("/api/me-approval")
def api_me_approval():
    """ManageEngine fleet health summary: total missing, critical count, and whether
    everything missing is approved to deploy (the 'approval gate' fact)."""
    fetched_at, ap = cache.load("manageengine_approval")
    return jsonify({"fetched_at": fetched_at, "approval": ap or {}})


@app.route("/api/me-device-fleet")
def api_me_device_fleet():
    """One device's missing patches straight from the cached fleet state (instant, no
    API call) — includes severity + approval. Cycle membership is separate
    (/api/me-device-report), since the fleet feed doesn't carry the cycle name."""
    rid = (request.args.get("resource_id") or "").strip()
    _, fleet = cache.load("manageengine_fleet")
    st = (fleet or {}).get(rid)
    return jsonify(st or {"missing": [], "counts": {}})


@app.route("/api/me-patch-devices")
def api_me_patch_devices():
    """Live, on-demand: ONE patch's affected devices (which are missing it, and the
    cycle that deploys each). At most a few paginated GETs — never a fleet loop.
    Result is TTL-cached server-side so reopening it moments later is instant."""
    pid = (request.args.get("patchid") or "").strip()
    if not pid:
        return jsonify({"error": "patchid required"}), 400
    cached = cache.ttl_load("me_patch_devices:" + pid, LAZY_TTL_SECONDS)
    if cached is not None:
        return jsonify(cached)
    try:
        import manage_engine
        res = manage_engine.fetch_patch_devices(pid)
        cache.ttl_save("me_patch_devices:" + pid, res)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/me-device-report")
def api_me_device_report():
    """Live, on-demand: ONE ManageEngine device's patch report — its missing patches
    and, from deployment history, which patch cycles actually deploy to it. At most
    two read-only GETs per lookup (never a fleet sweep — that trips ME's rate limit).
    TTL-cached server-side so repeat opens are instant (the browser also caches)."""
    host = (request.args.get("host") or "").strip()
    rid = (request.args.get("resource_id") or "").strip() or None
    if not host and not rid:
        return jsonify({"error": "host or resource_id required"}), 400
    ck = "me_device_report:" + (rid or host.lower())
    cached = cache.ttl_load(ck, LAZY_TTL_SECONDS)
    if cached is not None:
        return jsonify(cached)
    try:
        import manage_engine
        res = manage_engine.fetch_device_report(host_name=host or None, resource_id=rid)
        cache.ttl_save(ck, res)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/freshservice")
def api_freshservice():
    """IT Ops asset inventory from Freshservice (hostname + Asset State), from cache."""
    fetched_at, data = cache.load("freshservice_assets")
    age = cache.age_seconds(fetched_at)
    stale = (age is None) or (age > CACHE_TTL_HOURS * 3600)
    return jsonify({"fetched_at": fetched_at, "stale": stale, "assets": data or []})


@app.route("/api/ninja-devices")
def api_ninja_devices():
    """Ninja device identities (hostname/MAC) for the cross-tool coverage join.
    Empty list until the first Ninja refresh has run."""
    fetched_at, devices = cache.load("ninja_devices")
    return jsonify({"fetched_at": fetched_at, "devices": devices or []})


@app.route("/api/me-devices")
def api_me_devices():
    """ManageEngine (ServerOps) managed-device inventory, from cache. Empty list until
    the first ManageEngine refresh has run."""
    fetched_at, devices = cache.load("manageengine_devices")
    age = cache.age_seconds(fetched_at)
    stale = (age is None) or (age > CACHE_TTL_HOURS * 3600)
    return jsonify({"fetched_at": fetched_at, "stale": stale, "devices": devices or []})


def _r7_cache_key(instance):
    """EU keeps the original key for back-compat; other instances are suffixed."""
    return "rapid7_assets" if instance == "eu" else f"rapid7_assets_{instance}"


@app.route("/api/rapid7-assets")
def api_rapid7_assets():
    """Serve Rapid7 asset data straight from the local cache (no API call). Merges
    every instance (EU + US) into one tagged list; freshness is the oldest of them."""
    from rapid7_assets import INSTANCES
    assets, oldest = [], None
    for inst in INSTANCES:
        fetched_at, data = cache.load(_r7_cache_key(inst))
        if data:
            assets.extend(data)
        if fetched_at and (oldest is None or fetched_at < oldest):
            oldest = fetched_at
    age = cache.age_seconds(oldest)
    stale = (age is None) or (age > CACHE_TTL_HOURS * 3600)
    return jsonify({"fetched_at": oldest, "stale": stale, "assets": assets})


@app.route("/api/asset-vulns")
def api_asset_vulns():
    """Live, on-demand: one asset's vulnerabilities + fixes for the triage modal.
    Read-only; the key stays server-side in the keychain."""
    instance = (request.args.get("instance") or "eu")
    host = request.args.get("host") or None
    ip = request.args.get("ip") or None
    # Prefer the matching on-prem v3 console (full CVE list + remediation text) — the EU
    # console for "eu" assets, the US console for "us". Fall back to the cloud v4 path if
    # that console isn't set up or doesn't find the asset.
    try:
        import rapid7_console
        if rapid7_console.available(instance):
            res = rapid7_console.fetch_asset_vulnerabilities(host_name=host, ip=ip, instance=instance)
            if res.get("vulns"):
                return jsonify(res)
    except Exception:
        pass                                              # any console issue -> cloud fallback
    try:
        from rapid7_assets import fetch_asset_vulnerabilities
        result = fetch_asset_vulnerabilities(
            asset_id=request.args.get("id") or None,
            host_name=host, ip=ip, instance=instance,
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/aged-vulns")
def api_aged_vulns():
    """Aged-vulnerability cleanup data from the cached EU console sweep — served
    INSTANTLY from cache, never triggers the (slow, VPN-gated) sweep. Empty until
    the analyst runs the manual 'Sweep EU console' refresh at least once."""
    fetched_at, data = cache.load("rapid7_aged_eu")
    data = data or {}
    return jsonify({"fetched_at": fetched_at, "vulns": data.get("vulns", []),
                    "scanned_assets": data.get("scanned_assets"),
                    "aged_vuln_count": data.get("aged_vuln_count"), "instance": "eu"})


@app.route("/api/patch-tuesday")
def api_patch_tuesday():
    """Patch Tuesday tracking data from the cached EU console sweep — served
    INSTANTLY from cache, never triggers the (slow, VPN-gated) sweep. Empty until
    the analyst runs the manual 'Sweep EU console (Patch Tuesday)' refresh at least once."""
    fetched_at, data = cache.load("rapid7_pt_eu")
    data = data or {}
    return jsonify({"fetched_at": fetched_at, "vulns": data.get("vulns", []),
                    "scanned_assets": data.get("scanned_assets"),
                    "window_start": data.get("window_start"),
                    "pt_dates": data.get("pt_dates", []), "instance": "eu"})


@app.route("/api/aged-vuln-paths")
def api_aged_vuln_paths():
    """On-demand install-path lookup for ONE aged vuln — a live, VPN-gated console
    call (parses each finding's 'proof'), TTL-cached per vid so repeat opens are
    instant. Devices come from the cached sweep, so this only fires when the
    analyst asks for a specific vuln — never fleet-wide. 'Where possible':
    config/OS/protocol vulns expose no path and come back empty."""
    vid = (request.args.get("vid") or "").strip()
    if not vid:
        return jsonify({"error": "vid required"}), 400
    cached = cache.ttl_load("aged_paths:" + vid, LAZY_TTL_SECONDS)
    if cached is not None:
        return jsonify(cached)
    _, data = cache.load("rapid7_aged_eu")
    vuln = next((v for v in (data or {}).get("vulns", []) if v.get("vid") == vid), None)
    if not vuln:
        return jsonify({"error": "unknown vid — run an EU console sweep first"}), 404
    hosts = [d.get("host") for d in vuln.get("devices", []) if d.get("host")]
    try:
        import rapid7_console
        if not rapid7_console.available("eu"):
            return jsonify({"paths": {}, "note": "EU console creds not set / not reachable — connect to the EU VPN."})
        res = rapid7_console.fetch_finding_paths(vid, hosts, instance="eu")
        if "checked" in res:                 # only cache a real console response, never a timeout/error
            cache.ttl_save("aged_paths:" + vid, res)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": str(e)}), 502


def _too_soon(cache_key):
    """Returns minutes-to-wait if a refresh for this source was too recent, else None."""
    fetched_at, _ = cache.load(cache_key)
    age = cache.age_seconds(fetched_at)
    if age is not None and age < MIN_REFRESH_MINUTES * 60:
        return int((MIN_REFRESH_MINUTES * 60 - age) // 60) + 1
    return None


def _refresh_rapid7():
    """Refresh every Rapid7 instance independently. An instance without a key yet
    (e.g. US before it's set up) is skipped, not fatal — the others still update."""
    from rapid7_assets import INSTANCES, apply_region_correction
    _, ninja_devices = cache.load("ninja_devices")   # NinjaOne = authority for region
    combined, by_instance = [], {}
    for inst in INSTANCES:
        try:
            assets = fetch_assets(instance=inst)
        except Exception as e:
            by_instance[inst] = f"skipped ({e})"
            continue
        apply_region_correction(assets, ninja_devices)   # fix mis-agented region tags via Ninja
        cache.save(_r7_cache_key(inst), assets)
        combined.extend(assets)
        by_instance[inst] = len(assets)
    trends.on_rapid7(combined)                       # combined exposure trend across instances
    return {"source": "rapid7", "count": len(combined), "by_instance": by_instance}


def _refresh_freshservice():
    import freshservice
    assets = freshservice.fetch_assets()
    new_at = cache.save("freshservice_assets", assets)
    return {"source": "freshservice", "count": len(assets), "fetched_at": new_at}


def _refresh_ninja():
    patches, devices = fetch_ninja_inventory()
    trends.on_ninja(patches)
    cache.save("ninja_patches", patches)
    new_at = cache.save("ninja_devices", devices)
    return {"source": "ninja", "count": len(patches), "devices": len(devices), "fetched_at": new_at}


def _refresh_aged_vulns():
    """The EU on-prem console aged-findings SWEEP (~72s for a large estate). MANUAL /
    opt-in ONLY — VPN-gated, never in the auto refresh loop, never on page load. The
    dashboard triggers it via an explicit 'Sweep EU console' button. Read-only."""
    import rapid7_console
    if not rapid7_console.available("eu"):
        raise RuntimeError("EU console credentials not set up (keyring service 'rapid7_console_eu').")
    res = rapid7_console.fetch_aged_findings(instance="eu", min_age_days=90, meta_cap=6000)
    if not res.get("vulns"):
        raise RuntimeError("Console sweep returned nothing — off-VPN, or no aged findings. Kept previous cache.")
    new_at = cache.save("rapid7_aged_eu", res)
    return {"source": "aged", "vulns": len(res["vulns"]), "scanned": res.get("scanned_assets"),
            "elapsed_s": res.get("elapsed_s"), "fetched_at": new_at}


def _refresh_pt_findings():
    """The EU on-prem console Patch Tuesday-window SWEEP (~72s for a large estate). MANUAL /
    opt-in ONLY — VPN-gated, never in the auto refresh loop, never on page load. The
    dashboard triggers it via an explicit 'Sweep EU console' button. Read-only."""
    import rapid7_console
    if not rapid7_console.available("eu"):
        raise RuntimeError("EU console credentials not set up (keyring service 'rapid7_console_eu').")
    res = rapid7_console.fetch_recent_findings(instance="eu", months=6, meta_cap=6000)
    if not res.get("vulns"):
        raise RuntimeError("Console sweep returned nothing — off-VPN, or no recent findings. Kept previous cache.")
    new_at = cache.save("rapid7_pt_eu", res)
    return {"source": "pt", "vulns": len(res["vulns"]), "scanned": res.get("scanned_assets"),
            "elapsed_s": res.get("elapsed_s"), "fetched_at": new_at}


def _refresh_manageengine():
    """ManageEngine (Patch Manager Plus) via the BULK endpoints only — a handful of
    calls, rate-safe. Produces a per-patch outstanding rollup + device inventory.
    (A per-device sweep would trip Zoho's IAM rate limit, so it's deliberately not
    done here — per-machine detail, if ever added, must be lazy/on-demand.)"""
    import manage_engine
    rollup, devices, cycles, extra = manage_engine.fetch_manageengine()
    # A throttled/failed bulk pull comes back empty — an empty list almost never
    # reflects reality (there are always outstanding patches / managed devices), so
    # DON'T clobber good cached data with it. Only persist non-empty results.
    saved = {}
    if rollup:
        trends.on_manageengine(rollup, extra.get("records"))
        saved["updates"] = cache.save("manageengine_updates", rollup)
    if cycles:
        saved["cycles"] = cache.save("manageengine_cycles", cycles)
    if devices:
        saved["devices"] = cache.save("manageengine_devices", devices)
    if extra.get("records"):
        saved["patches"] = cache.save("manageengine_patches", extra["records"])
    if extra.get("fleet"):
        cache.save("manageengine_fleet", extra["fleet"])
        cache.save("manageengine_approval", extra["approval"])
    if not saved:
        raise RuntimeError("ManageEngine returned no data (likely rate-limited) — kept the previous cache")
    return {"source": "manageengine", "updates": len(rollup), "devices": len(devices),
            "cycles": len(cycles), "patch_records": len(extra.get("records") or []),
            "critical": extra.get("approval", {}).get("critical_total"),
            "fetched_at": max(saved.values())}


@app.route("/api/history")
def api_history():
    """Daily snapshots of headline counts, for trend lines."""
    _, hist = cache.load("history")
    return jsonify({"history": hist or []})


@app.route("/api/backup")
def api_backup():
    """Download the irreplaceable accumulated state as one JSON file: annotations,
    per-source first-seen tracking, and the daily history. These are the only data
    that CANNOT be re-fetched from the source APIs, so they're the things worth
    backing up. Read-only. (The reconstructible caches — patches/devices/assets —
    are deliberately excluded.)"""
    bundle = {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "items": {},
    }
    names = ["annotations", "history"]
    try:
        for fn in sorted(os.listdir(cache.CACHE_DIR)):
            if fn.startswith("first_seen_") and fn.endswith(".json"):
                names.append(fn[:-5])
    except FileNotFoundError:
        pass
    for name in names:
        fetched_at, data = cache.load(name)
        if data is not None:
            bundle["items"][name] = {"fetched_at": fetched_at, "data": data}
    stamp = datetime.date.today().isoformat()
    return app.response_class(
        json.dumps(bundle, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="vm-dashboard-backup-{stamp}.json"'},
    )


@app.route("/api/annotations", methods=["GET", "POST"])
def api_annotations():
    """Local notes/status/ticket against an asset or update (KB).

    Stored locally in the cache (cache/annotations.json) — this is our own
    metadata, nothing is written back to Rapid7 or NinjaOne. Read-only stance
    toward the source systems is preserved.
    """
    _, store = cache.load("annotations")
    store = store or {}
    if request.method == "GET":
        return jsonify({"annotations": store})
    body = request.get_json(silent=True) or {}
    key = (body.get("key") or "").strip()
    if not key:
        return jsonify({"ok": False, "message": "missing key"}), 400
    note = (body.get("note") or "").strip()
    status = (body.get("status") or "").strip()
    ticket = (body.get("ticket") or "").strip()
    tags = (body.get("tags") or "").strip()
    if not note and not status and not ticket and not tags:
        store.pop(key, None)                       # clearing all fields removes the annotation
    else:
        store[key] = {
            "status": status, "ticket": ticket, "note": note, "tags": tags,
            "updated": datetime.date.today().isoformat(),
        }
    cache.save("annotations", store)
    return jsonify({"ok": True, "annotations": store})


@app.route("/api/refresh", methods=["POST"])
def api_refresh():
    """Manually refresh one source or all of them. Each source is rate-limited on
    its own cache age, so the buttons can't be spammed into an API rate-limit.
    Keys are read from the OS keychain server-side; they never touch the browser.

    Body/query: source = all (default) | rapid7 | ninja"""
    source = (request.values.get("source") or "all").lower()
    jobs = {"rapid7": ("rapid7_assets", _refresh_rapid7),
            "ninja": ("ninja_patches", _refresh_ninja),
            "manageengine": ("manageengine_updates", _refresh_manageengine),
            "freshservice": ("freshservice_assets", _refresh_freshservice),
            # 'aged' and 'pt' = the ~72s VPN-gated EU console sweeps. Reachable ONLY by
            # their own explicit buttons — deliberately NOT part of "Refresh all".
            "aged": ("rapid7_aged_eu", _refresh_aged_vulns),
            "pt": ("rapid7_pt_eu", _refresh_pt_findings)}
    if source not in jobs and source != "all":
        return jsonify({"refreshed": False, "message": f"Unknown source '{source}'."}), 400

    targets = [k for k in jobs if k not in ("aged", "pt")] if source == "all" else [source]
    results, errors, skipped = [], [], []
    for name in targets:
        cache_key, fn = jobs[name]
        wait = _too_soon(cache_key)
        if wait is not None:
            skipped.append(f"{name} (try again in ~{wait} min)")
            continue
        # Guard against two clicks launching the same vendor pull twice at once.
        with cache.refresh_lock(name) as acquired:
            if not acquired:
                skipped.append(f"{name} (already refreshing)")
                continue
            try:
                results.append(fn())
            except Exception as e:
                errors.append(f"{name}: {e}")

    if not results and (skipped or errors):
        # nothing actually refreshed
        msg = "; ".join(skipped + errors) or "Nothing to refresh."
        code = 429 if skipped and not errors else 502
        return jsonify({"refreshed": False, "message": msg, "skipped": skipped, "errors": errors}), code
    return jsonify({"refreshed": True, "results": results, "skipped": skipped, "errors": errors})


# ---------------------------------------------------------------------------
# START
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # PORT can be overridden via the environment (e.g. a second local instance, or
    # gunicorn/Fargate later); defaults to 8000 for the normal local run.
    port = int(os.environ.get("PORT", PORT))
    print(f"\n  VM Dashboard running at  http://{HOST}:{port}")
    print("  Open that address in your browser. Press Ctrl + C here to stop.\n")
    # debug=True just gives friendlier error messages while you build locally.
    app.run(host=HOST, port=port, debug=True)
