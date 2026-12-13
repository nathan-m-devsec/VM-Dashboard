"""
VM Dashboard - the vulnerability-management half of the Exposure Dashboard.
==============================================================================

A Flask app that is MOUNTED AT /vm by the FastAPI host in app/main.py; it is not
started on its own. It does two things:
  1. Provides the data the VM pages ask for    at  /vmapi/api/patches  (etc.)
  2. Serves the bundled jsPDF                  at  /vmapi/vendor/...

It serves NO pages of its own. The vuln-management UI is Jinja templates in the
FastAPI host. "/" answers 410: the old single-file page is gone -- see the note on that
route.

Four sources are LIVE (NinjaOne, ManageEngine, Rapid7, Freshservice), served
from the local cache: NinjaOne, ManageEngine and Freshservice via their readers
(ninja_patches.py, manage_engine.py, freshservice.py); Rapid7's asset records
written by the estate sweep from the console (rapid7_assets.py,
app/jobs/inventory.py). ManageEngine's reader stores a complete pull or
nothing, never a half-read pull as current -- see manage_engine.py. The
fetch_* functions below are SAMPLE data only — a first-run fallback so the page
renders before any refresh has happened.

Scope is UK only: one Rapid7 source, the on-prem console (UK), and assets
NinjaOne places outside UK/Ireland are dropped when the cache is written.

To run the combined dashboard:   python -m app.main      (from the project root)
"""

from flask import Flask, jsonify, send_from_directory, request, abort, g
import os
from contextlib import contextmanager
try:                                    # POSIX (the container)
    import fcntl as _fcntl
except ImportError:                     # Windows (a dev laptop)
    _fcntl = None
    import msvcrt as _msvcrt
import gzip as _gzip
import json
import re
import time
import uuid
import logging
import datetime
import cache
import trends
import uk_scope

_log = logging.getLogger("vmdash")

# Make our structured logs actually reach stdout. The server configures its own
# loggers, not the root, so the app-level loggers (vmdash, cache,
# rapid7_console) would otherwise be silent in the container --
# the access lines, cache-degrade warnings and unknown-severity flags would all
# go nowhere. Guarded so we never double-configure if a host set up root logging.
if not logging.getLogger().handlers:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
# Request values (a URL path, a host name) are logged as they arrive; this makes
# a newline in one show up as \n instead of starting a fake log line. It covers
# every logger in the process, the FastAPI half's included -- see logsafe.py.
import logsafe
logsafe.install()
import errtext
from rapid7_assets import INSTANCES as _R7_INSTANCES
from ninja_patches import fetch_ninja_inventory

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
# Freshness: flag cached data as "stale" once it's older than this.
#
# 26, not 6. Six hours dates from when these sources were refreshed by hand a
# few times a day. They are now pulled by the 06:00 morning refresh, so a
# six-hour budget turned them red at noon every day: the board reporting a
# fault for the afternoon of every working day, which trains people to ignore
# red. 26 is the cadence plus slack -- the same STALE_AFTER the threat-intel half
# uses for its daily feeds -- so red now means "the schedule missed", which is
# the thing worth knowing.
CACHE_TTL_HOURS = 26
# Rate-limit guard: refuse a manual refresh if the last one was more recent
# than this, so the Refresh button can't hammer the API.
MIN_REFRESH_MINUTES = 30
# Server-side TTL for lazy per-asset drill-downs, so 3-5 analysts share one live
# lookup instead of each re-calling the (rate-limited) vendor API.
LAZY_TTL_SECONDS = int(os.environ.get("LAZY_TTL_SECONDS", str(30 * 60)))

# Data-source health map: (source id, cache key, human label, is_manual_sweep).
# Auto sources go stale on the CACHE_TTL_HOURS clock; the manual VPN-gated console
# sweeps (aged/pt/fresh/solutions) don't -- they're refreshed on demand, so "old"
# is expected, not a fault. Drives /api/source-status.
SOURCE_STATUS = [
    # Written by the estate sweep from the console's asset records.
    ("rapid7",       "rapid7_assets",        "Rapid7 assets",           False),
    ("ninja",        "ninja_patches",        "NinjaOne patches",        False),
    ("freshservice", "freshservice_assets",  "Freshservice assets",     False),
    # Cloud Ops' server patch state. On the 26-hour clock: a pull
    # that stops working turns red the next day rather than ageing quietly,
    # which is how the first ManageEngine integration misled the board.
    ("manageengine", "manageengine",         "ManageEngine servers",    False),
    # Which machines have a Falcon sensor, for Coverage. Read-only.
    ("crowdstrike",  "crowdstrike_hosts",    "CrowdStrike sensors",     False),
    # On the CACHE_TTL clock since the morning refresh pulls both daily. They
    # were marked manual while the only way to refresh them was a button, which
    # meant neither could ever show stale -- including if the schedule silently
    # stopped running them. How current each PROJECT's scan is remains a
    # separate question, reported per row on the Software page.
    ("checkmarx",    "checkmarx_packages",   "Checkmarx packages",      False),
    ("osv",          "osv_malicious",        "Malicious versions (OSV)", False),
    ("aged",         "rapid7_aged_eu",       "Old vulns sweep",         True),
    ("pt",           "rapid7_pt_eu",         "Patch Tuesday sweep",     True),
    ("fresh",        "rapid7_fresh_eu",      "New vulns sweep",         True),
    ("solutions",    "rapid7_solutions_eu",  "Solutions resolve",       True),
]

app = Flask(__name__)
# Every body this app takes is a small JSON object (a note, a CVE list). Mounted
# in the dashboard the ASGI cap in app/core/bodylimit.py applies first; this
# keeps the same limit when the VM half runs on its own.
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
HERE = os.path.dirname(os.path.abspath(__file__))


@app.before_request
def _start_request():
    """Give every request a short correlation id + a start time, so each log line
    and the error response can be tied back to one request. Registered before the
    CSRF guard so even a rejected request is traceable."""
    g.request_id = uuid.uuid4().hex[:12]
    g.t0 = time.perf_counter()


@app.after_request
def _access_log(resp):
    """One structured line per request (id, method, path, status, duration). No
    query strings or bodies are logged -- they can carry hostnames/IPs/CVE ids;
    the path alone is enough to answer 'why is the dashboard slow / erroring'."""
    dur_ms = round((time.perf_counter() - getattr(g, "t0", time.perf_counter())) * 1000, 1)
    rid = getattr(g, "request_id", "-")
    resp.headers["X-Request-ID"] = rid
    _log.info("req id=%s method=%s path=%s status=%s dur_ms=%s",
              rid, request.method, request.path, resp.status_code, dur_ms)
    return resp


@app.before_request
def _csrf_guard():
    """Lightweight CSRF defence for state-changing requests. The frontend sends
    every mutating request via fetch() with an X-Requested-With header; a browser
    will NOT attach a custom header to a cross-site form/img/navigation, and a
    cross-site fetch that tries would trip CORS preflight (which we never answer).
    So requiring the header blocks CSRF without tokens or extra dependencies."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if request.headers.get("X-Requested-With") != "fetch":
            abort(403, description="Missing X-Requested-With header (CSRF guard).")


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    # Browsers act on this only over HTTPS (the server deployment); on the
    # laptop's plain-HTTP localhost it is ignored. No includeSubDomains: that
    # would bind hosts this app does not own.
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return resp


@app.after_request
def _compress(resp):
    """gzip large JSON/text responses when the client accepts it. The cached-sweep
    endpoints are multi-MB; over the network (the server deployment, behind the
    proxy) this cuts transfer ~10x. Skips small, streamed, or already-encoded
    responses. On localhost the transfer saving is moot but it's cheap and correct."""
    try:
        if resp.direct_passthrough or resp.headers.get("Content-Encoding"):
            return resp
        if "gzip" not in (request.headers.get("Accept-Encoding") or "").lower():
            return resp
        ctype = resp.headers.get("Content-Type", "")
        if not (ctype.startswith("application/json") or ctype.startswith("text/")):
            return resp
        data = resp.get_data()
        if len(data) < 1024:                     # not worth compressing small bodies
            return resp
        resp.set_data(_gzip.compress(data, 5))
        resp.headers["Content-Encoding"] = "gzip"
        resp.headers["Content-Length"] = str(len(resp.get_data()))
        resp.headers.add("Vary", "Accept-Encoding")
    except Exception:                            # compression must never break a response
        return resp
    return resp


@app.errorhandler(Exception)
def _json_errors(e):
    """Every route returns JSON, so errors must too. Without this, an uncaught
    exception (e.g. a Postgres blip inside cache.load, which ~15 routes call with
    no try/except) returns Flask's HTML 500 -- which the frontend's r.json() then
    chokes on, turning one backend hiccup into a broken-looking whole dashboard.
    HTTPExceptions keep their intended status + our own message; anything
    unexpected is logged server-side (full detail) and returns a GENERIC message
    to the browser so internals/tracebacks never leak."""
    from werkzeug.exceptions import HTTPException
    rid = getattr(g, "request_id", "-")
    if isinstance(e, HTTPException):
        return jsonify({"error": e.description or e.name, "status": e.code}), e.code
    _log.exception("unhandled id=%s method=%s path=%s", rid, request.method, request.path)
    return jsonify({"error": "Internal server error", "request_id": rid}), 500


@app.route("/api/source-status")
def api_source_status():
    """Per-source data freshness + availability as JSON -- for ops/monitoring and
    the UI's data-source health, queryable without scraping the page. Reads only
    cache timestamps (cache.stat, no payload load, no vendor calls). A manual sweep
    that's old is reported has_data=True/stale=False -- 'old' is expected there."""
    ttl_s = CACHE_TTL_HOURS * 3600
    sources = []
    for src, key, label, manual in SOURCE_STATUS:
        fetched_at, has_data = cache.stat(key)
        age = cache.age_seconds(fetched_at)
        sources.append({
            "source": src, "label": label, "manual_sweep": manual,
            "fetched_at": fetched_at,
            "age_seconds": round(age) if age is not None else None,
            "has_data": has_data,
            "stale": bool(has_data and not manual and age is not None and age > ttl_s),
        })
    any_missing = any(not s["has_data"] for s in sources)
    any_stale = any(s["stale"] for s in sources)
    return jsonify({
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "ok": not (any_missing or any_stale),
        "sources": sources,
    })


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
#   source     - "rapid7" | "ninjaone"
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
    patches.extend(fetch_rapid7())
    return patches


# ---------------------------------------------------------------------------
# ROUTES (the addresses the browser can ask for)
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    """The pre-rebuild single-file page, deliberately NOT served.

    It called six /api/me-* endpoints that no longer exist, so it would have
    rendered a page that looks authoritative while its Coverage, Cloud Ops and
    Patch-cycles tabs quietly failed. A dead end that says so is safer than a
    live page that lies, so this returns 410 and points at the real UI.
    """
    return (
        jsonify({
            "error": "gone",
            "detail": "The single-file VM dashboard was replaced by the pages at /vm/. "
                      "This Flask app now serves JSON only.",
            "ui": "/",
        }),
        410,
    )


@app.route("/vendor/<path:filename>")
def vendor(filename):
    """Serve the locally-bundled JS libraries (jsPDF) - no external CDN at runtime."""
    return send_from_directory(os.path.join(HERE, "vendor"), filename)


@app.route("/api/estate-change")
def api_estate_change():
    """Posture's "Estate and findings": whether findings moved
    because assets left or arrived, or because assets still here were patched.
    trends.estate_change compares the per-asset snapshots host by host; an
    asset that left is "retired" when Freshservice says so (Coverage's rule)."""
    _, snaps = cache.load("host_snapshots")
    if not snaps:
        # The first call after the upgrade: seed today's snapshot from the
        # Rapid7 pull already on disk, so the count of days starts now.
        r7_at, assets = cache.load("rapid7_assets")
        if assets:
            trends.record_hosts(assets, day=str(r7_at or "")[:10] or None)
            _, snaps = cache.load("host_snapshots")
    _, fs = cache.load("freshservice_assets")
    retired = {_short(a.get("hostname")) for a in fs or []
               if a.get("hostname") and re.search(r"retired", str(a.get("asset_state") or ""), re.I)}
    days = request.args.get("days", type=int)
    return jsonify(trends.estate_change(snaps or {}, days, retired))


@app.route("/api/patches/past-cycle")
def api_patches_past_cycle():
    """The NinjaOne rows behind Posture's "patches past the Workplace IT cycle":
    trends.past_cycle, the same rule the daily figure counts by."""
    nj_at, ninja = cache.load("ninja_patches")
    _, ann = cache.load("annotations")
    today = datetime.date.today()
    rows = [p for p in ninja or [] if trends.past_cycle(p, ann or {}, today)]
    return jsonify({"fetched_at": nj_at, "patches": rows})


@app.route("/api/patches")
def api_patches():
    """Per-asset patch state from cache: NinjaOne (Workplace IT endpoints).

    Rows still carry their own `source`, which is now always "ninjaone" -- kept
    so the shape does not change for callers, and so another patch source could
    be added back without reshaping the payload."""
    nj_at, ninja = cache.load("ninja_patches")
    if ninja:
        # past_cycle per row: the Patching page used its own
        # "failed 7 days+" rule and read 33 to raise beside Posture's 58.
        # trends.past_cycle is the one rule; the page now reads this flag.
        _, ann = cache.load("annotations")
        today = datetime.date.today()
        rows = [{**p, "past_cycle": trends.past_cycle(p, ann or {}, today)} for p in ninja]
        return jsonify({"source": "cache", "fetched_at": nj_at,
                        "ninja_at": nj_at, "patches": rows})
    return jsonify({"source": "sample", "fetched_at": None, "patches": get_all_patches()})


def _uk_only(sweep):
    """Scope a cached console sweep to the UK estate.

    Done at read time, not at sweep time, so it also applies to sweeps already
    sitting in the cache -- a sweep is slow and VPN-gated, and waiting for the
    next one before the board tells the truth is not an acceptable gap.
    """
    _, out_of_region = cache.load(uk_scope.OUT_OF_REGION_KEY)
    return uk_scope.one_row_per_host(uk_scope.filter_sweep(sweep or {}, out_of_region or []))


# A sweep response, built once per sweep instead of once per page load.
#
# Build the response once per sweep so page requests can reuse it.
#
# Keyed on the cache file's own mtime (cache.stat, which does not read the
# payload), so a new sweep invalidates it and nothing else can. That is the same
# assumption the rest of the board already makes about these files: only
# cache.save() writes them.
#
# The body is kept SERIALISED on purpose. Holding the filtered Python objects
# would cost several hundred MB per lens once parsed; the bytes are what the
# response needs anyway, so this skips the re-parse, the re-filter and the
# re-serialise together.
_SWEEP_BODY = {}        # cache key -> (fetched_at, response bytes)


# ------------------------------------------------- compact device encoding
#
# The three console sweeps carry, per finding, the full list of devices it was
# seen on: {host, since, age_days, path?}. Patch Tuesday alone is 17,069
# findings and 376,413 device records -- 46.6 MB of JSON, 84% of it these lists,
# because the same ~1,200 hostnames and ~3,700 scan timestamps are written out
# in full hundreds of thousands of times. Gzip hid it on the wire (1.2 MB), but
# the server re-gzipped 46 MB on every request and the browser inflated and
# parsed 44 MB on every visit to Sweeps.
#
# The lists cannot simply be dropped or fetched lazily: the Endpoints/Servers
# scope reclassifies every device by hostname, and every count, KPI and export on
# the page reads through that. So the data stays -- written once into tables and
# referenced by index. Lossless; decoded in the browser back into exactly the old
# shape, so nothing that reads it changes.
#
# OPT-IN, via ?compact=1. The endpoints' original shape is a contract the VM
# test suite, capture scripts and anything else that reads them
# rely on; only the Sweeps page asks for the compact form.

_DEVICE_KEYS = ("host", "path", "age_days", "since")


def _encode_devices(payload):
    """Dictionary-encode every finding's device list. Returns None -- meaning
    "send it uncompacted" -- if any device carries a field the encoding does not
    know, so a field added to the sweep later is never silently dropped."""
    hosts, paths, sinces = {}, {}, {}

    def ix(table, value):
        if value is None:
            return -1
        if value not in table:
            table[value] = len(table)
        return table[value]

    vulns = []
    for v in payload.get("vulns") or []:
        w = {k: val for k, val in v.items() if k != "devices"}
        rows = []
        for d in v.get("devices") or []:
            if not set(d) <= set(_DEVICE_KEYS):
                return None
            rows.append([ix(hosts, d.get("host")), ix(paths, d.get("path")),
                         d.get("age_days"), ix(sinces, d.get("since"))])
        w["dv"] = rows
        vulns.append(w)
    return {**payload, "vulns": vulns, "encoding": "dev-tables-v1",
            "dev_tables": {"hosts": list(hosts), "paths": list(paths),
                           "sinces": list(sinces)}}


def _serve_json(body, gz):
    """The memoised body, pre-gzipped when the client takes gzip.

    _compress() would otherwise gzip the same multi-megabyte body on every
    request; it leaves a response alone once Content-Encoding is set."""
    if gz is not None and "gzip" in (request.headers.get("Accept-Encoding") or ""):
        resp = app.response_class(gz, mimetype="application/json")
        resp.headers["Content-Encoding"] = "gzip"
        resp.headers["Content-Length"] = str(len(gz))
        resp.headers["Vary"] = "Accept-Encoding"
        return resp
    return app.response_class(body, mimetype="application/json")


def _sweep_response(key, shape, scope=None, extra=None):
    """Serve a large cached payload, rebuilding only when the cache has changed.

    `shape` receives the (optionally scoped) data and returns the dict to send.

    `scope` defaults to the UK filter, because this started life serving console
    sweeps and all three of those must be scoped. It is a parameter rather than
    hardcoded so other large caches can reuse the memo: the Checkmarx package
    inventory is not a console sweep, has no region to filter, and would be
    silently mangled by _uk_only -- which looks for device lists it does not
    have.

    `extra` is merged in last; the sweeps carry instance="eu", others carry
    nothing.
    """
    compact = request.args.get("compact") == "1"
    memo_key = (key, compact)
    stat_at, present = cache.stat(key)
    hit = _SWEEP_BODY.get(memo_key)
    if present and hit and hit[0] == stat_at:
        return _serve_json(hit[1], hit[2])

    fetched_at, data = cache.load(key)
    scoped = (scope or _uk_only)(data)
    payload = dict(shape(scoped), fetched_at=fetched_at,
                   **({"instance": "eu"} if extra is None else extra))
    if compact:
        payload = _encode_devices(payload) or payload
    # Compact separators to match what jsonify() emitted before this helper
    # existed. json.dumps defaults to ", " and ": ", which on a 46 MB payload of
    # small objects is about 6% of the response spent on whitespace.
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    # Gzipped once per cache change rather than once per request. Below the
    # threshold _compress() uses, there is nothing worth storing.
    gz = _gzip.compress(body, 6) if len(body) >= 1024 else None
    if present:
        _SWEEP_BODY[memo_key] = (stat_at, body, gz)
    return _serve_json(body, gz)


@app.route("/api/aged-vulns")
def api_aged_vulns():
    """Aged-vulnerability cleanup data from the cached UK console sweep — served
    INSTANTLY from cache, never triggers the (slow, VPN-gated) sweep. Empty until the
    analyst runs the manual 'Sweep UK console' refresh at least once."""
    return _sweep_response("rapid7_aged_eu", lambda d: {
        "vulns": d.get("vulns", []),
        "scanned_assets": d.get("scanned_assets"),
        "aged_vuln_count": d.get("aged_vuln_count")})


@app.route("/api/patch-tuesday")
def api_patch_tuesday():
    """Patch Tuesday tracking data from the cached UK console sweep — served
    INSTANTLY from cache, never triggers the (slow, VPN-gated) sweep. Empty until the
    analyst runs the manual 'Sweep UK console (Patch Tuesday)' refresh at least once."""
    return _sweep_response("rapid7_pt_eu", lambda d: {
        "vulns": d.get("vulns", []),
        "scanned_assets": d.get("scanned_assets"),
        # How many findings the sweep actually saw. `vulns` can be capped by the
        # sweep, so without this the page cannot tell the reader whether it is
        # looking at a truncated list.
        "recent_vuln_count": d.get("recent_vuln_count"),
        "window_start": d.get("window_start"),
        "pt_dates": d.get("pt_dates", [])})


@app.route("/api/fresh")
def api_fresh():
    """Fresh-vulnerability data from the cached UK console sweep — served INSTANTLY
    from cache, never triggers the (slow, VPN-gated) sweep. Empty until the analyst
    runs the manual 'Sweep UK console (Fresh)' refresh at least once."""
    return _sweep_response("rapid7_fresh_eu", lambda d: {
        "vulns": d.get("vulns", []),
        "scanned_assets": d.get("scanned_assets"),
        "fresh_vuln_count": d.get("fresh_vuln_count"),
        "max_age_days": d.get("max_age_days")})


@app.route("/api/cve-lookup", methods=["POST"])
def api_cve_lookup():
    """Is Rapid7 reporting these CVEs? -- the top-bar search. See cve_lookup.py.

    POST, not GET, although nothing changes: `source=live` makes the server
    query the console, and a GET would let any page the analyst visits trigger
    that. The CSRF guard covers POSTs. The body also keeps the CVE list out of
    the URL, which the access log deliberately never records anyway.

    Body: {"cves": "<anything containing CVE IDs>" | [...], "source": "sweep"|"live"}
    """
    from concurrent.futures import ThreadPoolExecutor

    import cve_lookup

    body = request.get_json(silent=True) or {}
    found = cve_lookup.extract_cves(body.get("cves") or "")
    if not found:
        abort(400, description="No CVE IDs found. Paste IDs like CVE-2021-44228.")
    source = body.get("source") or "sweep"
    if source not in ("sweep", "live"):
        abort(400, description="source must be 'sweep' or 'live'.")

    cap = cve_lookup.MAX_CVES if source == "sweep" else cve_lookup.MAX_LIVE_PER_REQUEST
    cves = found[:cap]
    if source == "sweep":
        out = cve_lookup.sweep_lookup(cves)
    else:
        with ThreadPoolExecutor(max_workers=len(cves)) as ex:
            out = {"source": "live", "results": list(ex.map(cve_lookup.live_lookup, cves))}
    # Said rather than silently trimmed: the panel tells the reader what was left out.
    return jsonify(dict(out, requested=len(found), checked=len(cves)))


@app.route("/api/solutions")
def api_solutions():
    """Rollup-remediation map (the 'Solutions' lens) from the cached resolve — served
    INSTANTLY, never triggers the (slow, VPN-gated) resolve. vid_rollups maps each
    vulnerability id to its rollup fix id(s); rollups holds each fix's metadata. Shared
    by the Aged / Patch Tuesday / Fresh pages — the join happens client-side over
    whatever findings each page is showing. Empty until 'Resolve fixes' is run once."""
    fetched_at, data = cache.load("rapid7_solutions_eu")
    data = data or {}
    return jsonify({"fetched_at": fetched_at, "vid_rollups": data.get("vid_rollups", {}),
                    "rollups": data.get("rollups", {}), "instance": "eu"})


def _require_fetch_header():
    """For the GETs that make the dashboard query the console live. A GET is
    otherwise answerable from anywhere -- an <img src> on another site, opened
    in a browser on the laptop running this, would have it walk hundreds of
    console requests. The dashboard's own
    pages send X-Requested-With on every request (vm.js, wall.js); a browser
    will not add it to a cross-site image, form or link."""
    if request.headers.get("X-Requested-With") != "fetch":
        abort(403, description="Missing X-Requested-With header (live console lookup).")


@app.route("/api/aged-vuln-paths")
def api_aged_vuln_paths():
    """Install paths for ONE vulnerability, per affected host.

    Served from the cached sweep, which now records each device's install paths
    as it goes -- the console returns them inline on the finding list, so the
    sweep gets them for nothing. That makes this instant, VPN-free and always
    consistent with the findings on screen.

    The live per-host lookup is kept only as a fallback for sweeps captured
    BEFORE paths were recorded; it re-walks the console and needs the VPN. Once
    those sweeps are refreshed it stops being reached at all.

    'Where possible' is literal either way: configuration, OS and protocol
    findings are not files on disk and legitimately have no path."""
    _require_fetch_header()
    vid = (request.args.get("vid") or "").strip()
    if not vid:
        return jsonify({"error": "vid required"}), 400

    vuln = None                                   # the vuln (with its device list) can live in any of the console-sweep caches
    for _key in ("rapid7_aged_eu", "rapid7_fresh_eu", "rapid7_pt_eu"):
        _, data = cache.load(_key)
        vuln = next((v for v in (data or {}).get("vulns", []) if v.get("vid") == vid), None)
        if vuln:
            break
    if not vuln:
        return jsonify({"error": "unknown vid — run a UK console sweep first"}), 404

    devices = vuln.get("devices", [])
    # A sweep that recorded paths answers straight away. `paths` present on any
    # device proves this sweep is a post-change one; a sweep from before the
    # change has the key absent everywhere and falls through.
    if any("path" in d for d in devices):
        found = {d["host"]: d["path"] for d in devices if d.get("host") and d.get("path")}
        return jsonify({
            "paths": found,                      # host -> its install path
            "distinct_paths": vuln.get("paths", []),        # deduped across the fleet
            "distinct_path_count": vuln.get("path_count"),
            "checked": len(devices), "found": len(found), "source": "sweep",
            "note": f"Install paths recorded by the console sweep — {len(found)} of "
                    f"{len(devices)} stored devices"
                    + (f" (of {vuln['device_count']:,} affected)"
                       if (vuln.get("device_count") or 0) > len(devices) else "")
                    + ". No VPN needed.",
        })

    cached = cache.ttl_load("aged_paths:" + vid, LAZY_TTL_SECONDS)
    if cached is not None:
        return jsonify(cached)
    hosts = [d.get("host") for d in devices if d.get("host")]
    try:
        import rapid7_console
        if not rapid7_console.available("eu"):
            return jsonify({"paths": {}, "note": "Rapid7 console credentials are missing or the console is unreachable."})
        res = rapid7_console.fetch_finding_paths(vid, hosts, instance="eu")
        if "checked" in res:                 # only cache a real console response, never a timeout/error
            cache.ttl_save("aged_paths:" + vid, res)
        return jsonify(res)
    except Exception as e:
        _log.warning("install-path lookup failed: %s", e)
        return jsonify({"paths": {}, "note": f"Console error ({errtext.for_people(e)})."}), 502


@app.route("/api/freshservice")
def api_freshservice():
    """Workplace IT asset inventory from Freshservice (hostname + Asset State), from cache."""
    fetched_at, data = cache.load("freshservice_assets")
    age = cache.age_seconds(fetched_at)
    stale = (age is None) or (age > CACHE_TTL_HOURS * 3600)
    return jsonify({"fetched_at": fetched_at, "stale": stale, "assets": data or []})


@app.route("/api/crowdstrike")
def api_crowdstrike():
    """Every host with a CrowdStrike Falcon sensor, from cache, scoped to UK/IE
    the same way as the rest of Coverage: NinjaOne's out-of-region roster.

    `connected` says whether this machine has the API client's credentials, so
    the page can tell "no sensor" apart from "never asked CrowdStrike"."""
    import crowdstrike
    fetched_at, data = cache.load(crowdstrike.CACHE_KEY)
    age = cache.age_seconds(fetched_at)
    _, out_of_region = cache.load(uk_scope.OUT_OF_REGION_KEY)
    away = {uk_scope.short(h) for h in (out_of_region or [])}
    hosts = [h for h in (data or []) if uk_scope.short(h.get("hostname") or "") not in away]
    found_at, found = cache.load(crowdstrike.DISCOVER_KEY)
    found = found or {}
    unmanaged = [d for d in found.get("unmanaged") or []
                 if uk_scope.short(d.get("hostname") or "") not in away]
    # AD objects with no other sign of life are not live.
    # The collector no longer keeps them; a cache pulled before that still
    # holds them, so they are counted here instead of listed.
    ad_only = found.get("ad_only", 0) + sum(d.get("seen_by") == "ad" for d in unmanaged)
    unmanaged = [d for d in unmanaged if d.get("seen_by") != "ad"]
    return jsonify({"fetched_at": fetched_at,
                    "stale": (age is None) or (age > CACHE_TTL_HOURS * 3600),
                    "connected": crowdstrike.available(),
                    "out_of_region": len(data or []) - len(hosts),
                    "hosts": hosts,
                    # Machines CrowdStrike knows of with no sensor (Discover).
                    "discover": {"fetched_at": found_at, "unmanaged": unmanaged,
                                 "workstation_only": found.get("workstation_only", 0),
                                 "ad_only": ad_only,
                                 "unnamed": found.get("unnamed", 0),
                                 "unsupported": found.get("unsupported", 0)}})


@app.route("/api/packages")
def api_packages():
    """The dependency inventory of what we build, from cache.

    Served whole rather than searched server-side: it is ~40k rows of short
    strings, and the page's job is repeated lookups against it. Shipping it once
    makes every subsequent search instant, which is the difference between a
    tool someone reaches for during an incident and one they do not.

    Per-project scan dates travel with it because they qualify every answer:
    more than half these projects were last scanned months ago, so a miss may
    mean "not scanned recently" rather than "not present".
    """
    return _sweep_response(
        "checkmarx_packages",
        lambda d: {
            "packages": (d or {}).get("packages", []),
            "total": (d or {}).get("total", 0),
            "project_last_scan": (d or {}).get("project_last_scan", {}),
            "projects": (d or {}).get("projects", 0),
            # Never inferred by the page. Malicious-package detection is a paid
            # add-on this tenant does not have, so the board reports presence
            # only -- and says so rather than showing an all-clear it cannot
            # stand behind.
            "malware_detection_licensed": (d or {}).get("malware_detection_licensed", False),
            "scope_note": (d or {}).get("scope_note", ""),
        },
        scope=lambda d: d or {},   # not a console sweep: nothing to region-filter
        extra={})


# ------------------------------------------------------------- ManageEngine
#
# Parsed once per pull and held: the drawer asks for one host at a time and the
# Patching page for the counted rows, and re-reading 15 MB of JSON for each
# would make both slow for an answer that only changes once a day.
_ME_MEMO = {}


def _me_load(key):
    stat_at, present = cache.stat(key)
    hit = _ME_MEMO.get(key)
    if present and hit and hit[0] == stat_at:
        return hit[1], hit[2]
    fetched_at, data = cache.load(key)
    if present:
        _ME_MEMO[key] = (stat_at, fetched_at, data)
    return fetched_at, data


def _me_stale(fetched_at):
    age = cache.age_seconds(fetched_at)
    return (age is None) or (age > CACHE_TTL_HOURS * 3600)


def _me_configured():
    try:
        import manage_engine
        return manage_engine.available()
    except Exception:
        return False


def _days_since(iso, now):
    if not iso:
        return None
    try:
        return max(0, (now - datetime.datetime.fromisoformat(iso)).days)
    except ValueError:
        return None


def _me_counted(p):
    import manage_engine

    return manage_engine.is_counted(p)


def _me_counts(rows):
    """Counted (security + third-party) missing patches on one machine."""
    out = {"missing": 0, "failed": 0, "critical": 0, "important": 0, "other": 0}
    for p in rows or []:
        if not _me_counted(p):
            continue
        out["failed" if p["status"] == "failed" else "missing"] += 1
        out[p["severity"] if p["severity"] in ("critical", "important") else "other"] += 1
    return out


@app.route("/api/manageengine")
def api_manageengine():
    """Every machine ManageEngine knows, with its counted missing patches
    (security + third-party), the fleet summary and the deployment tasks.
    From cache; empty until the first ManageEngine refresh."""
    fetched_at, data = _me_load("manageengine")
    _, patches = _me_load("manageengine_patches")
    patches = patches or {}
    systems = [{**s, "counts": _me_counts(patches.get(s["resource_id"]))}
               for s in (data or {}).get("systems") or []]
    return jsonify({"fetched_at": fetched_at, "stale": _me_stale(fetched_at) if data else True,
                    "configured": _me_configured(), "systems": systems,
                    "summary": (data or {}).get("summary") or {},
                    "deployments": (data or {}).get("deployments") or [],
                    "rings": (data or {}).get("rings")})


# Servers built from one image lack the same patches, and one fix to the image
# clears them all: 24 Linux servers lacked the same 153. Grouped
# when at least BUILD_MIN servers lack the same set of at least BUILD_PATCHES.
BUILD_MIN, BUILD_PATCHES = 3, 10


def _me_builds(systems, patches):
    """resource_id -> (group number, servers in it), largest group first."""
    sig = {}
    for s in systems:
        ids = frozenset(p["id"] for p in (patches.get(s["resource_id"]) or []) if _me_counted(p))
        if len(ids) >= BUILD_PATCHES:
            sig.setdefault(ids, []).append(s["resource_id"])
    groups = sorted((v for v in sig.values() if len(v) >= BUILD_MIN), key=lambda v: (-len(v), min(v)))
    return {rid: (n, len(g)) for n, g in enumerate(groups, 1) for rid in g}


def _r7_owners():
    """Short host name -> Rapid7's owner (Example Application Team, Database Team...)."""
    _, assets = _me_load("rapid7_assets")
    return {_short(a.get("host_name")): a.get("owner") for a in assets or []
            if a.get("host_name") and a.get("owner")}


def _short(name):
    return re.split(r"[.:]", str(name or "").strip().lower())[0]


@app.route("/api/server-patches")
def api_server_patches():
    """ManageEngine's counted missing patches as Patching-page rows, in the
    same shape as /api/patches (NinjaOne): one row per server x patch, plus one
    "reboot" row per server waiting for a restart. "Outstanding" is days since
    the patch was released: ManageEngine does not say when a server first
    lacked it, and a missing patch has been installable since release."""
    fetched_at, data = _me_load("manageengine")
    _, patches = _me_load("manageengine_patches")
    patches = patches or {}
    systems = (data or {}).get("systems") or []
    now = datetime.datetime.now(datetime.timezone.utc)
    builds = _me_builds(systems, patches)
    owners = _r7_owners()
    # Posture's lists ask for a slice: ?status=failed, or
    # ?min_days=30 for the patches out 30 days or more. Unset, everything.
    want_status = request.args.get("status")
    min_days = request.args.get("min_days", type=int)
    rows = []
    for s in systems:
        host = s["fqdn"] or s["name"]
        build = builds.get(s["resource_id"])
        base = {"asset": host, "os": s["os"], "dept": s["domain"] or s["branch"],
                "offline": not s["live"], "source": "manageengine", "kind": s["kind"],
                "owner": owners.get(_short(s["name"])) or owners.get(_short(s["fqdn"])),
                "build": build[0] if build else None, "build_size": build[1] if build else None}
        for p in patches.get(s["resource_id"]) or []:
            if not _me_counted(p):
                continue
            d = _days_since(p.get("released"), now) or 0
            if want_status and (p["status"] == "failed") != (want_status == "failed"):
                continue
            if min_days is not None and d < min_days:
                continue
            rows.append({**base, "patch": p["name"], "kb": p.get("kb"), "bulletin": p.get("bulletin"),
                         "cve": "", "sev": p["severity"], "type": p["type"],
                         "status": "failed" if p["status"] == "failed" else "missed",
                         "age": d, "days_outstanding": d, "error": p.get("error"),
                         "released": p.get("released"), "vendor": p.get("vendor")})
        if s.get("reboot_pending") and not want_status and min_days is None:
            d = _days_since(s.get("last_patched"), now) or 0
            rows.append({**base, "patch": "Restart pending", "kb": None, "bulletin": None, "cve": "",
                         "sev": "", "type": "Restart", "status": "reboot", "age": d,
                         "days_outstanding": d, "error": None, "released": None, "vendor": None})
    return jsonify({"fetched_at": fetched_at, "stale": _me_stale(fetched_at) if data else True,
                    "configured": _me_configured(), "patches": rows})


# Posture's patching figure for servers. The same line as the
# Patching page's: under 30 days is this month's cycle still going out.
SERVER_OVERDUE_DAYS = 30


@app.route("/api/server-patches/summary")
def api_server_patches_summary():
    """ManageEngine's server backlog in four numbers, for Posture: counted
    missing patches, those out SERVER_OVERDUE_DAYS or more, failed installs,
    and the servers behind each. Display only, like the rest of ManageEngine."""
    fetched_at, data = _me_load("manageengine")
    _, patches = _me_load("manageengine_patches")
    return jsonify({"fetched_at": fetched_at, "stale": _me_stale(fetched_at) if data else True,
                    "loaded": bool(data), **_server_backlog(data, patches),
                    "overdue_days": SERVER_OVERDUE_DAYS})


def _server_backlog(data, patches, now=None):
    """The four numbers, from one stored pull: for Posture, and for the daily
    history point the Patching trend reads."""
    patches = patches or {}
    systems = (data or {}).get("systems") or []
    now = now or datetime.datetime.now(datetime.timezone.utc)
    out = overdue = failed = 0
    behind, late = set(), set()
    for s in systems:
        for p in patches.get(s["resource_id"]) or []:
            if not _me_counted(p):
                continue
            out += 1
            behind.add(s["resource_id"])
            failed += p["status"] == "failed"
            if (_days_since(p.get("released"), now) or 0) >= SERVER_OVERDUE_DAYS:
                overdue += 1
                late.add(s["resource_id"])
    return {"servers": len(systems), "outstanding": out, "overdue": overdue, "failed": failed,
            "servers_behind": len(behind), "servers_overdue": len(late)}


_ME_ORDER = {"critical": 0, "important": 1, "moderate": 2, "low": 3, "unrated": 4}


@app.route("/api/manageengine/host")
def api_manageengine_host():
    """One machine for the host drawer: ManageEngine's record and every patch
    it lacks (counted ones first, failed first, worst first). Matched by full
    name, then short name."""
    want = str(request.args.get("name") or "").strip().lower()
    if not want:
        abort(400, description="name is required")
    fetched_at, data = _me_load("manageengine")
    if not data:
        return jsonify({"fetched_at": None, "found": False, "configured": _me_configured()})
    short = want.split(".")[0]
    pick = None
    for s in data.get("systems") or []:
        if s["fqdn"].lower() == want:
            pick = s
            break
        if pick is None and short and (s["name"].lower() == short or s["fqdn"].lower().split(".")[0] == short):
            pick = s
    if pick is None:
        return jsonify({"fetched_at": fetched_at, "stale": _me_stale(fetched_at), "found": False,
                        "configured": True})
    _, patches = _me_load("manageengine_patches")
    rows = sorted(({**p, "counted": _me_counted(p)} for p in (patches or {}).get(pick["resource_id"]) or []),
                  key=lambda p: (not p["counted"], p["status"] != "failed",
                                 _ME_ORDER.get(p["severity"], 5), p.get("released") or ""))
    return jsonify({"fetched_at": fetched_at, "stale": _me_stale(fetched_at), "found": True,
                    "configured": True, "system": pick, "counts": _me_counts(rows),
                    "patches": rows[:200], "total": len(rows),
                    "uncounted": sum(1 for p in rows if not p["counted"])})


@app.route("/api/ninja-cycles")
def api_ninja_cycles():
    """NinjaOne patch policies with this cycle's and last cycle's installs, and
    the devices worth a look. Display only; empty until a NinjaOne refresh."""
    import ninja_cycles
    fetched_at, stored = cache.load("ninja_cycles")
    stored = stored or {}
    return jsonify({"fetched_at": stored.get("kept_from") or fetched_at, "problem": stored.get("problem"),
                    "cycles": ninja_cycles.summary(stored)})


@app.route("/api/ninja-devices")
def api_ninja_devices():
    """Ninja device identities (hostname/MAC) for the cross-tool coverage join.
    Empty list until the first Ninja refresh has run."""
    fetched_at, devices = cache.load("ninja_devices")
    return jsonify({"fetched_at": fetched_at, "devices": devices or []})


def _r7_cache_key(instance):
    """EU keeps the unsuffixed key -- the name every existing cache file already uses."""
    return "rapid7_assets" if instance == "eu" else f"rapid7_assets_{instance}"


@app.route("/api/rapid7-assets")
def api_rapid7_assets():
    """Serve Rapid7 asset data straight from the local cache (no API call). Merges
    the UK/EU tenant's assets; freshness is that tenant's fetch time."""
    from rapid7_assets import INSTANCES, one_per_machine
    assets, oldest = [], None
    for inst in INSTANCES:
        fetched_at, data = cache.load(_r7_cache_key(inst))
        if data:
            assets.extend(data)
        if fetched_at and (oldest is None or fetched_at < oldest):
            oldest = fetched_at
    # The refresh merges a machine's repeat records before it saves; a cache
    # written before it did is merged here. Counted either way.
    assets, _ = one_per_machine(assets)
    merged = sum(a.get("older_records") or 0 for a in assets)
    age = cache.age_seconds(oldest)
    stale = (age is None) or (age > CACHE_TTL_HOURS * 3600)
    return jsonify({"fetched_at": oldest, "stale": stale, "assets": assets,
                    "repeat_records_merged": merged})


@app.route("/api/asset-vulns")
def api_asset_vulns():
    """Live, on-demand: one asset's vulnerabilities + fixes for the triage modal.
    Read-only; the key stays server-side in the keychain."""
    _require_fetch_header()
    instance = (request.args.get("instance") or "eu")
    if instance not in _R7_INSTANCES:
        # Refused here, not passed on: an unknown one would come back inside an
        # error message, i.e. the request's own text echoed into the response.
        return jsonify({"error": "Unknown Rapid7 instance."}), 400
    host = request.args.get("host") or None
    ip = request.args.get("ip") or None
    asset_id = request.args.get("id") or None
    body, status = _asset_vulns(instance, host, ip, asset_id)
    return jsonify(body), status


def _asset_vulns(instance, host, ip, asset_id):
    """One asset's findings as /api/asset-vulns serves them: (body, status)."""
    if instance == "eu" and asset_id and os.environ.get("EW_HOME_DEMO") == "1":
        _, demo = cache.load("demo_asset_vulns")
        if (demo or {}).get(str(asset_id)):
            return demo[str(asset_id)], 200
    # The most-opened lazy lookup on the board, and until now the only one that
    # was not TTL-cached -- which is precisely what LAZY_TTL_SECONDS exists for.
    # A full console drill-down is ~700 read-only GETs and several seconds; this
    # makes a second open instant and lets 3-5 analysts share one live lookup.
    ck = "asset_vulns:%s:%s" % (instance, asset_id or (host or ip or "").lower())
    cached = cache.ttl_load(ck, LAZY_TTL_SECONDS)
    if cached is not None:
        return cached, 200
    # The on-prem v3 console: the full finding list and remediation text. It is
    # the only Rapid7 source since the Insight cloud reader went,
    # so an empty answer carries the console's own reason (console_kind):
    # "absent" (no such asset), "unreachable" (the VPN, on a laptop).
    try:
        import rapid7_console
        if not rapid7_console.available(instance):
            return {"vulns": [], "console_kind": "unconfigured",
                    "console_note": "The Rapid7 console credentials are not set up."}, 200
        res = rapid7_console.fetch_asset_vulnerabilities(
            host_name=host, ip=ip, instance=instance, asset_id=asset_id)
    except Exception as e:
        _log.warning("asset lookup failed: %s", e)
        return {"vulns": [], "console_kind": "unreachable",
                "console_note": f"The console could not be asked ({errtext.brief(e)})."}, 200
    if res.get("vulns"):
        cache.ttl_save(ck, res)
        return res, 200
    # Not cached: an empty answer may be the VPN dropping, and pinning it for
    # half an hour would outlast the reconnect.
    return {**res, "console_kind": res.get("kind"), "console_note": res.get("note")}, 200


@app.route("/api/asset-solutions")
def api_asset_solutions():
    """The fixes for ONE asset's findings: the triage drawer's Solutions view.

    The fleet fix resolution (rapid7_solutions_eu) covers the vulnerabilities
    the three sweeps hold, and a host carries many the sweeps do not. Those are
    resolved live, for this host only (read-only, VPN-gated), and cached as its
    findings are. Returns the solutions map for this host's findings only; the
    main half's /api/fix-groups/asset groups them as the sweeps' view does."""
    _require_fetch_header()
    instance = (request.args.get("instance") or "eu")
    if instance not in _R7_INSTANCES:
        return jsonify({"error": "Unknown Rapid7 instance."}), 400
    host = request.args.get("host") or None
    ip = request.args.get("ip") or None
    asset_id = request.args.get("id") or None
    ck = "asset_solutions:%s:%s" % (instance, asset_id or (host or ip or "").lower())
    cached = cache.ttl_load(ck, LAZY_TTL_SECONDS)
    if cached is not None:
        return jsonify(cached)

    body, status = _asset_vulns(instance, host, ip, asset_id)
    vids = list(dict.fromkeys(v.get("id") for v in body.get("vulns") or [] if v.get("id")))
    if status != 200 or not vids:
        return jsonify({"vid_rollups": {}, "rollups": {}, "findings": 0,
                        "note": body.get("error") or body.get("note")}), status

    fleet_at, fleet = cache.load("rapid7_solutions_eu")
    fleet_map, fleet_rollups = (fleet or {}).get("vid_rollups") or {}, (fleet or {}).get("rollups") or {}
    vid_rollups = {v: fleet_map[v] for v in vids if v in fleet_map}
    rollups = {r: fleet_rollups[r] for ids in vid_rollups.values() for r in ids if r in fleet_rollups}
    from_fleet = len(vid_rollups)
    missing = [v for v in vids if v not in vid_rollups]
    note, live = None, 0
    if missing:
        try:
            import rapid7_console
            if rapid7_console.available(instance):
                res = rapid7_console.resolve_rollups(missing, instance=instance)
                vid_rollups.update(res.get("vid_rollups") or {})
                rollups.update(res.get("rollups") or {})
                live = len(res.get("vid_rollups") or {})
            else:
                note = "Console (v3) credentials are not set up, so only the fleet fix resolution is used."
        except Exception as e:
            _log.warning("asset solutions lookup failed: %s", e)
            note = f"The console could not be asked for the rest ({errtext.brief(e)}) — is the VPN up?"
    out = {"vid_rollups": vid_rollups, "rollups": rollups, "findings": len(vids),
           "from_fleet": from_fleet, "resolved_live": live,
           "no_fix_recorded": len(vids) - len(vid_rollups),
           "fleet_fetched_at": fleet_at, "note": note}
    # A partial answer is not pinned for half an hour: the next open asks again.
    # Nothing resolved live from a full list of misses reads as the VPN dropping.
    if note is None and (live or not missing):
        cache.ttl_save(ck, out)
    return jsonify(out)


def _too_soon(cache_key):
    """Returns minutes-to-wait if a refresh for this source was too recent, else None."""
    fetched_at, _ = cache.load(cache_key)
    age = cache.age_seconds(fetched_at)
    if age is not None and age < MIN_REFRESH_MINUTES * 60:
        return int((MIN_REFRESH_MINUTES * 60 - age) // 60) + 1
    return None


def _refresh_freshservice():
    import freshservice
    assets = freshservice.fetch_assets()
    new_at = cache.save("freshservice_assets", assets)
    return {"source": "freshservice", "count": len(assets), "fetched_at": new_at}


def _refresh_crowdstrike():
    """CrowdStrike Falcon: every host with a sensor, its version and when it last
    checked in. ~6 calls, a few seconds, SaaS (no VPN). Read-only. A pull that
    finds far fewer hosts than the last is not stored over it (ME_MIN_SHARE)."""
    import crowdstrike
    if not crowdstrike.available():
        raise RuntimeError("CrowdStrike is not set up on this machine (crowdstrike_eu "
                           "client_id and client_secret).")
    hosts = crowdstrike.fetch_hosts()
    _, before = cache.load(crowdstrike.CACHE_KEY)
    had, got = len(before or []), len(hosts)
    if had and got < ME_MIN_SHARE * had:
        raise RuntimeError(f"CrowdStrike returned {got} hosts against {had} last time; "
                           f"kept the previous pull rather than shrink the estate.")
    new_at = cache.save(crowdstrike.CACHE_KEY, hosts)
    out = {"source": "crowdstrike", "count": got, "fetched_at": new_at}
    # Discover second, and on its own: the sensor list above is stored whether
    # or not this works, and a failure here is a warning on the step, not a
    # failed step (the Assets scope can be withdrawn without Hosts).
    try:
        found = crowdstrike.fetch_discover()
        cache.save(crowdstrike.DISCOVER_KEY, found)
        out["unmanaged"] = len(found["unmanaged"])
    except Exception as e:  # noqa: BLE001
        _log.warning("CrowdStrike Discover pull failed: %s", e)
        out["warning"] = f"Discover not updated: {errtext.for_people(e)}"[:300]
    # Intel last, the same way: titles and links for the Intel page.
    try:
        intel = crowdstrike.fetch_intel()
        cache.save(crowdstrike.INTEL_KEY, intel)
        out["reports"], out["actors"] = len(intel["reports"]), len(intel["actors"])
    except Exception as e:  # noqa: BLE001
        _log.warning("CrowdStrike intel pull failed: %s", e)
        said = f"Intel not updated: {errtext.for_people(e)}"
        out["warning"] = (f"{out['warning']}; {said}" if out.get("warning") else said)[:300]
    return out


# A pull that reads far fewer machines than the last one is not stored over it:
# ManageEngine answering with a slice of the estate must not shrink the server
# picture, the same rule as the console sweeps' PARTIAL_MIN_SHARE.
ME_MIN_SHARE = 0.8


def _refresh_manageengine():
    """ManageEngine Patch Manager Plus: every server, its agent and scan state,
    its missing patches and the deployment tasks. ~35 calls, ~40 s, SaaS (no
    VPN). Read-only. Stores a complete pull or nothing (manage_engine.py)."""
    import manage_engine
    if not manage_engine.available():
        raise RuntimeError("ManageEngine credentials are not set up (python set_manageengine_key.py).")
    data = manage_engine.fetch()
    _, before = cache.load(manage_engine.CACHE_KEY)
    had = len((before or {}).get("systems") or [])
    got = len(data["systems"])
    if had and got < ME_MIN_SHARE * had:
        raise RuntimeError(f"ManageEngine returned {got} machines against {had} last time; "
                           f"kept the previous pull rather than shrink the estate.")
    patches = data.pop("patches")
    # The patch rows are ~15 MB; the machines, summary and tasks a page needs on
    # every load are kept apart so they do not pay for them. Patches first: the
    # machines file is the one whose age the board reports, so it is written
    # only once both are in.
    cache.save(manage_engine.CACHE_KEY + "_patches", patches)
    new_at = cache.save(manage_engine.CACHE_KEY, data)
    _ME_MEMO.clear()
    # Today's point for Posture's Patching trend. Display only, like the rest
    # of ManageEngine; a failure here never costs the pull.
    try:
        trends.record_metric("manageengine", _server_backlog(data, patches))
    except Exception:  # noqa: BLE001
        _log.warning("ManageEngine history point not recorded", exc_info=True)
    rows = sum(len(v) for v in patches.values())
    counted = sum(1 for v in patches.values() for p in v if p.get("counted"))
    return {"source": "manageengine", "count": counted, "devices": got, "rows": rows,
            "deployments": len(data["deployments"]), "calls": data["calls"],
            "elapsed_s": data["elapsed_s"], "fetched_at": new_at}


def _refresh_checkmarx():
    """Pull the dependency inventory from Checkmarx One. ~60s for ~40k packages.

    Read-only: the collector sends GraphQL queries and refuses any other
    operation type.
    """
    import checkmarx
    if not checkmarx.available():
        raise RuntimeError("Checkmarx credentials not set up (set_checkmarx_key.py).")
    res = checkmarx.fetch_packages()
    if not res.get("packages"):
        raise RuntimeError("Checkmarx returned no packages. Kept previous cache.")
    new_at = cache.save("checkmarx_packages", res)
    return {"source": "checkmarx", "packages": res["total"],
            "projects": res["projects"], "elapsed_s": res.get("elapsed_s"),
            "fetched_at": new_at}


def _refresh_osv():
    """Ask OSV whether any version we ship is a known-malicious release.

    Read-only, unauthenticated, and it sweeps the CACHED Checkmarx inventory
    rather than re-pulling it: the two are separate refreshes so a 50s OSV sweep
    does not drag a 60s Checkmarx pull behind it every time.
    """
    import osv_sweep
    # cache.load returns (fetched_at, data), not the whole record.
    _fetched_at, inv = cache.load("checkmarx_packages")
    packages = (inv or {}).get("packages") or []
    if not packages:
        raise RuntimeError("No Checkmarx inventory cached. Refresh checkmarx first.")
    res = osv_sweep.sweep(packages)
    # An empty hit list is a real and expected answer here -- unlike the
    # Checkmarx pull, where zero packages means the fetch broke. What would make
    # this result meaningless is having asked about nothing.
    if not res["versions_checked"]:
        raise RuntimeError("OSV sweep asked about no versions. Kept previous cache.")
    new_at = cache.save("osv_malicious", res)
    return {"source": "osv", "malicious_versions": res["malicious_versions"],
            "versions_checked": res["versions_checked"],
            "unevaluated": res["unevaluated_count"],
            "elapsed_s": res["elapsed_s"], "fetched_at": new_at}


def _refresh_ninja():
    patches, devices, out_of_region, cycles = fetch_ninja_inventory()
    trends.on_ninja(patches)
    # Patch cycles. An unreadable install history keeps the last
    # good one rather than blanking the tab; the problem still shows.
    if cycles.get("devices") or not cache.load("ninja_cycles")[1]:
        cache.save("ninja_cycles", cycles)
    elif cycles.get("problem"):
        kept_at, kept = cache.load("ninja_cycles")
        cache.save("ninja_cycles", {**kept, "problem": cycles["problem"],
                                    "kept_from": kept.get("kept_from") or kept_at})
    cache.save("ninja_patches", patches)
    # The UK-scope exclusion roster. Written here because this is the only moment
    # we can tell "outside the estate" from "never seen" -- see uk_scope.
    cache.save(uk_scope.OUT_OF_REGION_KEY, out_of_region)
    new_at = cache.save("ninja_devices", devices)
    return {"source": "ninja", "count": len(patches), "devices": len(devices),
            "out_of_region_dropped": len(out_of_region), "fetched_at": new_at}


# A console sweep that could not read part of the estate, or read far less of
# it than the last one, is not stored over a complete one. The
# console answers per asset, and a VPN drop part-way through left every asset
# after it reading "no findings": stored, that is half the estate's Rapid7
# reports gone, and the board's Rapid7-decided findings with them, until the
# next good sweep.
PARTIAL_UNREADABLE_SHARE = 0.02    # a few assets fail on any sweep
PARTIAL_MIN_SHARE = 0.5            # of the previous sweep's assets
CAP_WARNING_SHARE = 0.9            # of a sweep's metadata cap
# The caps themselves. 12,000 / 25,000 / 25,000 ran 83%, 81% and 87% full
# and growing about 3,000 a month; raised so nothing is cut, with the
# warning above to say when they need raising again.
AGED_CAP, PT_CAP, FRESH_CAP = 20000, 40000, 40000


def _complete_sweep(key, res, found_key, cap):
    """Raise rather than store a partial sweep; warn as the cap fills."""
    scanned = res.get("scanned_assets") or 0
    unreadable = res.get("unreadable_assets") or 0
    if unreadable > max(5, PARTIAL_UNREADABLE_SHARE * scanned):
        raise RuntimeError(f"Partial sweep: {unreadable:,} of {scanned:,} assets could not be read "
                           "(VPN drop?). Kept previous cache.")
    _, previous = cache.load(key)
    before = (previous or {}).get("scanned_assets") or 0
    if before and scanned < PARTIAL_MIN_SHARE * before:
        raise RuntimeError(f"Sweep read {scanned:,} assets, under half the last sweep's {before:,}. "
                           "Kept previous cache.")
    found = res.get(found_key) or 0
    if found >= CAP_WARNING_SHARE * cap:
        # Past the cap, the least widespread findings drop without a sound.
        return f"{found:,} findings against a cap of {cap:,}: raise it before it cuts"
    return None


def _refresh_aged_vulns():
    """The configured Rapid7 console aged-findings SWEEP. MANUAL /
    opt-in ONLY — VPN-gated, never in the auto refresh loop, never on page load. The
    dashboard triggers it via an explicit 'Sweep UK console' button. Read-only."""
    import rapid7_console
    if not rapid7_console.available("eu"):
        raise RuntimeError("UK console credentials not set up (set_rapid7_console_key.py).")
    # AGED_CAP (was 12,000, and 6,000 before that): there were ~9,500 aged vulns on record, so the old cap
    # discarded a third of them and the page said so on its own face. The cap
    # bounds metadata enrichment, not the asset walk that dominates the runtime,
    # and that metadata is memoised on disk for 30 days — so covering the whole
    # set costs a one-off fetch of whatever is not already remembered, not a
    # proportionally longer sweep. It stays finite as a safety valve, and
    # fetch_aged_findings now ranks by blast radius, so if it ever does bite,
    # what falls off is single-host trivia rather than a fleet-wide critical.
    res = rapid7_console.fetch_aged_findings(instance="eu", min_age_days=90, meta_cap=AGED_CAP)
    if not res.get("vulns"):
        raise RuntimeError("Console sweep returned nothing — off-VPN, or no aged findings. Kept previous cache.")
    warning = _complete_sweep("rapid7_aged_eu", res, "aged_vuln_count", AGED_CAP)
    new_at = cache.save("rapid7_aged_eu", res)
    return {"source": "aged", "vulns": len(res["vulns"]), "scanned": res.get("scanned_assets"),
            "elapsed_s": res.get("elapsed_s"), "fetched_at": new_at, "warning": warning}


def _refresh_pt_findings():
    """The configured Rapid7 console Patch Tuesday-window SWEEP. MANUAL /
    opt-in ONLY — VPN-gated, never in the auto refresh loop, never on page load. The
    dashboard triggers it via an explicit 'Sweep UK console' button. Read-only."""
    import rapid7_console
    if not rapid7_console.available("eu"):
        raise RuntimeError("UK console credentials not set up (set_rapid7_console_key.py).")
    # PT_CAP (was 25,000) — above the ~16,800 then on record, so nothing is cut. The cap
    # stays only as a safety valve, with fetch_recent_findings ranking for triage
    # so that if it ever does bite, what falls off is "severe, few hosts, no
    # known exploit" rather than whatever happens to be on fewest machines.
    #
    # Lifting it was expected to cost ~110 MB, extrapolated from the old cache's
    # 6.5 KB per finding. That was wrong, and wrong in an instructive way: the
    # old 6,000 were the 6,000 MOST widespread findings, so they were the most
    # device-heavy ones that exist. The 10,800 it discarded sit on a handful of
    # hosts each and cost almost nothing to keep. Measured: 38.0 MB for 6,000 ->
    # 46.7 MB for all 16,797. Roughly a quarter more disk for three times the
    # findings, at the same ~60s sweep.
    res = rapid7_console.fetch_recent_findings(instance="eu", months=6, meta_cap=PT_CAP)
    if not res.get("vulns"):
        raise RuntimeError("Console sweep returned nothing — off-VPN, or no recent findings. Kept previous cache.")
    warning = _complete_sweep("rapid7_pt_eu", res, "recent_vuln_count", PT_CAP)
    new_at = cache.save("rapid7_pt_eu", res)
    return {"source": "pt", "vulns": len(res["vulns"]), "scanned": res.get("scanned_assets"),
            "elapsed_s": res.get("elapsed_s"), "fetched_at": new_at, "warning": warning}


def _refresh_fresh_findings():
    """The configured Rapid7 console fresh-findings SWEEP. MANUAL /
    opt-in ONLY — VPN-gated, never in the auto refresh loop, never on page load. The
    dashboard triggers it via an explicit 'Sweep UK console' button. Read-only."""
    import rapid7_console
    if not rapid7_console.available("eu"):
        raise RuntimeError("UK console credentials not set up (set_rapid7_console_key.py).")
    # FRESH_CAP (was 25,000) — see the note on the Patch Tuesday sweep above; ~18,600 then on record,
    # so nothing is cut here either. Measured: 39.6 MB for 6,000 -> 49.1 MB for
    # all 18,634.
    #
    # This lens suffered worst under the old host-count ranking, because a
    # vulnerability that is genuinely new sits on few machines almost by
    # definition — so the rule discarded 87 of the 114 findings with working
    # exploit code, on the Fresh page, which exists to catch exactly those.
    res = rapid7_console.fetch_fresh_findings(instance="eu", max_age_days=365, meta_cap=FRESH_CAP)
    if not res.get("vulns"):
        raise RuntimeError("Console sweep returned nothing — off-VPN, or no fresh findings. Kept previous cache.")
    warning = _complete_sweep("rapid7_fresh_eu", res, "fresh_vuln_count", FRESH_CAP)
    new_at = cache.save("rapid7_fresh_eu", res)
    return {"source": "fresh", "vulns": len(res["vulns"]), "scanned": res.get("scanned_assets"),
            "elapsed_s": res.get("elapsed_s"), "fetched_at": new_at, "warning": warning}


def _refresh_solutions():
    """Resolve every cached finding's vulnerability id to its rollup remediation — the
    engine behind the 'Solutions' lens (~1-3 min, VPN-gated). MANUAL / opt-in ONLY,
    never in the auto refresh loop, never on page load. Read-only. Resolves the UNION
    of vids across the aged / Patch Tuesday / fresh caches, so one run serves all three
    pages' toggles."""
    import rapid7_console
    if not rapid7_console.available("eu"):
        raise RuntimeError("UK console credentials not set up (set_rapid7_console_key.py).")
    vids = set()
    for key in ("rapid7_aged_eu", "rapid7_pt_eu", "rapid7_fresh_eu"):
        _, d = cache.load(key)
        for v in (d or {}).get("vulns", []):
            if v.get("vid"):
                vids.add(v["vid"])
    if not vids:
        raise RuntimeError("No cached findings to resolve — run a console sweep first. Kept previous cache.")
    res = rapid7_console.resolve_rollups(sorted(vids), instance="eu")
    if not res.get("vid_rollups"):
        raise RuntimeError("Resolver returned nothing — off-VPN, or no solutions. Kept previous cache.")
    new_at = cache.save("rapid7_solutions_eu", res)
    return {"source": "solutions", "resolved_vids": res["resolved_vids"],
            "unique_rollups": res["unique_rollups"], "elapsed_s": res.get("elapsed_s"), "fetched_at": new_at}


@app.route("/healthz")
def healthz():
    """Liveness probe for this half. The container's own health check is the
    host app's /healthz (Dockerfile)."""
    return jsonify({"ok": True})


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
    names = ["annotations", "history", "host_snapshots"] + cache.list_names("first_seen_")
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


def _operator():
    """The person making this request, as the host app identified them. It is
    passed in the ASGI scope by app/vm_mount.py, never read from the request:
    without the host there is nobody verified, so "unidentified"."""
    scope = request.environ.get("asgi.scope") or {}
    who = str(scope.get("ew_operator") or "").strip()
    return who[:80] or "unidentified"


@app.route("/api/annotations", methods=["GET", "POST"])
def api_annotations():
    """Local notes/status/ticket against an asset or update (KB).

    Stored locally in the cache (cache/annotations.json) — this is our own
    metadata, nothing is written back to Rapid7 or NinjaOne. Read-only stance
    toward the source systems is preserved.
    """
    if request.method == "GET":
        _, store = cache.load("annotations")
        return jsonify({"annotations": store or {}})
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"ok": False, "message": "expected an object"}), 400
    key = str(body.get("key") or "").strip()
    if not key:
        return jsonify({"ok": False, "message": "missing key"}), 400
    # Bounded, like every typed field on the host side:
    # the store is one JSON file every page loads whole.
    LIMITS = {"key": 300, "status": 40, "ticket": 200, "note": 4000, "tags": 1000}
    for f, limit in LIMITS.items():
        if len(str(body.get(f) or "")) > limit:
            return jsonify({"ok": False, "message": f"{f} is longer than {limit:,} characters"}), 400
    # MERGE, not replace. A field OMITTED from the payload means "leave whatever is
    # already there"; a field PRESENT but empty means "clear it". That distinction is
    # what stops bulk-apply destroying data: setting a status across 40 CVEs used to
    # send four empty strings alongside it and wipe every ticket/note/tag those items
    # already carried. The single editor still sends all four explicitly (it pre-fills
    # them, so the form IS the intended full record), which is also how a delete works
    # — blank all four and every field resolves empty.
    FIELDS = ("status", "ticket", "note", "tags")
    sent = {f: str(body.get(f) or "").strip() for f in FIELDS if f in body}
    # Serialise the read-modify-write: several analysts share this store, and
    # loading it BEFORE the lock would let two concurrent saves each overwrite the
    # other's edit (last writer wins, the other note silently vanishes). The store
    # is irreplaceable — nothing upstream can rebuild it — so re-read inside.
    with cache.write_lock("annotations") as locked:
        if not locked:
            return jsonify({"ok": False, "message": "Another save is in progress — please retry."}), 503
        _, store = cache.load("annotations")
        store = store or {}
        merged = {f: str((store.get(key) or {}).get(f) or "").strip() for f in FIELDS}
        merged.update(sent)
        if not any(merged.values()):
            store.pop(key, None)                   # every field empty -> remove the annotation
        else:
            # Who and exactly when: the time in UTC to
            # the second, and the person the host app named for this request.
            merged["updated"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
            merged["by"] = _operator()
            store[key] = merged
        cache.save("annotations", store)
    return jsonify({"ok": True, "annotations": store})


# The four console sweeps are the slow ones, and the only ones that lose a read
# when this machine is busy. They share a lock with the host's pipeline/inventory
# /reconcile jobs -- see app/core/heavyjob.py for why it is a file lock and not a
# flag in either app. Reached by path, so this module still imports nothing from
# the host and the mount stays the only seam.
_HEAVY_SWEEPS = ("aged", "pt", "fresh", "solutions")


def _heavy_lock_path():
    # Must equal app/core/heavyjob.py's LOCK_PATH: both come from the same
    # data folder (datadirs.py, which app/config.py feeds through the env).
    import datadirs
    return os.path.join(datadirs.data_dir(), ".locks", "heavy-job.lock")


@contextmanager
def _heavy_job(label):
    """Yield True if we hold the shared lock. Non-blocking: a sweep that waited
    would sit for the pipeline's eight minutes with the user watching a spinner,
    so the caller refuses and says who has it instead."""
    path = _heavy_lock_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fh = open(path, "a+b")
    acquired = False
    try:
        try:
            if _fcntl:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            else:
                fh.seek(0)
                _msvcrt.locking(fh.fileno(), _msvcrt.LK_NBLCK, 1)
            acquired = True
        except OSError:
            acquired = False
        if acquired:
            try:
                with open(_heavy_label_path(), "w", encoding="utf-8") as lf:
                    lf.write(label[:200])
            except OSError:
                pass
        yield acquired
    finally:
        if acquired:
            try:
                if _fcntl:
                    _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
                else:
                    fh.seek(0); _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            try:
                os.unlink(_heavy_label_path())
            except OSError:
                pass
        fh.close()


def _heavy_label_path():
    return _heavy_lock_path()[:-len(".lock")] + ".holder"


def _heavy_holder():
    """Courtesy only -- Windows locks the lock file itself against reading, so
    the name lives in an unlocked sidecar."""
    try:
        with open(_heavy_label_path(), "rb") as fh:
            return fh.read().decode("utf-8", "replace").strip()
    except OSError:
        return ""


@app.route("/api/refresh", methods=["POST"])
def api_refresh():
    """Manually refresh one source or all of them. Each source is rate-limited on
    its own cache age, so the buttons can't be spammed into an API rate-limit.
    Keys are read from the OS keychain server-side; they never touch the browser.

    Body/query: source = all (default) | ninja | freshservice | a sweep"""
    source = (request.values.get("source") or "all").lower()
    jobs = {"ninja": ("ninja_patches", _refresh_ninja),
            "freshservice": ("freshservice_assets", _refresh_freshservice),
            "manageengine": ("manageengine", _refresh_manageengine),
            "crowdstrike": ("crowdstrike_hosts", _refresh_crowdstrike),
            # 'aged', 'pt', 'fresh' and 'solutions' = the slow VPN-gated UK console jobs.
            # Reachable ONLY by their own explicit buttons — deliberately NOT part of "Refresh all".
            "aged": ("rapid7_aged_eu", _refresh_aged_vulns),
            "pt": ("rapid7_pt_eu", _refresh_pt_findings),
            "fresh": ("rapid7_fresh_eu", _refresh_fresh_findings),
            "solutions": ("rapid7_solutions_eu", _refresh_solutions),
            # Its own button like the console sweeps, and for the same reason:
            # a minute of work that nobody wants fired as a side effect of
            # "Refresh all". Enforced by MANUAL_ONLY below, which this comment
            # described for some time without the code agreeing.
            "checkmarx": ("checkmarx_packages", _refresh_checkmarx),
            "osv": ("osv_malicious", _refresh_osv)}
    if source not in jobs and source != "all":
        # Lists what is valid rather than repeating what was sent.
        return jsonify({"refreshed": False,
                        "message": "Unknown source. Use one of: all, " + ", ".join(jobs) + "."}), 400

    # What "Refresh all" does NOT include, and the rule is the same for all of
    # them: anything marked manual in SOURCE_STATUS has its own button because
    # it is a minute or more of work that nobody wants fired as a side effect.
    #
    # checkmarx was in this list in intent only -- the comment beside it said it
    # was excluded and the code included it anyway, so a routine "Refresh all"
    # silently carried a ~60s Checkmarx pull. Now it matches what it says.
    #
    # osv is excluded for that reason and one more: it sweeps the CACHED
    # Checkmarx inventory, so running both from one "all" would have it read an
    # inventory the same request was in the middle of replacing.
    MANUAL_ONLY = ("aged", "pt", "solutions", "fresh", "checkmarx", "osv")
    targets = ([k for k in jobs if k not in MANUAL_ONLY]
               if source == "all" else [source])
    results, errors, skipped = [], [], []
    for name in targets:
        cache_key, fn = jobs[name]
        wait = _too_soon(cache_key)
        if wait is not None:
            skipped.append(f"{name} (try again in ~{wait} min)")
            continue
        # Advisory lock: if another worker/user is already refreshing this source,
        # don't launch a duplicate vendor pull — just report it as in progress.
        with cache.refresh_lock(name) as acquired:
            if not acquired:
                skipped.append(f"{name} (already refreshing)")
                continue
            # The console sweeps additionally wait on nobody: they lose their
            # 45s console read when the host's pipeline is saturating this
            # machine, so they refuse rather than start and time out. The three
            # SaaS pulls are seconds long and take no part in this.
            if name in _HEAVY_SWEEPS:
                with _heavy_job(f"sweep:{name}") as free:
                    if not free:
                        who = _heavy_holder() or "another heavy job"
                        skipped.append(
                            f"{name} (waiting on {who} — console sweeps are not run "
                            f"alongside it, they time out)")
                        continue
                    try:
                        results.append(fn())
                    except Exception as e:
                        _log.warning("refresh of %s failed: %s", name, e)
                        errors.append(f"{name}: {errtext.for_people(e)}")
                continue
            try:
                results.append(fn())
            except Exception as e:
                _log.warning("refresh of %s failed: %s", name, e)
                errors.append(f"{name}: {errtext.for_people(e)}")

    if not results and (skipped or errors):
        # nothing actually refreshed
        msg = "; ".join(skipped + errors) or "Nothing to refresh."
        code = 429 if skipped and not errors else 502
        return jsonify({"refreshed": False, "message": msg, "skipped": skipped, "errors": errors}), code
    return jsonify({"refreshed": True, "results": results, "skipped": skipped, "errors": errors})
