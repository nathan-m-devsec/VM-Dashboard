"""
ManageEngine Patch Manager Plus (Cloud, UK data centre) - READ-ONLY
===================================================================

Cloud Ops' server patch estate: which servers have the agent, when each last
scanned and patched, and every patch still missing or failed on each one. It
fills the "no server patch source" gap NinjaOne (endpoints only) leaves.

WHY THIS IS BUILT THE WAY IT IS. A pull that fails part-way through
pagination, if stored, leaves the pages showing old numbers as current. So:

  - Bulk endpoints only. The whole estate is ~30 calls in ~30 s. The per-device
    endpoint (patch/systemreport?resid=) is one call per server and trips Zoho's
    IAM rate limit (IAM0019) when swept -- it is never used here.
  - Complete or nothing. Every paged list is checked against the total the API
    itself reports; a short list raises, and the caller keeps the previous
    good pull. A partial estate is never stored as if it were the whole one.
  - Its age always shows. The cache is stamped like every other source and is on
    the 26-hour stale clock (server.SOURCE_STATUS), so a pull that stops working
    turns red the next day instead of quietly ageing.

Endpoints (GET only; scopes PatchManagerPlusCloud.{Common,PatchMgmt,SOM,restapi}.READ):
  /api/1.4/patch/summary             fleet KPIs (missing by severity, health)
  /api/1.4/patch/allsystems          one row per scanned machine
  /api/1.4/som/computers             agent install state, incl. machines never scanned
  /api/1.4/patch/viewconfig          deployment tasks (targets, success, failed)
  /dcapi/threats/systemreport/patches?patch_status=Missing
                                     every host's missing patches, in bulk; a failed
                                     install is a missing patch with an error on it
  /dcapi/threats/patches?cveids=     which patch fixes a CVE (one call per CVE)

The corporate proxy breaks Zoho's TLS on the laptop, so calls go direct by
default (verification still on). EW_MANAGEENGINE_USE_PROXY=true uses the
proxy settings from the environment instead (docs/DEPLOY.md).

Credentials: python set_manageengine_key.py (keyring service "manageengine";
SECRET__MANAGEENGINE__* on the server).

Standalone sanity check (read-only):  python manage_engine.py
"""

import datetime
import logging
import os
import re
import sys
import threading
import time

try:
    import requests
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

import secrets_store

_log = logging.getLogger(__name__)

SERVICE = "manageengine"
KEYS = ("client_id", "client_secret", "refresh_token")
BASE = "https://patch.manageengine.uk"
ACCOUNTS = "https://accounts.zoho.uk"

CACHE_KEY = "manageengine"
CVE_CACHE_KEY = "manageengine_cve"
PAGE = 100
MAX_RETRIES = 4
TIMEOUT = 60
# Zoho lets one refresh token mint 10 access tokens in 10 minutes; each lasts an
# hour. One is reused for its life, so a refresh plus CVE lookups costs one.
_TOKEN = {"value": None, "until": 0.0}
_TOKEN_LOCK = threading.Lock()

# What counts as "missing" on the dashboard: security and
# third-party updates. Bugfix errata remain visible in each host's details.
COUNTED_TYPES = ("Security Updates", "Third Party Updates")

# Tooling updates remain visible in host details and are excluded from counts.
TOOLING = re.compile(r"kb890830|datadog-agent|amazon-cloudwatch-agent|aws-cfn-bootstrap|amazon-ssm-agent", re.I)


def is_counted(p):
    """Whether a patch row counts as missing on the dashboard. Applied when
    reading as well as when pulling, so a change here reaches a stored pull."""
    return p.get("type") in COUNTED_TYPES and not TOOLING.search(p.get("name") or "")

SEVERITY = {"critical": "critical", "important": "important", "moderate": "moderate",
            "low": "low", "unrated": "unrated"}
HEALTH = {1: "healthy", 2: "vulnerable", 3: "highly vulnerable", 0: "unknown"}
SCAN = {226: "failed", 227: "in progress", 228: "ok", 229: "not scanned"}
AGENT = {21: "yet to install", 22: "installed", 23: "uninstalled",
         24: "yet to uninstall", 29: "install failed"}
_KB = re.compile(r"\bKB(\d{6,8})\b", re.I)


class ManageEngineError(RuntimeError):
    """A pull that must not be stored: the caller keeps the previous one."""


def _cfg(k):
    return secrets_store.get(SERVICE, k)


def available():
    return all(_cfg(k) for k in KEYS)


def use_proxy():
    """EW_MANAGEENGINE_USE_PROXY, from the environment or the project's .env."""
    import datadirs
    raw = os.environ.get("EW_MANAGEENGINE_USE_PROXY") or datadirs._from_dotenv("EW_MANAGEENGINE_USE_PROXY") or ""
    return raw.strip().lower() in ("1", "true", "yes")


def _session():
    s = requests.Session()
    s.trust_env = use_proxy()
    return s


def _token(sess, force=False):
    with _TOKEN_LOCK:
        if not force and _TOKEN["value"] and time.time() < _TOKEN["until"]:
            return _TOKEN["value"]
        if not available():
            raise ManageEngineError("ManageEngine credentials are not set up (python set_manageengine_key.py).")
        r = sess.post(f"{ACCOUNTS}/oauth/v2/token", timeout=30, params={
            "grant_type": "refresh_token", "client_id": _cfg("client_id"),
            "client_secret": _cfg("client_secret"), "refresh_token": _cfg("refresh_token")})
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code != 200 or not body.get("access_token"):
            # Zoho's error code only: the body never carries the secret back, but
            # nothing from this exchange is logged beyond its code.
            raise ManageEngineError(f"ManageEngine sign-in failed (HTTP {r.status_code}, "
                                    f"{str(body.get('error') or 'no token')[:60]}).")
        _TOKEN["value"] = body["access_token"]
        # Renewed five minutes early so a long pull never crosses the expiry.
        _TOKEN["until"] = time.time() + max(60, int(body.get("expires_in") or 3600) - 300)
        return _TOKEN["value"]


def _get(sess, path, params=None, *, calls=None):
    """One GET, retried on 429, 5xx and network errors. Raises on anything it
    cannot recover from -- never returns None for a page, because pagination
    reading None as "no more pages" is exactly how the old reader stored half
    an estate as the whole one."""
    url = f"{BASE}{path}"
    renewed = False
    for attempt in range(MAX_RETRIES):
        if calls is not None:
            calls[0] += 1
        try:
            r = sess.get(url, params=params or {}, timeout=TIMEOUT,
                         headers={"Authorization": f"Zoho-oauthtoken {_token(sess)}",
                                  "Accept": "application/json"})
        except requests.exceptions.RequestException as e:
            if attempt == MAX_RETRIES - 1:
                raise ManageEngineError(f"ManageEngine unreachable at {path}: {type(e).__name__}") from e
            time.sleep(2 * (attempt + 1))
            continue
        if r.status_code == 401 and not renewed:
            renewed = True
            _token(sess, force=True)
            continue
        if r.status_code == 429:
            try:
                wait = int(r.headers.get("Retry-After") or 0)
            except ValueError:
                wait = 0
            time.sleep(min(max(wait, 5 * (attempt + 1)), 30))
            continue
        if 500 <= r.status_code < 600:
            time.sleep(2 * (attempt + 1))
            continue
        try:
            body = r.json()
        except ValueError:
            body = None
        if r.status_code != 200 or not isinstance(body, dict):
            msg = (body or {}).get("errorMsg") or (body or {}).get("error_description") if isinstance(body, dict) else None
            raise ManageEngineError(f"ManageEngine {path}: HTTP {r.status_code}"
                                    f"{f' ({str(msg)[:80]})' if msg else ''}")
        return body
    raise ManageEngineError(f"ManageEngine {path}: gave up after {MAX_RETRIES} tries (rate limit or server errors)")


def _legacy_pages(sess, path, key, calls):
    """Every row of a 1.4 list, checked against the total it reports."""
    out, page, total = [], 1, None
    while True:
        mr = _get(sess, f"/api/1.4{path}", {"page": page, "pagelimit": PAGE}, calls=calls).get("message_response") or {}
        rows = mr.get(key) or []
        try:
            total = int(mr.get("total"))
        except (TypeError, ValueError):
            raise ManageEngineError(f"ManageEngine {path}: no total in the answer; not trusted")
        out.extend(rows)
        if len(out) >= total or not rows:
            break
        page += 1
        if page > 200:
            raise ManageEngineError(f"ManageEngine {path}: more than 200 pages; not trusted")
    if len(out) < total:
        raise ManageEngineError(f"ManageEngine {path}: read {len(out)} of {total} rows; kept the previous pull")
    return out


def _dc_pages(sess, path, params, key, calls):
    """Every row of a /dcapi list, checked against its page count and total."""
    out, page = [], 1
    while True:
        body = _get(sess, path, {**params, "page": page, "pageLimit": PAGE}, calls=calls)
        if body.get("status") == "error":
            if str(body.get("response_code")) == "204":     # valid query, nothing to serve
                return []
            raise ManageEngineError(f"ManageEngine {path}: {str(body.get('error_description'))[:100]}")
        meta = body.get("metadata") or {}
        out.extend((body.get("message_response") or {}).get(key) or [])
        pages = int(meta.get("totalPages") or 0)
        if page >= pages:
            break
        page += 1
        if page > 200:
            raise ManageEngineError(f"ManageEngine {path}: more than 200 pages; not trusted")
    try:
        total = int(meta.get("totalRecords"))
    except (TypeError, ValueError):
        total = None
    if total is not None and len(out) < total:
        raise ManageEngineError(f"ManageEngine {path}: read {len(out)} of {total} records; kept the previous pull")
    return out


# ------------------------------------------------------------------ shaping

def _iso_ms(v):
    try:
        ms = int(v)
    except (TypeError, ValueError):
        return None
    if ms <= 0:
        return None
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).isoformat(timespec="seconds")


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _str(v):
    v = "" if v is None else str(v).strip()
    return "" if v in ("--", "-", "null", "None") else v


def short(name):
    return _str(name).split(".")[0].lower()


def kb_of(*texts):
    for t in texts:
        m = _KB.search(t or "")
        if m:
            return f"KB{m.group(1)}"
    return None


def _kind(os_name, platform):
    if platform and platform.lower() != "windows":
        return "linux" if platform.lower() == "linux" else platform.lower()
    return "server" if "server" in (os_name or "").lower() else "workstation"


def _system(s, agent):
    os_name = _str(s.get("os_name"))
    platform = _str(s.get("os_platform_name"))
    return {
        "resource_id": str(s.get("resource_id")),
        "name": _str(s.get("resource_name")),
        "fqdn": _str(s.get("fqdn_name")),
        "domain": _str(s.get("domain_netbios_name")),
        "branch": _str(s.get("branch_office_name")),
        "ip": _str(s.get("ip_address")),
        "os": os_name, "platform": platform, "kind": _kind(os_name, platform),
        "live": _int(s.get("computer_live_status")) == 1,
        "health": HEALTH.get(_int(s.get("resource_health_status")), "unknown"),
        "scan": SCAN.get(_int(s.get("scan_status")), "unknown"),
        "last_scan": _iso_ms(s.get("last_scan_time")),
        "last_good_scan": _iso_ms(s.get("last_successful_scan")),
        "last_patched": _iso_ms(s.get("last_patched_time")),
        "last_contact": _iso_ms(s.get("agent_last_contact_time")),
        "reboot_pending": str(s.get("resourcetorebootdetails.reboot_req_status")).lower() == "true",
        "agent": agent or "installed",
        "agent_version": _str(s.get("agent_version")),
        # ManageEngine's own counts over every applicable type, for the drawer;
        # the dashboard's counted figures come from the patch rows.
        "me_missing": {"critical": _int(s.get("critical_patch_count")),
                       "important": _int(s.get("important_patch_count")),
                       "moderate": _int(s.get("moderate_patch_count")),
                       "low": _int(s.get("low_patch_count"))},
    }


def _computer_only(c, agent):
    """A machine ManageEngine knows but has never scanned for patches: no
    agent, an uninstalled one, or one that failed to install."""
    os_name = _str(c.get("os_name"))
    platform = _str(c.get("os_platform_name"))
    return {
        "resource_id": str(c.get("resource_id")), "name": _str(c.get("resource_name")),
        "fqdn": _str(c.get("fqdn_name")), "domain": _str(c.get("domain_netbios_name")),
        "branch": _str(c.get("branch_office_name")), "ip": _str(c.get("ip_address")),
        "os": os_name, "platform": platform, "kind": _kind(os_name, platform),
        "live": _int(c.get("computer_live_status")) == 1, "health": "unknown", "scan": "not scanned",
        "last_scan": None, "last_good_scan": None, "last_patched": None,
        "last_contact": _iso_ms(c.get("agent_last_contact_time")), "reboot_pending": False,
        "agent": agent, "agent_version": _str(c.get("agent_version")),
        "me_missing": {"critical": 0, "important": 0, "moderate": 0, "low": 0},
    }


def _install_error(p):
    """The install error on a missing patch, or None. ManageEngine reports a
    failed install as a MISSING patch carrying an error code and remark (its
    patch_status=Failed filter returns nothing); "already
    installed" remarks are not failures."""
    code = _str(p.get("install_error_code"))
    remark = _str(p.get("deployment_remarks"))
    if remark.startswith("dc.") or remark.lower().startswith("patch installed successfully") and "rolled back" not in remark.lower():
        remark = ""
    if code in ("", "-1", "0") and not remark:
        return None
    if remark and code not in ("", "-1", "0"):
        return f"{remark[:160]} (code {code})"
    return remark[:160] or f"install error code {code}"


def _patch(p):
    sev = SEVERITY.get(_str(p.get("severity")).lower(), "unrated")
    err = _install_error(p)
    return {
        "id": _str(p.get("patch_id")), "name": _str(p.get("patchname")),
        "description": _str(p.get("patch_description"))[:240],
        "kb": kb_of(p.get("patchname"), p.get("patch_description")),
        "bulletin": _str(p.get("bulletinid")), "vendor": _str(p.get("vendor_name")),
        "severity": sev, "type": _str(p.get("update_type")),
        "counted": False,
        "released": _iso_ms(p.get("patch_released_time")),
        "status": "failed" if err else "missing", "error": err,
        "approved": _str(p.get("patch_approval_status")).lower() == "approved",
    }


def _shaped_patch(p):
    row = _patch(p)
    row["counted"] = is_counted(row)
    return row


def _ring(t):
    """One automatic deployment (APD) task: the patch rings ("Ring 2 -
    Pilot - Thursday - Win"). Status 5 is read as suspended: every task in
    that state is plainly unused ("Spare ring - Thursday - Do Not", empty or
    test tasks). The other codes are not documented, so they are not labelled."""
    return {
        "id": _str(t.get("task_id")), "name": _str(t.get("task_name")),
        "platform": _str(t.get("os_platform_name")),
        "targets": _int(t.get("total_target")) if _str(t.get("total_target")).isdigit() else None,
        "policy_id": _str(t.get("template_id")),
        "suspended": _str(t.get("collection_status")) == "5",
        "created": _iso_ms(t.get("task_creation_time")),
        "modified": _iso_ms(t.get("task_modified_time")),
        "by": _str(t.get("first_name")),
    }


def fetch_rings(sess, calls):
    """The automatic deployment tasks, with their deployment policy names.
    Display only, and never a reason to refuse the pull: ManageEngine's list
    returns its first 25 tasks and redirects any paging parameter, so it
    can be short; `total` says by how much."""
    body = _get(sess, "/api/1.4/patch/apdTaskListdetails", calls=calls).get("message_response") or {}
    tasks = [_ring(t) for t in body.get("apdtasklistdetails") or []]
    # The policy list does page (28 policies, 25 a page unasked): read it all.
    # Without names the rings still show.
    try:
        pol = _legacy_pages(sess, "/patch/deploymentpolicies", "deploymentpolicies", calls)
    except ManageEngineError:
        pol = []
    names = {_str(x.get("template_id")): _str(x.get("template_name")) for x in pol}
    for t in tasks:
        t["policy"] = names.get(t.pop("policy_id"), "")
    total = _int(body.get("total")) or len(tasks)
    # OS rings ("Ring 1".."Ring 4", maintenance) first, then the third-party
    # schedule, suspended last.
    tasks.sort(key=lambda t: (t["suspended"], t["name"].lower().startswith("3rd party"), t["name"].lower()))
    return {"tasks": tasks, "total": total, "read": len(tasks)}


def _deployment(v):
    return {
        "id": str(v.get("collection_id")), "name": _str(v.get("collection_name")),
        "action": "uninstall" if "uninstall" in _str(v.get("config_label")).lower() else "install",
        "status": _str(v.get("status_label")).rsplit(".", 1)[-1].replace("_", " "),
        "platform": _str(v.get("os_platform_name")),
        "targets": _int(v.get("total_target_count")), "succeeded": _int(v.get("success_count")),
        "failed": _int(v.get("failed_count")),
        "pending": _int(v.get("yet_to_apply_count")) + _int(v.get("retry_inprogress_count")),
        "not_applicable": _int(v.get("not_applicable_count")),
        "created": _iso_ms(v.get("collection_creation_time")),
        "modified": _iso_ms(v.get("collection_modified_time")),
        "by": _str(v.get("modifieduser.first_name")) or _str(v.get("first_name")),
    }


def fetch():
    """The whole estate, or ManageEngineError. Read-only."""
    t0, calls = time.time(), [0]
    sess = _session()
    summary = (_get(sess, "/api/1.4/patch/summary", calls=calls).get("message_response") or {}).get("summary") or {}
    systems_raw = _legacy_pages(sess, "/patch/allsystems", "allsystems", calls)
    computers = _legacy_pages(sess, "/som/computers", "computers", calls)
    deployments = _legacy_pages(sess, "/patch/viewconfig", "viewconfig", calls)
    patches = {}
    for row in _dc_pages(sess, "/dcapi/threats/systemreport/patches", {"patch_status": "Missing"},
                         "systemreport", calls):
        rid = str(row.get("resource_id"))
        patches.setdefault(rid, []).extend(_shaped_patch(p) for p in row.get("patches") or [])
    try:
        rings = fetch_rings(sess, calls)
    except ManageEngineError as e:
        rings = {"tasks": [], "total": None, "read": 0, "problem": str(e)}

    agent_by_id = {str(c.get("resource_id")): AGENT.get(_int(c.get("installation_status")), "unknown")
                   for c in computers}
    seen = set()
    systems = []
    for s in systems_raw:
        rid = str(s.get("resource_id"))
        seen.add(rid)
        systems.append(_system(s, agent_by_id.get(rid)))
    for c in computers:
        rid = str(c.get("resource_id"))
        if rid not in seen:
            systems.append(_computer_only(c, agent_by_id.get(rid, "unknown")))
    if not systems:
        raise ManageEngineError("ManageEngine returned no machines; kept the previous pull")
    return {
        "systems": systems,
        "patches": patches,
        "deployments": sorted((_deployment(v) for v in deployments),
                              key=lambda d: d["modified"] or "", reverse=True),
        "rings": rings,
        "summary": {
            "missing": (summary.get("missing_patch_severity_summary") or {}),
            "patches": (summary.get("patch_summary") or {}),
            "systems": (summary.get("system_summary") or {}),
            "scans": (summary.get("patch_scan_summary") or {}),
            "automatic_tasks": (summary.get("apd_summary") or {}).get("number_of_apd_tasks"),
        },
        "calls": calls[0],
        "elapsed_s": round(time.time() - t0, 1),
    }


# ------------------------------------------------------------ CVE lookups

def lookup_cve(sess, cve, calls=None):
    """Which patches fix `cve`, with ManageEngine's own missing count each.
    [] when ManageEngine knows no patch for it (Microsoft and third-party
    apps on its catalogue only)."""
    rows = _dc_pages(sess, "/dcapi/threats/patches", {"cveids": cve}, "patches", calls)
    return [{"id": _str(p.get("patchid")), "name": _str(p.get("patchname")),
             "kb": kb_of(p.get("patchname"), p.get("patch_description"))
             or (f"KB{p['kb_number']}" if _str(p.get("kb_number")).isdigit() else None),
             "bulletin": _str(p.get("bulletinid")), "vendor": _str(p.get("vendor_name")),
             "missing": _int(p.get("missing_system_count")), "failed": _int(p.get("failed_system_count")),
             "installed": _int(p.get("installed_system_count"))} for p in rows]


def hosts_missing(data, patch_ids=(), kbs=()):
    """Servers whose missing or failed list holds any of these patches (by
    ManageEngine patch id) or KBs. Returns [(system, [patch rows])]."""
    ids, kbs = {str(i) for i in patch_ids if i}, {str(k).upper() for k in kbs if k}
    if not (ids or kbs):
        return []
    by_id = {s["resource_id"]: s for s in (data or {}).get("systems") or []}
    out = []
    for rid, rows in ((data or {}).get("patches") or {}).items():
        hit = [p for p in rows if p["id"] in ids or (p.get("kb") or "").upper() in kbs]
        if hit and rid in by_id:
            out.append((by_id[rid], hit))
    out.sort(key=lambda t: t[0]["name"].lower())
    return out


def resolve_cves(cves, data, lookups, *, max_age_s=20 * 3600, live=True, limit=60):
    """{cve: answer} for each CVE, looking up (when `live`) those whose stored
    answer is older than `max_age_s`. `lookups` is the stored dict, updated in
    place; returns (answers, looked_up, problem)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    looked, problem, sess, calls = 0, None, None, [0]
    for cve in cves:
        have = lookups.get(cve)
        fresh = False
        if have and have.get("at"):
            try:
                fresh = (now - datetime.datetime.fromisoformat(have["at"])).total_seconds() <= max_age_s
            except ValueError:
                fresh = False
        if fresh or not live or looked >= limit or problem:
            continue
        try:
            sess = sess or _session()
            patches = lookup_cve(sess, cve, calls)
        except ManageEngineError as e:
            problem = str(e)
            continue
        looked += 1
        lookups[cve] = {"at": now.isoformat(timespec="seconds"), "patches": patches}
        time.sleep(0.4)
    answers = {}
    for cve in cves:
        have = lookups.get(cve)
        if not have:
            continue
        if data is not None:
            hits = hosts_missing(data, [p["id"] for p in have["patches"]])
            # Kept with the lookup, so a page reading it later needs neither the
            # API nor the 15 MB patch cache.
            have["answer"] = {
                "checked_at": have["at"], "known": bool(have["patches"]),
                "kbs": sorted({p["kb"] for p in have["patches"] if p.get("kb")}),
                "servers": len(hits),
                "hosts": [s["fqdn"] or s["name"] for s, _rows in hits][:60],
                "failed": sum(1 for _s, rows in hits if any(p["status"] == "failed" for p in rows)),
            }
        if have.get("answer"):
            answers[cve] = have["answer"]
    return answers, looked, problem


if __name__ == "__main__":
    try:
        d = fetch()
    except ManageEngineError as e:
        sys.exit(str(e))
    from collections import Counter
    print(f"{len(d['systems'])} machines, {sum(len(v) for v in d['patches'].values())} missing/failed patch rows,"
          f" {len(d['deployments'])} deployment tasks, {d['calls']} calls in {d['elapsed_s']}s")
    print("kinds:", dict(Counter(s["kind"] for s in d["systems"])))
    print("agent:", dict(Counter(s["agent"] for s in d["systems"])))
