"""
ManageEngine Patch Manager Plus (Cloud) patch reader - READ-ONLY
=======================================================================

ServerOps' data-centre patch estate, via the BULK endpoints only. Two outputs:

  - rollup    : one record per outstanding patch (missing or failed on ≥1 device),
                with fleet-wide counts + severity + bulletin id. This is the
                "what to remediate across the estate" view.
  - inventory : one identity record per managed computer.

WHY BULK ONLY (important):
  There IS a per-device endpoint (patch/systemreport?resid=…) that gives per-machine
  patch state, but it's ONE CALL PER DEVICE. Sweeping the full device estate trips a hard
  Zoho IAM rate limit — `429 {"errorCode":"IAM0019","errorMsg":"Too many requests…"}`
  — which then throttles the account until it cools down. The bulk endpoints below
  are unaffected (a handful of calls) and give the rollup + inventory we need. If
  per-machine detail is added later it MUST be lazy/on-demand (one device at a time,
  when a user opens it), never a fleet sweep.

Endpoints used (all GET, read-only, on patch.manageengine.uk/api/1.4/):
  som/computers    -> managed device inventory
  patch/allpatches -> per-patch installed/missing/failed counts, severity, bulletin
  patch/summary    -> pre-computed KPI rollup (applicable/installed/missing + severity)

Product is Patch Manager Plus (scopes PatchManagerPlusCloud.*, see me_setup.py). The
corporate proxy breaks Zoho TLS, so every call goes DIRECT (session.trust_env=False),
verification still ON.

Standalone sanity check (safe, read-only):  python manage_engine.py
"""

import sys
import re
import time

try:
    import requests
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

from me_test import get_access_token

BASE = "https://patch.manageengine.uk"
API = "1.4"

PAGE = 100            # som/computers page size
PATCH_PAGE = 100      # allpatches page size (bulk, not per-device — rate-safe)
MAX_RETRIES = 3

# ManageEngine severity label -> the dashboard's pill buckets. allpatches exposes
# the human label as `s.name` ("Moderate") or `severity_name` ("dc.common.MODERATE").
SEV_MAP = {"CRITICAL": "critical", "IMPORTANT": "high", "MODERATE": "medium",
           "LOW": "low", "UNRATED": "low", "MINIMAL": "low"}


def _sess():
    s = requests.Session()
    s.trust_env = False          # bypass the corporate proxy (it breaks Zoho TLS)
    return s


def _days_ms(ms):
    try:
        ms = int(ms)
    except (TypeError, ValueError):
        return None
    return int((time.time() - ms / 1000) / 86400) if ms > 0 else None


def _sev(row):
    label = str(row.get("s.name") or row.get("pmseverity.name") or row.get("severity_name") or "")
    return SEV_MAP.get(label.replace("dc.common.", "").strip().upper(), "low")


def _get(sess, headers, path, params=None):
    """One GET with retry/backoff on 429 or transient error. None on hard failure."""
    url = f"{BASE}{path}"
    for attempt in range(MAX_RETRIES):
        try:
            r = sess.get(url, headers=headers, params=params or {}, timeout=45)
        except requests.exceptions.RequestException:
            if attempt == MAX_RETRIES - 1:
                return None
            time.sleep(1.5 * (attempt + 1))
            continue
        if r.status_code == 429:
            wait = int(r.headers.get("Retry-After") or (2 * (attempt + 1)))
            time.sleep(min(wait, 20))
            continue
        if r.status_code != 200:
            return None
        try:
            return r.json()
        except ValueError:
            return None
    return None


def _rows(body, key):
    if not isinstance(body, dict):
        return []
    mr = body.get("message_response") or {}
    rows = mr.get(key)
    return rows if isinstance(rows, list) else []


def _total(body):
    mr = (body or {}).get("message_response") or {}
    try:
        return int(mr.get("total"))
    except (TypeError, ValueError):
        return None


def _paginate(sess, headers, path, key, page_size):
    """Generic bulk pagination by page/pagelimit."""
    out, page = [], 1
    while True:
        body = _get(sess, headers, f"/api/{API}{path}", {"page": page, "pagelimit": page_size})
        rows = _rows(body, key)
        if not rows or (rows and isinstance(rows[0], dict) and "error" in rows[0]):
            break
        out.extend(rows)
        total = _total(body)
        if (total is not None and len(out) >= total) or len(rows) < page_size:
            break
        page += 1
    return out


def _short(name):
    return str(name or "").split(".")[0].strip().lower()


def _device_record(c):
    name = c.get("resource_name") or c.get("full_name") or c.get("fqdn_name") or str(c.get("resource_id"))
    os_name = c.get("os_name") or c.get("service_pack") or c.get("os_platform_name") or ""
    dept = c.get("branch_office_name") or c.get("location") or c.get("customer_name") or "ServerOps"
    last_contact = c.get("agent_last_contact_time")
    # computer_live_status: 1 = Live (online), 2 = Down (offline). Verified.
    offline = str(c.get("computer_live_status") or "").strip() == "2"
    names = {_short(c.get("resource_name")), _short(c.get("full_name")), _short(c.get("fqdn_name"))}
    return {
        "resource_id": c.get("resource_id"),      # needed for the lazy per-device report
        "name": name, "os": os_name, "dept": dept,
        "owner": c.get("owner") or c.get("full_name") or "",
        "ip": c.get("ip_address") or "",
        "match_names": sorted(n for n in names if n),
        "macs": [m.lower() for m in [c.get("mac_address")] if m],
        "last_contact": last_contact,
        "last_boot": c.get("agent_last_bootup_time"),
        "last_seen": _days_ms(last_contact),
        "offline": offline,
        "branch": c.get("branch_office_name") or "",
        "os_platform": c.get("os_platform_name") or "",
        "source": "manageengine",
    }


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _rollup_record(row):
    """One outstanding-patch rollup record from an allpatches row, or None if the
    patch has nothing outstanding (nothing missing and nothing failed)."""
    missing, failed = _int(row.get("missing")), _int(row.get("failed"))
    if missing <= 0 and failed <= 0:
        return None                                  # installed everywhere -> not actionable
    superseded = str(row.get("superceded_by") or "").strip()
    return {
        "patch_id": row.get("patch_id"),               # for the per-patch device drill-down
        "bulletin": row.get("bulletin_id") or "",
        "patch": row.get("patch_name") or row.get("patch_description") or "patch",
        "desc": row.get("patch_description") or "",
        "sev": _sev(row),
        "type": str(row.get("update_name") or "").strip() or "Other",
        "vendor": row.get("vendor_name") if row.get("vendor_name") not in ("--", None) else "",
        "missing": missing,
        "failed": failed,
        "installed": _int(row.get("installed")),
        "needs_reboot": _int(row.get("patch_noreboot")) == 0,   # 0 = a reboot is required
        "released_days": _days_ms(row.get("patch_released_time")),
        "superseded": superseded not in ("", "NA", "--"),
        "platform": row.get("platform_name") or "",
        "source": "manageengine",
    }


_DAY_RE = re.compile(r"\b(mon|tues|wednes|thurs|fri|satur|sun)day\b", re.I)


def _parse_day(name):
    m = _DAY_RE.search(name or "")
    return m.group(0).capitalize() if m else ""


def _cycle_category(name):
    n = (name or "").lower()
    if "3rd party" in n or "third party" in n:
        return "Third-party apps"
    if re.search(r"\bwk ?\d", n):
        return "Weekly rings (OS)"
    if "sql" in n:
        return "SQL"
    if "maintenance" in n or "dcc" in n:
        return "Maintenance"
    return "Other"


def _cycle_record(t):
    """One deployment-cycle (APD task) record from an apdTaskListdetails row."""
    name = t.get("task_name") or "cycle"
    tt = t.get("total_target")
    try:
        targets = int(tt)
    except (TypeError, ValueError):
        targets = None
    return {
        "name": name,
        "platform": t.get("os_platform_name") or "",
        "targets": targets,
        "day": _parse_day(name),
        "category": _cycle_category(name),
        "modified_days": _days_ms(t.get("task_modified_time")),
        "owner": t.get("first_name") or "",
        "task_id": t.get("task_id"),
        "template_id": t.get("template_id"),
        "source": "manageengine",
    }


def _all_cycles(sess, headers):
    """Automate-Patch-Deployment tasks = the patch cycles. One bulk call, rate-safe.
    Read-only (GET); we never touch the create/modify/suspend POST operations."""
    body = _get(sess, headers, f"/api/{API}/patch/apdTaskListdetails")
    rows = _rows(body, "apdtasklistdetails")
    return [_cycle_record(t) for t in rows]


def summary(sess=None, headers=None):
    """The pre-computed KPI rollup (patch/summary). Read-only, one call."""
    own = sess is None
    if own:
        token, _ = get_access_token()
        headers = {"Authorization": f"Zoho-oauthtoken {token}", "Accept": "application/json"}
        sess = _sess()
    body = _get(sess, headers, f"/api/{API}/patch/summary")
    mr = (body or {}).get("message_response") or {}
    return mr.get("summary") or {}


def _build():
    token, _ = get_access_token()
    headers = {"Authorization": f"Zoho-oauthtoken {token}", "Accept": "application/json"}
    sess = _sess()

    computers = _paginate(sess, headers, "/som/computers", "computers", PAGE)
    inventory = [_device_record(c) for c in computers]

    patches = _paginate(sess, headers, "/patch/allpatches", "allpatches", PATCH_PAGE)
    rollup = [r for r in (_rollup_record(p) for p in patches) if r]
    rollup.sort(key=lambda r: (r["missing"] + r["failed"]), reverse=True)

    cycles = _all_cycles(sess, headers)

    # Fleet-wide per-device patch state (rate-safe bulk). Enrich each device with its
    # missing/critical counts; keep the full per-device missing lists for drill-down.
    fleet = fetch_fleet_state(sess, headers)
    for d in inventory:
        st = fleet.get(str(d.get("resource_id")))
        c = (st or {}).get("counts") or {}
        d["missing_count"] = c.get("total")
        d["critical_count"] = c.get("critical")
        d["high_count"] = c.get("high")
    missing_total = sum((st["counts"]["total"]) for st in fleet.values())
    crit_total = sum((st["counts"]["critical"]) for st in fleet.values())
    not_approved = sum(1 for st in fleet.values() for m in st["missing"] if not m["approved"])

    # Per-ASSET patch records in the dashboard's shared shape (one row per missing/
    # failed patch per device) — same schema as ninja_patches, so ME rides the same
    # triage/search/modal machinery. Derived from the fleet feed: no extra API calls.
    records = []
    by_rid = {str(d.get("resource_id")): d for d in inventory if d.get("resource_id")}
    for rid, st in fleet.items():
        dev = by_rid.get(rid)
        if not dev:
            continue
        for m in st["missing"]:
            records.append({
                "asset": dev["name"], "os": dev["os"], "dept": dev["dept"],
                "patch": m["patch"], "cve": "", "sev": m["sev"],
                "status": "failed" if m.get("failing") else "missed",
                "type": m.get("type") or "Other",
                "age": m.get("released_days") or 0,
                "last_seen": dev["last_seen"] if dev["last_seen"] is not None else 999,
                "offline": dev["offline"],
                "error": "", "source": "manageengine",
                "bulletin": m.get("bulletin") or "",
            })

    extra = {
        "fleet": fleet,
        "records": records,
        "approval": {"missing_total": missing_total, "critical_total": crit_total,
                     "not_approved": not_approved, "all_approved": not_approved == 0},
    }
    return rollup, inventory, cycles, extra


def fetch_manageengine():
    """(rollup, inventory, cycles, extra) — the per-patch outstanding rollup, device
    inventory (enriched with per-device missing/critical counts), deployment cycles,
    and extra{fleet, approval}. fleet = {resource_id: {missing[], counts, approved_all}}."""
    return _build()


# affected_patch_status codes (per-device/per-patch endpoints): 201=Installed,
# 202=Missing, 206=Failed. We only act on missing/failed.
STATUS_MAP = {202: "missing", 206: "failed"}

# dcapi severity labels -> dashboard buckets (Important=high, Moderate=medium, Unrated=low).
DCAPI_SEV = {"CRITICAL": "critical", "IMPORTANT": "high", "MODERATE": "medium", "LOW": "low", "UNRATED": "low"}
_SEV_ORD = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def fetch_fleet_state(sess=None, headers=None):
    """Fleet-wide per-device patch state via /dcapi/threats/systemreport/patches — ~10
    bulk calls (pageLimit=100) for ALL devices, NOT one call per device. Returns
    {resource_id: {missing:[...], counts:{critical,high,medium,low,total}, approved_all}}.
    Only MISSING patches are kept (installed ones aren't actionable). Rate-safe."""
    own = sess is None
    if own:
        token, _ = get_access_token()
        headers = {"Authorization": f"Zoho-oauthtoken {token}", "Accept": "application/json"}
        sess = _sess()
    out, page = {}, 1
    while True:
        body = _get(sess, headers, "/dcapi/threats/systemreport/patches", {"page": page, "pageLimit": 100})
        if not isinstance(body, dict):
            break
        meta = body.get("metadata") or {}
        mr = body.get("message_response") or {}
        rows = next((v for v in mr.values() if isinstance(v, list)), []) if isinstance(mr, dict) else (mr if isinstance(mr, list) else [])
        if not rows:
            break
        for dev in rows:
            rid = str(dev.get("resource_id"))
            miss, counts, all_appr = [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}, True
            for p in dev.get("patches", []):
                if str(p.get("patch_status")) != "Missing":
                    continue
                sev = DCAPI_SEV.get(str(p.get("severity") or "").upper(), "low")
                counts[sev] += 1
                counts["total"] += 1
                approved = str(p.get("patch_approval_status") or "").lower() == "approved"
                if not approved:
                    all_appr = False
                miss.append({
                    "patch": p.get("patchname") or p.get("patch_description") or "patch",
                    "bulletin": p.get("bulletinid") or "",
                    "sev": sev,
                    "approved": approved,
                    "type": (p.get("update_type") or "").strip(),
                    "vendor": p.get("vendor_name") if p.get("vendor_name") not in ("--", None) else "",
                    "released_days": _days_ms(p.get("patch_released_time")),
                    "failing": p.get("install_error_code") not in (None, -1, "-1", "--", ""),
                })
            miss.sort(key=lambda m: (_SEV_ORD.get(m["sev"], 4), -(m["released_days"] or 0)))
            out[rid] = {"missing": miss, "counts": counts, "approved_all": all_appr}
        if page >= int(meta.get("totalPages") or 1):
            break
        page += 1
    return out


def fetch_device_report(host_name=None, resource_id=None):
    """ONE device's patch report — lazy/on-demand ONLY (never called in a loop; the
    fleet sweep tripped the IAM rate limit). Two GETs at most: an optional name
    lookup, then the device's systemreport.

    Returns {device, missing:[...], cycles:[...]} where `cycles` is the set of
    deployment cycles that have ACTUALLY deployed to this device (from the
    installed rows' collection_name) — the API has no direct membership listing,
    so deployment history is the honest proxy for "is this box in that cycle".
    """
    token, _ = get_access_token()
    headers = {"Authorization": f"Zoho-oauthtoken {token}", "Accept": "application/json"}
    sess = _sess()

    dev = None
    if not resource_id:
        if not host_name:
            return {"error": "no host_name or resource_id given"}
        # NB: the filter is ignored unless searchtype accompanies searchcolumn/searchvalue.
        body = _get(sess, headers, f"/api/{API}/som/computers",
                    {"searchtype": "resource_name", "searchcolumn": "resource_name",
                     "searchvalue": host_name, "pagelimit": 5})
        rows = _rows(body, "computers")
        # exact (case-insensitive) match first, else the single result if unambiguous
        exact = [c for c in rows if str(c.get("resource_name") or "").lower() == host_name.lower()]
        pick = exact[0] if exact else (rows[0] if len(rows) == 1 else None)
        if not pick:
            return {"error": f"no ManageEngine device matches '{host_name}'", "candidates": [c.get("resource_name") for c in rows[:5]]}
        resource_id = pick.get("resource_id")
        dev = _device_record(pick)

    out, page = [], 1
    while True:
        body = _get(sess, headers, f"/api/{API}/patch/systemreport",
                    {"resid": resource_id, "page": page, "pagelimit": 500})
        rows = _rows(body, "systemreport")
        if not rows or (isinstance(rows[0], dict) and "error" in rows[0]):
            break
        out.extend(rows)
        total = _total(body)
        if (total is not None and len(out) >= total) or len(rows) < 500:
            break
        page += 1

    missing, cycles = [], {}
    for r in out:
        if not isinstance(r, dict):
            continue
        coll = r.get("collection_name")
        if coll and coll != "--":
            c = cycles.setdefault(coll, {"cycle": coll, "deployments": 0, "last_remark": ""})
            c["deployments"] += 1
            rem = str(r.get("deploy_remarks") or "").strip()
            if rem and rem != "--":
                c["last_remark"] = rem
        if r.get("affected_patch_status") == 202:
            missing.append({
                "patch": r.get("patch_name") or r.get("bulletin_id") or "patch",
                "bulletin": r.get("bulletin_id") or "",
                "sev": _sev(r),
                "type": str(r.get("update_name") or "").strip() or "Other",
                "released_days": _days_ms(r.get("patch_released_time")),
                # a missing patch only gains a collection once its cycle creates the
                # deployment, so "--" here just means "not queued yet", not "never".
                "queued_in": coll if coll and coll != "--" else "",
            })
    missing.sort(key=lambda m: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(m["sev"], 4), -(m["released_days"] or 0)))
    return {
        "device": dev,
        "resource_id": resource_id,
        "missing": missing,
        "cycles": sorted(cycles.values(), key=lambda c: -c["deployments"]),
        "scanned_rows": len(out),
    }


def fetch_patch_devices(patch_id, cap=400):
    """ONE patch's affected devices via /api/1.4/patch/allpatchdetails?patchid= —
    lazy/on-demand (one patch at a time, paginated), NEVER in a loop. Returns the
    devices that are MISSING the patch, each stamped with the cycle that deploys it
    (collection_name, from deployment history) — so you can see who's exposed to a
    given patch/CVE and whether anything is scheduled to fix them. Read-only."""
    token, _ = get_access_token()
    headers = {"Authorization": f"Zoho-oauthtoken {token}", "Accept": "application/json"}
    sess = _sess()
    missing, failed, scanned, page = [], [], 0, 1
    while scanned < 5000:                              # hard safety bound on pagination
        body = _get(sess, headers, f"/api/{API}/patch/allpatchdetails",
                    {"patchid": patch_id, "page": page, "pagelimit": 100})
        rows = _rows(body, "allpatchdetails")
        if not rows or (isinstance(rows[0], dict) and "error" in rows[0]):
            break
        scanned += len(rows)
        for r in rows:
            st = STATUS_MAP.get(r.get("affected_patch_status"))   # 202 missing / 206 failed
            if not st:
                continue
            coll = r.get("collection_name")
            rec = {
                "device": r.get("resource_name") or r.get("managedcomputer.friendly_name") or str(r.get("resource_id")),
                "branch": r.get("branch_office_name") if r.get("branch_office_name") not in ("--", None) else "",
                "queued_in": coll if coll and coll != "--" else "",
                "remark": str(r.get("deploy_remarks") or "").replace("dc.db.", "") if st == "failed" else "",
            }
            (failed if st == "failed" else missing).append(rec)
        total = _total(body)
        if (total is not None and scanned >= total) or len(rows) < 100:
            break
        page += 1
    missing.sort(key=lambda m: (0 if m["queued_in"] else 1, m["device"]))
    return {"missing": missing[:cap], "missing_total": len(missing),
            "failed": failed[:cap], "failed_total": len(failed), "scanned": scanned}


def available():
    """True if the ManageEngine credentials are set up (keyring)."""
    try:
        import keyring
        from me_test import SERVICE
        return all(keyring.get_password(SERVICE, k) for k in ("client_id", "client_secret", "refresh_token"))
    except Exception:
        return False


if __name__ == "__main__":
    t0 = time.time()
    try:
        rollup, inventory, cycles, extra = fetch_manageengine()
    except SystemExit:
        raise
    except requests.exceptions.RequestException as e:
        sys.exit(f"Could not reach ManageEngine: {e}")
    off = sum(1 for d in inventory if d["offline"])
    ap = extra["approval"]
    print(f"Bulk pull in {time.time()-t0:.0f}s (rate-safe)")
    print(f"Inventory : {len(inventory)} devices, {off} offline")
    print(f"Rollup    : {len(rollup)} outstanding patches")
    print(f"Cycles    : {len(cycles)} deployment cycles")
    print(f"Fleet     : {ap['missing_total']} device-misses | {ap['critical_total']} critical | not-approved={ap['not_approved']} (all approved: {ap['all_approved']})")
    top = sorted(inventory, key=lambda d: -(d.get("critical_count") or 0))[:5]
    print("Top critical-exposure devices:")
    for d in top:
        print(f"  {d['name']:<22} crit={d.get('critical_count')} missing={d.get('missing_count')}")
