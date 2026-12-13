"""
NinjaOne (EU) patch-state reader - READ-ONLY
============================================

Builds the three patch states the dashboard shows, from confirmed cloud fields:
  - pending reboot : device.os.needsReboot == true                 (per device)
  - missed         : /v2/queries/os-patches      status APPROVED / PENDING
  - failed         : /v2/queries/os-patch-installs status FAILED

Joins device id -> name / OS / organisation / last-contact. Paginated + capped.
Read-only throughout (GET only); token comes from ninja_auth.get_token().

Standalone sanity check (safe):  python ninja_patches.py
"""

import sys
import time

import ninja_cycles
import uk_scope

try:
    import requests
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

from ninja_auth import get_token, BASE

# NinjaOne OS-patch severities -> the dashboard's pill buckets
SEV_MAP = {"CRITICAL": "critical", "IMPORTANT": "high", "MODERATE": "medium",
           "LOW": "low", "OPTIONAL": "low", "RECOMMENDED": "medium", "UNRATED": "low"}

# Reboot-cause attribution. A Windows OS update forces a restart (hard-coded in
# the Workplace IT deadline policy), so when a machine's pending reboot is for one of
# these we can say so and name the update. Driver/app/component installs and a
# stale CBS "pending reboot" flag are NOT attributable to a named update.
OS_UPDATE_TYPES = {
    "SECURITY_UPDATES", "CRITICAL_UPDATES", "UPDATES", "UPDATE_ROLLUPS",
    "FEATURE_PACKS", "SERVICE_PACKS",
}
# KBs that ship via Windows Update but do NOT drive a restart - they otherwise
# masquerade as OS updates (confirmed against live data) and would mislabel a
# machine's reboot cause. MSRT in particular installs monthly and never reboots.
NON_REBOOT_KBS = {
    "KB890830",   # Malicious Software Removal Tool (monthly, no reboot)
    "KB2267602",  # Defender antivirus signature update
}
# Safety bound on the per-reboot-device install-history lookups (read-only GETs).
REBOOT_DETAIL_CAP = 300


def _sev(s):
    return SEV_MAP.get(str(s or "").upper(), "low")


def _days(ts):
    return int((time.time() - ts) / 86400) if ts else None


def _get(headers, path, params):
    r = requests.get(f"{BASE}{path}", headers=headers, params=params, timeout=60)
    r.raise_for_status()
    return r.json()


def _all_devices(headers, page=1000, cap=50):
    """Device list paginates by `after` = last id seen."""
    out, after, pages = [], 0, 0
    while pages < cap:
        batch = _get(headers, "/v2/devices-detailed", {"pageSize": page, "after": after})
        if not isinstance(batch, list) or not batch:
            break
        out.extend(batch)
        after = batch[-1]["id"]
        pages += 1
        if len(batch) < page:
            break
    return out


def _all_query(headers, path, params=None, page=1000, cap=100):
    """Query endpoints paginate by cursor and return {results, cursor}."""
    out, cursor, pages = [], None, 0
    base = dict(params or {}); base["pageSize"] = page
    while pages < cap:
        p = dict(base)
        if cursor:
            p["cursor"] = cursor
        body = _get(headers, path, p)
        results = (body.get("results") if isinstance(body, dict) else body) or []
        out.extend(results)
        cur = body.get("cursor") if isinstance(body, dict) else None
        cursor = cur.get("name") if isinstance(cur, dict) else cur
        pages += 1
        if len(results) < page or not cursor:
            break
    return out


def _orgs(headers):
    try:
        data = _get(headers, "/v2/organizations", {"pageSize": 1000})
        return {o["id"]: o.get("name", "") for o in data} if isinstance(data, list) else {}
    except Exception:
        return {}


def _short(name):
    """Bare hostname for cross-tool matching: lowercase, drop DNS suffix."""
    return str(name or "").split(".")[0].strip().lower()


def _is_os_update(p):
    """True if this install record is a real OS update that drives a restart."""
    kb = str(p.get("kbNumber") or "").upper()
    if kb in NON_REBOOT_KBS:
        return False
    name = str(p.get("name") or "")
    if "Security Intelligence Update" in name or "Defender Antivirus" in name:
        return False
    if str(p.get("type") or "").upper() in OS_UPDATE_TYPES:
        return True
    # Some Windows quality/security updates report an UNSPECIFIED type but are real
    # OS updates, e.g. "Security Update for Microsoft Windows (KB5094135)".
    if kb.startswith("KB") and "Security Update for Microsoft Windows" in name:
        return True
    return False


def _is_driver(p):
    """Driver/firmware install. In Ninja these live under 'OS patches' too, but they
    only *request* a restart (Ninja: 'Can request a restart'), they don't force one."""
    if str(p.get("type") or "").upper() == "DRIVER_UPDATES":
        return True
    name = str(p.get("name") or "")
    return "Driver" in name or "Firmware" in name


def _reboot_installs(headers, device_id, last_boot):
    """Installs since last boot that a pending restart would finish, split into:
      - os_updates : Windows OS/security/.NET updates  -> FORCE a restart
      - drivers    : driver/firmware updates           -> only REQUEST a restart
    Each is a list (newest first) of {kb, name, installed_at, age_h}. Both empty
    means Ninja recorded nothing since boot (the reboot may be a Windows Update it
    didn't install). Read-only; failures degrade to empty.
    """
    try:
        installs = _get(headers, f"/v2/device/{device_id}/os-patch-installs", {})
    except requests.exceptions.RequestException:
        return [], []
    if not isinstance(installs, list):
        return [], []
    boot = last_boot or 0
    os_ups, drivers = [], []
    for p in installs:
        if str(p.get("status") or "").upper() != "INSTALLED":
            continue
        when = p.get("installedAt") or 0
        if when <= boot:                       # installed before the last boot => already applied
            continue
        rec = {
            "kb": p.get("kbNumber") or "",
            "name": p.get("name") or "update",
            "installed_at": when,
            "age_h": int((time.time() - when) / 3600),
        }
        if _is_os_update(p):
            os_ups.append(rec)
        elif _is_driver(p):
            drivers.append(rec)
    os_ups.sort(key=lambda x: x["installed_at"], reverse=True)
    drivers.sort(key=lambda x: x["installed_at"], reverse=True)
    return os_ups, drivers


def _build(headers):
    orgs = _orgs(headers)
    devices = _all_devices(headers)

    # UK-only scope. NinjaOne's EU instance holds the whole Workplace IT estate,
    # including the US and Canadian workstations, so they are dropped here --
    # at collection, so every view, export and trend downstream is UK by
    # construction rather than by a filter someone could switch off.
    #
    # The excluded hostnames are kept and returned. They are the only record
    # that these machines exist: once the cache is filtered, a US device and a
    # device NinjaOne has never seen look identical, and the console sweeps
    # (vulnerability-shaped, not asset-shaped) still need to tell them apart.
    # See uk_scope.filter_sweep.
    def _org_of(d):
        return orgs.get(d.get("organizationId"), "")

    out_of_region = sorted({
        n
        for d in devices if not uk_scope.in_scope(_org_of(d))
        for n in ((d.get("match_names") or [])
                  + [uk_scope.short(d.get("systemName")), uk_scope.short(d.get("dnsName"))])
        if n
    })
    devices = [d for d in devices if uk_scope.in_scope(_org_of(d))]

    dev = {}
    identities = []
    for d in devices:
        os_ = d.get("os") or {}
        name = d.get("systemName") or d.get("dnsName") or str(d.get("id"))
        dev[d["id"]] = {
            "name": name,
            "os": os_.get("name") or "",
            "dept": orgs.get(d.get("organizationId"), "") or f"org {d.get('organizationId')}",
            "last_seen": _days(d.get("lastContact")),
            "needs_reboot": bool(os_.get("needsReboot")),
            "last_boot": os_.get("lastBootTime"),
            "offline": bool(d.get("offline")),
        }
        # identity + inventory record (matching keys for coverage join, plus inventory fields)
        names = {_short(d.get("systemName")), _short(d.get("dnsName"))}
        identities.append({
            "name": name,
            "dns": d.get("dnsName") or "",
            "match_names": sorted(n for n in names if n),
            "macs": [m.lower() for m in (d.get("macAddresses") or [])],
            "owner": d.get("lastLoggedInUser") or "",
            "os": os_.get("name") or "",
            "node_class": d.get("nodeClass") or "",
            "last_boot": os_.get("lastBootTime"),     # epoch - for uptime (hour precision)
            "last_contact": d.get("lastContact"),     # epoch - precise last-seen
            "last_seen": _days(d.get("lastContact")),  # days - used by coverage view
            "needs_reboot": bool(os_.get("needsReboot")),
            "offline": bool(d.get("offline")),
            "org": dev[d["id"]]["dept"],
        })

    records = []

    def _type(t):
        t = str(t or "").strip()
        if not t:
            return "Other"
        return t.replace("_", " ").title()   # SECURITY_UPDATES -> "Security Updates"

    def rec(dv, patch, sev, status, age, ptype="", error=""):
        return {
            "asset": dv["name"], "os": dv["os"], "dept": dv["dept"],
            "patch": patch, "cve": "", "sev": sev, "status": status, "type": ptype,
            "age": age if age is not None else 0,
            "last_seen": dv["last_seen"] if dv["last_seen"] is not None else 999,
            "offline": dv.get("offline", False),
            "error": error, "source": "ninjaone",
        }

    # pending reboot - per device flag; age = days since last boot (how long it's waited).
    # Attribute the cause: an OS update (forces a restart, name it) vs unknown
    # (driver/app install or a stale servicing flag - not tied to a named update).
    reboot_lookups = 0
    for did, dv in dev.items():
        if not dv["needs_reboot"]:
            continue
        os_ups, drivers = [], []
        if reboot_lookups < REBOOT_DETAIL_CAP:
            os_ups, drivers = _reboot_installs(headers, did, dv["last_boot"])
            reboot_lookups += 1
        if os_ups:
            cause, label = "os_update", "OS update — will force-restart"
        elif drivers:
            cause, label = "driver", "Driver/firmware — can request a restart"
        else:
            cause, label = "unknown", "Reboot pending — update not identified by Ninja"
        r = rec(dv, label, "", "reboot", _days(dv["last_boot"]) or 0, "Reboot")
        r["reboot_cause"] = cause
        r["reboot_updates"] = os_ups
        r["reboot_drivers"] = drivers
        records.append(r)

    # missed - approved/pending OS patches not yet installed (REJECTED excluded)
    for p in _all_query(headers, "/v2/queries/os-patches"):
        if str(p.get("status") or "").upper() not in ("APPROVED", "PENDING"):
            continue
        dv = dev.get(p.get("deviceId"))
        if dv:
            records.append(rec(dv, p.get("name") or "OS patch", _sev(p.get("severity")), "missed", _days(p.get("timestamp")), _type(p.get("type"))))

    # failed - failed install attempts (status filter passed to bound the history table)
    for p in _all_query(headers, "/v2/queries/os-patch-installs", {"status": "FAILED"}):
        if str(p.get("status") or "").upper() != "FAILED":
            continue
        dv = dev.get(p.get("deviceId"))
        if dv:
            patch = p.get("kbNumber") or p.get("name") or "OS patch"
            err = str(p.get("errorCode") or p.get("result") or p.get("error") or "")
            records.append(rec(dv, patch, _sev(p.get("severity")), "failed", _days(p.get("timestamp")), _type(p.get("type")), err))

    # Patch cycles: which policy each device is on and whether its cycle is
    # landing (ninja_cycles). Display only, and never at the pull's expense.
    try:
        cycles = ninja_cycles.read(
            lambda path, params: _get(headers, path, params),
            lambda path, params, cap: _all_query(headers, path, params, cap=cap),
            devices, counts=_is_os_update)
    except Exception as e:                      # noqa: BLE001 - shown on the page, pull kept
        cycles = {"problem": f"{type(e).__name__}: {str(e)[:200]}", "devices": [], "policies": []}

    return records, identities, out_of_region, cycles


def fetch_ninja_patches():
    """Patch-state records only (back-compatible)."""
    return _build({"Authorization": f"Bearer {get_token()}"})[0]


def fetch_ninja_inventory():
    """Patch records, device identities, the out-of-region hostnames dropped,
    and the patch cycles.

    Four outputs from a single device pull. The third is the UK-scope exclusion
    roster -- see uk_scope for why it has to be recorded rather than recomputed.
    """
    return _build({"Authorization": f"Bearer {get_token()}"})


if __name__ == "__main__":
    try:
        recs = fetch_ninja_patches()
    except requests.exceptions.HTTPError as e:
        sys.exit(f"NinjaOne returned: {e.response.status_code} - {e.response.text[:300]}")
    except requests.exceptions.RequestException as e:
        sys.exit(f"Could not reach NinjaOne: {e}")
    from collections import Counter
    c = Counter(r["status"] for r in recs)
    print(f"Pulled {len(recs)} patch records: reboot={c['reboot']}, missed={c['missed']}, failed={c['failed']}")
    for status in ("reboot", "missed", "failed"):
        s = next((r for r in recs if r["status"] == status), None)
        if s:
            print(f"  sample {status}: {s['asset']} | {s['patch']} | sev={s['sev']} | age={s['age']}d | dept={s['dept']}")
