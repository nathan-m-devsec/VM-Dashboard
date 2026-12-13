"""
NinjaOne patch cycles - READ-ONLY
===============================================

Which patch policy each endpoint is on, and whether the policy's cycle is
actually landing. Display only: nothing here feeds the board.

NinjaOne's API does not expose a policy's patch settings (schedule, approvals,
delay): /v2/policies gives id, name and type only, and every per-policy read is
a 404. The schedule is in the name instead -- "UK - Windows Servers (Sunday
Night & Reboot) (Child)" -- so it is read from there, and what really happens
comes from the install history: /v2/queries/os-patch-installs, INSTALLED, from
the Patch Tuesday before last. That is two cycles, so a device that missed the
current one can be told from one that has not patched in two.

Two GETs on top of the device pull: the policy list and the installs (about
10-20k rows, read in pages). A failure here never costs the patch pull.
"""

import collections
import datetime as dt
import re

UTC = dt.timezone.utc

INSTALL_PAGES = 60          # x1000 rows; two cycles can be ~20k
SEEN_DAYS = 14              # "not patched" only counts devices Ninja has heard from lately
USUAL_SHARE = 0.3           # an install day or hour is "usual" when this share of installs share it

DAYS = "Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|Daily"
SCHEDULE = re.compile(rf"\(\s*({DAYS})(\s+night)?\s*(&\s*reboot)?\s*\)", re.I)
CLASS = {"WINDOWS_WORKSTATION": "Windows workstation", "WINDOWS_SERVER": "Windows server",
         "MAC": "Mac", "LINUX_WORKSTATION": "Linux workstation", "LINUX_SERVER": "Linux server",
         "MAC_SERVER": "Mac server"}


# ------------------------------------------------------------- Patch Tuesday

def patch_tuesday(year, month):
    """Second Tuesday of the month."""
    first = dt.date(year, month, 1)
    return first + dt.timedelta(days=(1 - first.weekday()) % 7 + 7)


def cycle_starts(today):
    """(this cycle's Patch Tuesday, the one before). A cycle runs from one
    Patch Tuesday to the next; on the day itself the new one has started."""
    pt = patch_tuesday(today.year, today.month)
    if today < pt:
        y, m = (today.year, today.month - 1) if today.month > 1 else (today.year - 1, 12)
        pt = patch_tuesday(y, m)
    y, m = (pt.year, pt.month - 1) if pt.month > 1 else (pt.year - 1, 12)
    return pt, patch_tuesday(y, m)


# ------------------------------------------------------------------ policies

def kind(name):
    """live | disabled | offline | test -- from the policy's name."""
    n = str(name or "").lower()
    if "patching disabled" in n:
        return "disabled"
    if "(offline)" in n:
        return "offline"
    if re.search(r"\btest\b", n):
        return "test"
    return "live"


def schedule(name):
    """'Sunday night, reboots' / 'Daily, reboots' / None when the name does not say."""
    m = SCHEDULE.search(str(name or ""))
    if not m:
        return None
    day = m.group(1).capitalize()
    return f"{day}{' night' if m.group(2) else ''}{', reboots' if m.group(3) else ''}"


def effective_policy(device):
    """(policy id, overridden?) -- a device-level policy beats the org role's."""
    if device.get("policyId"):
        return device["policyId"], True
    return device.get("rolePolicyId"), False


# --------------------------------------------------------------------- read

def _usual(slots):
    """The install day and hour most of a policy's installs share, each only
    when at least USUAL_SHARE of them do. Servers install at 02:00 any night;
    workstations on Wednesdays. Counted once per device per day, so one
    machine's twenty updates are one install. An hour of None is a record
    NinjaOne dated but did not time (exactly 00:00:00 UTC, ~13% of OS
    updates): it counts for the day, not the hour."""
    out = {}
    per_day = {(d, date): wd for d, date, wd, _ in slots}
    per_hour = {(d, date, h) for d, date, _, h in slots if h is not None}
    for key, values in (("day", list(per_day.values())), ("hour", [h for _, _, h in per_hour])):
        c = collections.Counter(values)
        if c:
            top, n = c.most_common(1)[0]
            if n / len(values) >= USUAL_SHARE:
                out[key] = top
    return out or None


def read(get, all_query, devices, now=None, counts=lambda r: True):
    """The stored payload, from the in-scope raw device records.

    `get(path, params)` and `all_query(path, params, cap)` are ninja_patches'
    paged GET helpers, passed in so tests can answer them. `counts(row)` says
    whether an install is a patch the cycle delivers: ninja_patches passes its
    OS-update test, so Defender definitions (daily), the removal tool, drivers
    and Store app updates do not make a device look patched."""
    now = now or dt.datetime.now(UTC)
    _, since = cycle_starts(now.date())
    pol = {p["id"]: p for p in (get("/v2/policies", {}) or []) if isinstance(p, dict) and "id" in p}
    rows = all_query("/v2/queries/os-patch-installs",
                     {"status": "INSTALLED", "installedAfter": since.isoformat()}, INSTALL_PAGES)
    ids = {d["id"] for d in devices}

    days = collections.defaultdict(set)       # device -> install dates (UTC)
    last = {}
    slots = collections.defaultdict(set)      # policy -> {(device, date, weekday, hour)}
    by_dev = {d["id"]: effective_policy(d)[0] for d in devices}
    counted = 0
    for r in rows:
        did, at = r.get("deviceId"), r.get("installedAt")
        if did not in ids or not at or str(r.get("status") or "").upper() != "INSTALLED" or not counts(r):
            continue
        counted += 1
        t = dt.datetime.fromtimestamp(float(at), UTC)
        days[did].add(t.date().isoformat())
        last[did] = max(last.get(did, 0), float(at))
        timed = (t.hour, t.minute, t.second) != (0, 0, 0)
        slots[by_dev.get(did)].add((did, t.date(), t.strftime("%a"), t.hour if timed else None))

    used = set(by_dev.values())
    policies = []
    for pid in used:
        p = pol.get(pid) or {"id": pid, "name": f"Policy {pid}" if pid else "No policy"}
        usual = _usual(slots.get(pid, ()))
        policies.append({"id": pid, "name": p.get("name") or "", "node_class": p.get("nodeClass") or "",
                         "parent": p.get("parentPolicyId"), "kind": kind(p.get("name")) if pid else "none",
                         "schedule": schedule(p.get("name")), "usual": usual})

    out = []
    for d in devices:
        pid, override = effective_policy(d)
        out.append({"name": d.get("systemName") or d.get("dnsName") or str(d.get("id")),
                    "node_class": d.get("nodeClass") or "", "policy_id": pid, "override": override,
                    "offline": bool(d.get("offline")), "last_contact": d.get("lastContact"),
                    "last_install": last.get(d["id"]), "days": sorted(days.get(d["id"], ()))})
    return {"since": since.isoformat(), "read": len(rows), "counted": counted, "short": len(rows) >= INSTALL_PAGES * 1000,
            "policies": policies, "devices": out}


# ------------------------------------------------------------------ summary

def _class(c):
    return CLASS.get(c, (c or "device").replace("_", " ").lower())


def summary(stored, now=None):
    """Per-policy cycle figures and the devices worth a look, worked out at
    read time so 'this cycle' follows the calendar, not the pull."""
    if not stored or not stored.get("devices"):
        return None
    now = now or dt.datetime.now(UTC)
    pt, prev = cycle_starts(now.date())
    pt_s, prev_s = pt.isoformat(), prev.isoformat()
    seen_cut = now.timestamp() - SEEN_DAYS * 86400
    pols = {p["id"]: p for p in stored.get("policies") or []}
    rows = {}
    flags = []
    for d in stored["devices"]:
        p = pols.get(d["policy_id"]) or {"id": d["policy_id"], "name": "No policy", "kind": "none",
                                         "node_class": "", "schedule": None, "usual": None}
        r = rows.setdefault(p["id"], {**p, "members": 0, "classes": collections.Counter(), "this": 0,
                                      "last": 0, "neither": 0, "last_install": None,
                                      "waves": collections.Counter(), "overrides": 0})
        r["members"] += 1
        r["classes"][_class(d["node_class"])] += 1
        r["overrides"] += bool(d["override"])
        this = any(x >= pt_s for x in d["days"])
        lastc = any(prev_s <= x < pt_s for x in d["days"])
        r["this"] += this
        r["last"] += lastc
        for x in {x for x in d["days"] if x >= pt_s}:
            r["waves"][x] += 1
        if d["last_install"]:
            r["last_install"] = max(r["last_install"] or 0, d["last_install"])
        seen = (d.get("last_contact") or 0) >= seen_cut

        reason = None
        if p["kind"] == "none":
            reason = "No patch policy"
        elif p["kind"] == "disabled":
            reason = "Patching disabled"
        elif p["kind"] == "offline":
            reason = "Offline policy: not patched"
        elif p.get("node_class") and d["node_class"] and p["node_class"] != d["node_class"]:
            reason = f"{_class(d['node_class']).capitalize()} on a {_class(p['node_class'])} policy"
        elif not this and not lastc and seen:
            # Only devices Ninja has heard from lately: one that has been off
            # for a month is a different conversation from one not patching.
            r["neither"] += 1
            reason = f"No installs since {prev.strftime('%d %b')}"
        if reason:
            flags.append({"name": d["name"], "node_class": _class(d["node_class"]), "policy": p["name"],
                          "reason": reason, "last_install": d["last_install"], "offline": d["offline"],
                          "last_contact": d.get("last_contact")})

    order = {"live": 0, "test": 1, "offline": 2, "disabled": 3, "none": 4}
    policies = []
    for r in rows.values():
        # The three biggest install days this cycle, in date order.
        top = sorted(r.pop("waves").items(), key=lambda x: -x[1])[:3]
        policies.append({**r, "classes": dict(r["classes"]),
                         "waves": [{"date": k, "devices": v} for k, v in sorted(top)]})
    policies.sort(key=lambda r: (order.get(r["kind"], 9), -r["members"], r["name"]))
    flags.sort(key=lambda f: (f["reason"].startswith("No installs"), f["policy"], f["name"].lower()))
    return {"patch_tuesday": pt_s, "previous": prev_s, "since": stored.get("since"), "read": stored.get("read"),
            "counted": stored.get("counted"),
            "short": stored.get("short"), "policies": policies, "flags": flags,
            "devices": len(stored["devices"])}
