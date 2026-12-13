"""
Trend history + first-seen tracking
====================================

Two jobs, both local (no API calls, no new permissions):

1. FIRST-SEEN  - so "days outstanding / days failing" is the true age of an
   issue, not "days since the last attempt". NinjaOne resets a failed patch's
   timestamp on every retry, which would make a chronically-failing update look
   fresh. We remember the first date we ever saw each (source, status, KB, asset)
   and drop it once it's resolved, so a recurrence starts its clock fresh.

2. HISTORY     - one snapshot of headline counts per day, so the dashboard can
   show trends over time (failed installs trending up/down, exposure improving,
   reboots being cleared). Same-day refreshes update that day's point.

Stored in the cache/ folder alongside the other cached data.
"""

import re
import datetime
from collections import defaultdict

import cache


def _today():
    return datetime.date.today().isoformat()


def _key(p):
    if p.get("status") == "reboot":
        return f'{p.get("source")}|reboot|{p.get("asset")}'
    m = re.search(r"KB\d{5,}", p.get("patch", "") or "", re.I)
    # Ident preference: KB number, else the bulletin id (third-party patch names are
    # versioned installer filenames — npp.8.9.6.4.exe — so a version bump would reset
    # first-seen; the bulletin, e.g. TU-034, is stable across versions), else the name.
    ident = m.group(0).upper() if m else (p.get("bulletin") or p.get("patch") or "")
    return f'{p.get("source")}|{p.get("status")}|{ident}|{p.get("asset")}'


def enrich_first_seen(records, source):
    """Add first_seen + days_outstanding to each record, persisting per-source.

    The store is CARRIED FORWARD, not replaced. A key that's absent from this
    batch is kept, never dropped: a partial or failed vendor pull returns fewer
    records than reality, and that must not be mistaken for "these items were
    resolved" — dropping their first_seen would silently reset days_outstanding
    to 0 when they reappear, hiding items that have actually been outstanding for
    months (the exact number this tool exists to surface). Over-retaining a
    genuinely-resolved key is harmless: it isn't shown unless it recurs, and then
    its original date is the safe, higher-age answer. (A last-seen grace-prune to
    stop the store growing forever is a possible future refinement — noted, not
    needed for correctness.)
    """
    name = f"first_seen_{source}"
    _, old = cache.load(name)
    old = old or {}
    today = _today()
    today_d = datetime.date.fromisoformat(today)
    merged = dict(old)                  # carry everything forward — a partial fetch must not erase history
    for p in records:
        k = _key(p)
        fs = old.get(k, today)          # keep the original date if we've seen it before
        merged[k] = fs
        p["first_seen"] = fs
        try:
            p["days_outstanding"] = max(0, (today_d - datetime.date.fromisoformat(fs)).days)
        except Exception:
            p["days_outstanding"] = 0
    cache.save(name, merged)
    return records


def record_metric(source, metrics):
    """Merge one source's headline counts into today's history point."""
    _, hist = cache.load("history")
    hist = hist or []
    today = _today()
    entry = next((h for h in hist if h.get("date") == today), None)
    if not entry:
        entry = {"date": today}
        hist.append(entry)
    entry[source] = metrics
    hist = sorted(hist, key=lambda h: h.get("date", ""))[-400:]
    cache.save("history", hist)


# ---- "to raise" definition --------------------------------------------------
# (This is the only definition; no page mirrors it client-side.)
# A dated OS patch (missed or failed) is to-raise once past its Workplace IT cycle:
# Patch Tuesday (2nd Tue) -> rollout +9d -> + grace working days. Undated patches
# fall back to failed >= raise_after_days. Items annotated as handled (raised /
# risk-accepted / decom etc.) are excluded, same as the dashboard.
PATCH_CYCLE = {"rollout_offset": 9, "grace_working_days": 5}
ANN_SUPPRESS = {"raised", "risk_accepted", "in_progress", "pending_decom",
                "decommissioned", "rebuild", "done"}


def _patch_tuesday(y, m):
    d = datetime.date(y, m, 1)
    first_tue = d + datetime.timedelta(days=(1 - d.weekday()) % 7)
    return first_tue + datetime.timedelta(days=7)


def _add_working_days(d, n):
    while n > 0:
        d += datetime.timedelta(days=1)
        if d.weekday() < 5:
            n -= 1
    return d


def _behind_schedule(p, today):
    """True/False for a dated OS patch, None when the patch name carries no month."""
    m = re.search(r"(20\d\d)-(0[1-9]|1[0-2])", p.get("patch") or "")
    if not m:
        return None
    rollout = _patch_tuesday(int(m.group(1)), int(m.group(2))) + datetime.timedelta(days=PATCH_CYCLE["rollout_offset"])
    return today > _add_working_days(rollout, PATCH_CYCLE["grace_working_days"])


def _ann_suppressed(p, ann):
    m = re.search(r"KB\d{5,}", p.get("patch") or "", re.I)
    kb = ann.get(f"kb:{m.group(0).upper()}") if m else None
    asset = ann.get(f"asset:{p.get('asset')}")
    return bool((kb and kb.get("status") in ANN_SUPPRESS) or (asset and asset.get("status") in ANN_SUPPRESS))


def past_cycle(p, ann, today, raise_after_days=7):
    """One Ninja patch row: is it past the Workplace IT cycle (the "to raise"
    count)? The one rule, for the daily figure and for Posture's list of the
    rows behind it, so the two cannot disagree."""
    if p.get("status") not in ("missed", "failed") or _ann_suppressed(p, ann):
        return False
    behind = _behind_schedule(p, today)
    if behind is not None:
        return behind
    return p["status"] == "failed" and p.get("days_outstanding", p.get("age", 0)) >= raise_after_days


def on_ninja(patches, raise_after_days=7):
    """Call after building Ninja patches: enrich first-seen and snapshot counts."""
    enrich_first_seen(patches, "ninjaone")
    _, ann = cache.load("annotations")
    ann = ann or {}
    today = datetime.date.today()
    by = {"missed": 0, "failed": 0, "reboot": 0}
    to_raise = 0
    critical = 0
    for p in patches:
        if p["status"] in by:
            by[p["status"]] += 1
        if past_cycle(p, ann, today, raise_after_days):
            to_raise += 1
        if p["status"] in ("missed", "failed") and p.get("sev") == "critical":
            critical += 1
    record_metric("ninja", {**by, "to_raise": to_raise, "critical": critical})
    return patches


def _r7_agg(assets):
    """The exposure/coverage numbers one snapshot records, from assets in hand.

    Shape is fixed by the history already on disk -- every key here appears in
    rows going back to June, and adding or renaming one would silently split the
    trend lines on the Reports page into a before and an after.

    `agentless` is stored rather than derived because a reader of the raw history
    should not have to know that assets minus with_agent is the definition.
    """
    with_agent = sum(1 for a in assets if a.get("has_agent"))
    return {
        "assets": len(assets),
        "with_agent": with_agent,
        "agentless": len(assets) - with_agent,
        "critical_findings": sum(a.get("critical_vulns") or 0 for a in assets),
        "severe_findings": sum(a.get("severe_vulns") or 0 for a in assets),
        "exploited": sum(1 for a in assets if (a.get("exploits") or 0) > 0),
        "risk": sum(int(a.get("risk_score") or 0) for a in assets),
    }


def _drop_empty_rapid7_points():
    _, hist = cache.load("history")
    bad = [h for h in hist or [] if (h.get("rapid7") or {}).get("assets") == 0]
    if not bad:
        return
    for h in bad:
        h.pop("rapid7", None)
    cache.save("history", hist)


def on_rapid7(assets):
    """Call after fetching Rapid7 assets: snapshot exposure/coverage counts.

    UK-scoped: one tenant, so `by_region` carries the single EU entry. It is kept
    (rather than dropped) so history written before the US tenant was removed still
    reads back without a shape change.
    No new API calls - derived from the assets already pulled.

    An empty estate is a failed pull, never a real one, and is not recorded:
    a source that writes 0 assets (a revoked key, say) would drop the trend
    lines to zero. Points like that already in
    the history are dropped when a real one is recorded."""
    if not assets:
        return assets
    _drop_empty_rapid7_points()
    overall = _r7_agg(assets)
    by_region = {}
    for inst in ("eu",):
        sub = [a for a in assets if a.get("instance") == inst]
        if sub:
            by_region[inst] = _r7_agg(sub)
    by_type = defaultdict(list)
    for a in assets:
        by_type[host_type(a)].append(a)
    record_metric("rapid7", {**overall, "by_region": by_region,
                             "by_type": {t: _r7_agg(sub) for t, sub in by_type.items()}})
    record_hosts(assets)
    return assets


# ---- per-asset snapshots ---------------------------------------
# The daily history holds totals, so "critical findings fell by 300" could not
# say whether hosts were patched or simply left the estate with their findings.
# One small row per asset per day answers it: compare two days host by host.
# Retain host snapshots for HOST_SNAP_DAYS days.
HOST_SNAP_DAYS = 100
# Row layout, fixed for the life of the file: name, critical, severe, all
# findings, exploits, host type.
_H_NAME, _H_CRIT, _H_SEV, _H_ALL, _H_EXP, _H_TYPE = range(6)
ESTATE_METRICS = {"critical": _H_CRIT, "severe": _H_SEV, "all": _H_ALL}


def _host_key(a):
    """The console's asset id; the short host name when there is none."""
    rid = a.get("rapid7_id")
    if rid not in (None, ""):
        return str(rid)
    return "h:" + re.split(r"[.:]", str(a.get("host_name") or a.get("ip") or "").strip().lower())[0]


def _host_row(a):
    return [a.get("host_name") or a.get("ip") or "", int(a.get("critical_vulns") or 0),
            int(a.get("severe_vulns") or 0), int(a.get("total_vulns") or 0),
            int(a.get("exploits") or 0), host_type(a)]


def record_hosts(assets, day=None):
    """Store today's per-asset counts. An empty pull is never a snapshot."""
    if not assets:
        return
    _, snaps = cache.load("host_snapshots")
    snaps = dict(snaps or {})
    snaps[day or _today()] = {_host_key(a): _host_row(a) for a in assets}
    keep = sorted(snaps)[-HOST_SNAP_DAYS:]
    cache.save("host_snapshots", {d: snaps[d] for d in keep})


def _short_name(name):
    return re.split(r"[.:]", str(name or "").strip().lower())[0]


def estate_change(snaps, days=None, retired=frozenset(), today=None):
    """What moved the findings between two days, host by host.

    For each metric: the start, minus findings on assets that left (split by
    whether Freshservice marks them retired), plus findings on new assets,
    minus the net fall on assets present both days, plus the net rise on them,
    equals the end. Per host the change is net: a host with five fixed and
    three new reads as two fewer, because Rapid7 gives counts, not which.

    A host that re-registered (a reinstalled agent or a rebuild gets a new
    console asset id) would read as one asset leaving and another arriving,
    and its findings would be counted twice, once each way. 3-4 do so on most
    days. An asset that left and one that arrived are paired
    when they are the only ones with that short name on each side, and are
    counted on their own ("moved"), never as fixed: a new record may not be
    fully assessed yet, so its lower count is not proof of patching."""
    dates = sorted(snaps or {})
    if len(dates) < 2:
        return {"ready": False, "dates": dates, "first": dates[0] if dates else None}
    end = dates[-1]
    if days and days < 99999:
        target = (datetime.date.fromisoformat(end) - datetime.timedelta(days=days)).isoformat()
        start = next((d for d in dates if d >= target), dates[0])
        if start == end:
            start = dates[-2]
    else:
        start = dates[0]
    a, b = snaps[start], snaps[end]
    gone = [k for k in a if k not in b]
    new = [k for k in b if k not in a]
    stay = [k for k in a if k in b]
    moved = _reregistered(a, b, gone, new)              # [(old key, new key)]
    if moved:
        old_keys, new_keys = {o for o, _ in moved}, {n for _, n in moved}
        gone = [k for k in gone if k not in old_keys]
        new = [k for k in new if k not in new_keys]
    is_retired = {k: _short_name(a[k][_H_NAME]) in retired for k in gone}

    def host(row, **extra):
        return {"name": row[_H_NAME], "type": row[_H_TYPE], "critical": row[_H_CRIT],
                "severe": row[_H_SEV], "all": row[_H_ALL], "exploits": row[_H_EXP], **extra}

    metrics = {}
    for m, i in ESTATE_METRICS.items():
        diffs = [b[k][i] - a[k][i] for k in stay]
        metrics[m] = {
            "start": sum(r[i] for r in a.values()),
            "end": sum(r[i] for r in b.values()),
            "gone_retired": sum(a[k][i] for k in gone if is_retired[k]),
            "gone_unseen": sum(a[k][i] for k in gone if not is_retired[k]),
            "new_assets": sum(b[k][i] for k in new),
            "moved_before": sum(a[o][i] for o, _ in moved),
            "moved_after": sum(b[n][i] for _, n in moved),
            "fixed": -sum(d for d in diffs if d < 0),
            "added": sum(d for d in diffs if d > 0),
            "hosts_fixed": sum(1 for d in diffs if d < 0),
            "hosts_added": sum(1 for d in diffs if d > 0),
        }
    changed = []
    for k in stay:
        if a[k][_H_CRIT:_H_EXP] != b[k][_H_CRIT:_H_EXP]:
            changed.append(host(b[k], before={m: a[k][i] for m, i in ESTATE_METRICS.items()}))
    return {
        "ready": True, "start": start, "end": end, "dates": dates,
        "assets": {"start": len(a), "end": len(b), "gone": len(gone),
                   "retired": sum(1 for k in gone if is_retired[k]), "new": len(new),
                   "moved": len(moved)},
        "metrics": metrics,
        "gone": [host(a[k], retired=is_retired[k]) for k in gone],
        "new": [host(b[k]) for k in new],
        "moved": [host(b[n], before={m: a[o][i] for m, i in ESTATE_METRICS.items()})
                  for o, n in moved],
        "changed": changed,
    }


def _reregistered(a, b, gone, new):
    """Pairs (old key, new key) of one host under two console asset ids: the
    only asset that left with that short name, and the only one that arrived
    with it. Names held by several assets on one side stay unpaired, because
    which record replaced which cannot be told."""
    def by_name(snap, keys):
        out = {}
        for k in keys:
            out.setdefault(_short_name(snap[k][_H_NAME]), []).append(k)
        return out
    left, came = by_name(a, gone), by_name(b, new)
    return [(left[n][0], came[n][0]) for n in left
            if n and len(left[n]) == 1 and len(came.get(n, ())) == 1]


# Rapid7's own os_type, folded to the three words the board uses. Recorded so
# "what is the trend on endpoints?" has a per-type series to answer from: every
# earlier snapshot is estate-wide only, so the split starts from the first
# refresh after this, and anything reading it must say so rather than imply a
# longer history. Rapid7's field rather than the board's OS/name classifier
# (app/core/software_hostkind) because this module cannot import the host app,
# and a stored series must keep one definition for its whole life.
_TYPE = {"workstation": "endpoint", "server": "server", "domain controller": "server"}


def host_type(asset) -> str:
    return _TYPE.get(str(asset.get("os_type") or "").strip().lower(), "other")
