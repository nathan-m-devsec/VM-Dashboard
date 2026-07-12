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
import cache


def _today():
    return datetime.date.today().isoformat()


def _key(p):
    if p.get("status") == "reboot":
        return f'{p.get("source")}|reboot|{p.get("asset")}'
    m = re.search(r"KB\d{5,}", p.get("patch", "") or "", re.I)
    # Ident preference: KB number, else the bulletin id (ManageEngine patch names are
    # versioned installer filenames — npp.8.9.6.4.exe — so a version bump would reset
    # first-seen; the bulletin, e.g. TU-034, is stable across versions), else the name.
    ident = m.group(0).upper() if m else (p.get("bulletin") or p.get("patch") or "")
    return f'{p.get("source")}|{p.get("status")}|{ident}|{p.get("asset")}'


def enrich_first_seen(records, source):
    """Add first_seen + days_outstanding to each record, persisting per-source."""
    name = f"first_seen_{source}"
    _, old = cache.load(name)
    old = old or {}
    today = _today()
    today_d = datetime.date.fromisoformat(today)
    new = {}
    for p in records:
        k = _key(p)
        fs = old.get(k, today)          # keep the original date if we've seen it before
        new[k] = fs
        p["first_seen"] = fs
        try:
            p["days_outstanding"] = max(0, (today_d - datetime.date.fromisoformat(fs)).days)
        except Exception:
            p["days_outstanding"] = 0
    cache.save(name, new)               # only current keys persist; resolved ones drop out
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


# ---- "to raise" definition — MUST mirror isRaise() in dashboard.html ----------
# A dated OS patch (missed or failed) is to-raise once past its IT Ops cycle:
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
        if p["status"] in ("missed", "failed") and not _ann_suppressed(p, ann):
            behind = _behind_schedule(p, today)
            if behind is True:
                to_raise += 1
            elif behind is None and p["status"] == "failed" and p.get("days_outstanding", p.get("age", 0)) >= raise_after_days:
                to_raise += 1
        if p["status"] in ("missed", "failed") and p.get("sev") == "critical":
            critical += 1
    record_metric("ninja", {**by, "to_raise": to_raise, "critical": critical})
    return patches


def on_manageengine(rollup, records=None):
    """Call after building the ManageEngine data: daily snapshot of headline counts,
    plus per-asset first-seen enrichment when the per-asset records are supplied
    (from the dcapi fleet feed) — giving ME the same true days-outstanding as Ninja.
    No IT-Ops raise rule here: ServerOps runs its own deployment cycles."""
    if records:
        enrich_first_seen(records, "manageengine")
    missed = sum(int(r.get("missing") or 0) for r in rollup)
    failed = sum(int(r.get("failed") or 0) for r in rollup)
    crit_patches = sum(1 for r in rollup if r.get("sev") == "critical")
    record_metric("manageengine", {"missed": missed, "failed": failed,
                                    "critical": crit_patches, "patches": len(rollup)})
    return rollup


def _r7_agg(items):
    """Headline exposure figures for a set of Rapid7 assets."""
    total = len(items)
    with_agent = sum(1 for a in items if a.get("has_agent"))
    return {
        "assets": total,
        "with_agent": with_agent,
        "agentless": total - with_agent,
        "exploited": sum(1 for a in items if (a.get("exploits") or 0) > 0),
        "critical_findings": sum(int(a.get("critical_vulns") or 0) for a in items),
        "severe_findings": sum(int(a.get("severe_vulns") or 0) for a in items),
        "risk": sum(int(a.get("risk_score") or 0) for a in items),
    }


def on_rapid7(assets):
    """Call after fetching Rapid7 assets: snapshot exposure/coverage counts, overall
    and split by region (EU/US), so the reports can trend each instance over time.
    No new API calls — derived from the assets already pulled."""
    overall = _r7_agg(assets)
    by_region = {}
    for inst in ("eu", "us"):
        sub = [a for a in assets if a.get("instance") == inst]
        if sub:
            by_region[inst] = _r7_agg(sub)
    record_metric("rapid7", {**overall, "by_region": by_region})
    return assets
