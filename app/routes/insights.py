"""Four pictures drawn from what the board already holds.

  /api/deadlines      each open known-exploited CVE against CISA's date (Queue)
  /api/software-map   products by machines, coloured by their worst CVE (Software)
  /api/feed-history   whether each feed was read, day by day (Collection)
  /api/kev-pace       this quarter's exploited list against last year's (Posture)

The fifth, a CVE's reach, is drawn from /api/cve/<id>/hosts, which already has it.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from statistics import median

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.confidence import CveView, _asset_verdict
from app.core.matching import display_name
from app.db import get_session
from app.jobs.score import UNKNOWN_STATES
from app.models import Confidence, Cve, EpssScore, Finding, FindingState, KevEntry, Source, SourceRun
from app.routes.accents import _collected_to, _today
from app.routes.software import _aggregate, _inventory_signature, product_key, vendor_key
from app.routes.threats import _counted, _plane_index

router = APIRouter()

CRITICAL_CVSS = 9.0
PACE_DAYS = 91                      # thirteen whole weeks, so weekends balance
_UNKNOWN = {s.value for s in UNKNOWN_STATES}


# --------------------------------------------------------------- deadlines

def deadlines(session: Session, *, today: date | None = None) -> dict:
    today = today or _today()
    by_cve: dict[str, list[Finding]] = defaultdict(list)
    for f in session.execute(select(Finding).where(
            Finding.cve_id.in_(select(KevEntry.cve_id)))).scalars():
        if _counted(f):
            by_cve[f.cve_id].append(f)

    newest = (select(EpssScore.cve_id, func.max(EpssScore.as_of_date).label("d"))
              .where(EpssScore.cve_id.in_(by_cve)).group_by(EpssScore.cve_id).subquery())
    epss = dict(session.execute(select(EpssScore.cve_id, EpssScore.score).join(
        newest, (EpssScore.cve_id == newest.c.cve_id) & (EpssScore.as_of_date == newest.c.d))).all())

    rows, undated = [], []
    for cve_id, findings in by_cve.items():
        kev, cve = session.get(KevEntry, cve_id), session.get(Cve, cve_id)
        line = next((x for f in findings if (x := (f.evidence or {}).get("product_line"))), None)
        row = {
            "cve_id": cve_id,
            "product": line or (display_name(cve.vendor, cve.product) if cve else cve_id),
            "hosts": sum(f.asset_count or 0 for f in findings),
            "planes": sorted(f.plane for f in findings),
            "days_open": max((today - f.first_seen.date()).days for f in findings),
            "epss_score": epss.get(cve_id),
            "list": kev.source,
            "ransomware": bool(kev.known_ransomware),
            "added": kev.date_added.isoformat() if kev.date_added else None,
            "due": kev.due_date.isoformat() if kev.due_date else None,
            "days_left": (kev.due_date - today).days if kev.due_date else None,
        }
        (rows if kev.due_date else undated).append(row)
    rows.sort(key=lambda r: (r["due"], -r["hosts"], r["cve_id"]))
    # Overdue runs to today; whether a machine is still affected was last looked
    # at on `checked`, and anything patched since is not known here yet.
    checked = max((f.last_seen for fs in by_cve.values() for f in fs), default=None)
    return {"today": today.isoformat(), "checked": checked.date().isoformat() if checked else None, "rows": rows, "undated": undated,
            "overdue": sum(r["days_left"] < 0 for r in rows)}


# ------------------------------------------------------------ software map

_MAP_MEMO: dict = {}


def _affected_products(session: Session, findings: list[Finding]) -> dict[tuple, list[Finding]]:
    """Which installed products each open vulnerable finding is really on: one
    advisory names several, and only those a version puts below the fix count.
    A finding resting on Rapid7's word alone has no version to go by, so it
    counts against every installed product it names."""
    out: dict[tuple, list[Finding]] = defaultdict(list)
    for f in findings:
        cve = session.get(Cve, f.cve_id)
        if cve is None:
            continue
        view = CveView(cve_id=cve.cve_id, vendor=cve.vendor, product=cve.product,
                       fixed_versions=cve.fixed_versions, cvss_score=cve.cvss_score,
                       affected_ranges=cve.affected_ranges, redhat=cve.redhat_record,
                       description=cve.description)
        seen: dict[tuple, bool | None] = {}
        named, hit = set(), set()
        for a in _plane_index(session, f.plane).for_cve(view):
            key = (vendor_key(a.vendor), product_key(a.product))
            named.add(key)
            if key in hit:
                continue
            # The verdict reads these fields and no others that differ by host.
            sig = (a.vendor, a.product, a.version, a.os_release)
            if sig not in seen:
                seen[sig] = _asset_verdict(a, view)
            if seen[sig]:
                hit.add(key)
        for key in hit or named:
            out[key].append(f)
    return out


def software_map(session: Session) -> dict:
    findings = session.execute(
        select(Finding).where(Finding.state == FindingState.OPEN.value)).scalars().all()
    key = id(session.get_bind())
    sig = (tuple(_inventory_signature(session)),
           tuple((f.id, f.confidence, f.last_seen) for f in findings),
           session.execute(select(func.count()).select_from(KevEntry)).scalar())
    hit = _MAP_MEMO.get(key)
    if hit and hit[0] == sig:
        return hit[1]

    kev = set(session.execute(select(KevEntry.cve_id)).scalars())
    cvss = dict(session.execute(select(Cve.cve_id, Cve.cvss_score)).all())
    affected = _affected_products(session, [f for f in findings if _counted(f)])
    unsure = _affected_products(session, [f for f in findings if f.confidence in _UNKNOWN])
    products, _ = _aggregate(session, False)
    out = []
    for pk, p in products.items():
        cves = {f.cve_id for f in affected.get(pk, [])}
        exploited = sorted(cves & kev)
        doubt = {f.cve_id for f in unsure.get(pk, [])} - cves
        out.append({
            "vendor": p["vendor"], "product": p["product"], "hosts": len(p["hosts"]),
            "cves": len(cves), "exploited": exploited, "unknown": len(doubt),
            "state": ("exploit" if exploited
                      else "critical" if any((cvss.get(c) or 0) >= CRITICAL_CVSS for c in cves)
                      else "other" if cves else "none" if doubt else "clear"),
        })
    out.sort(key=lambda r: (-r["hosts"], r["product"].lower()))
    answer = {"products": out}
    _MAP_MEMO[key] = (sig, answer)
    return answer


# ------------------------------------------------------------ feed history

_WORST = {"error": 2, "partial": 1, "ok": 0}


def feed_history(session: Session, days: int = 60, *, today: date | None = None) -> dict:
    today = today or _today()
    start = today - timedelta(days=days - 1)
    runs: dict[str, dict[date, tuple]] = defaultdict(dict)
    simulated: set[date] = set()

    def note(name, at, status, items):
        # Several runs in a day: the last one speaks for it, because a feed
        # that failed at 6 and was read at 9 was read that day.
        held = runs[name].get(at.date())
        if held is None or at >= held[0]:
            runs[name][at.date()] = (at, status, items)

    for r in session.execute(select(SourceRun).where(
            SourceRun.ran_at >= datetime.combine(start, datetime.min.time()))).scalars():
        note(r.source, r.ran_at, r.status, r.item_count)
        if r.simulated:
            simulated.add(r.ran_at.date())
    first = session.execute(select(func.min(SourceRun.ran_at))).scalar()

    feeds, off = [], []
    sources = session.execute(select(Source).order_by(Source.name)).scalars().all()
    for s in sources:
        # The run each feed remembers itself, from before runs were recorded.
        if s.last_run_at and s.last_status in _WORST:
            note(s.name, s.last_run_at, s.last_status, s.last_item_count)
            first = min(first, s.last_run_at) if first else s.last_run_at
    for s in sources:
        if s.last_status == "disabled":
            off.append(s.name)
        elif s.last_run_at or s.name in runs:
            got = {d.isoformat(): {"status": v[1], "items": v[2]}
                   for d, v in sorted(runs[s.name].items()) if d >= start}
            feeds.append({"name": s.name, "days": got, "error": s.last_error,
                          "last_run": max(runs[s.name]).isoformat() if runs[s.name] else None})
    return {
        "start": start.isoformat(), "end": today.isoformat(),
        # Before this day nothing was recorded: not the same as not read.
        "since": first.date().isoformat() if first else None,
        "simulated": [min(simulated).isoformat(), max(simulated).isoformat()] if simulated else None,
        "feeds": feeds, "off": off,
    }


# ---------------------------------------------------------------- kev pace

def _year_before(day: date) -> date:
    try:
        return day.replace(year=day.year - 1)
    except ValueError:                      # 29 February
        return day.replace(year=day.year - 1, day=28)


def kev_pace(session: Session) -> dict:
    """CISA's list only: VulnCheck's is optional, and switching it on mid-year
    would look like a surge in attacks."""
    end, _ = _collected_to(session)
    entries = session.execute(select(KevEntry.date_added, KevEntry.due_date).where(
        KevEntry.source == "cisa", KevEntry.date_added.is_not(None))).all()
    if not end or not entries:
        return {"ready": False, "end": None}
    earliest = min(a for a, _ in entries)

    def window(to: date) -> dict | None:
        since = to - timedelta(days=PACE_DAYS - 1)
        if since < earliest:
            return None                     # not enough history: unknown, not zero
        got = [(a, d) for a, d in entries if since <= a <= to]
        allowed = [(d - a).days for a, d in got if d]
        return {"from": since.isoformat(), "to": to.isoformat(), "added": len(got),
                "allowed_days": median(allowed) if allowed else None}

    weeks = [end - timedelta(weeks=w) for w in range(52, -1, -1)]
    line = [(w, window(w), window(_year_before(w))) for w in weeks]
    return {
        "ready": True, "end": end.isoformat(), "days": PACE_DAYS,
        "now": window(end), "before": window(_year_before(end)),
        "series": [{"date": w.isoformat(), "now": a and a["added"], "before": b and b["added"]}
                   for w, a, b in line],
    }


@router.get("/api/deadlines")
def deadlines_api(session: Session = Depends(get_session)) -> dict:
    return deadlines(session)


@router.get("/api/software-map")
def software_map_api(session: Session = Depends(get_session)) -> dict:
    return software_map(session)


@router.get("/api/feed-history")
def feed_history_api(session: Session = Depends(get_session),
                     days: int = Query(60, ge=7, le=120)) -> dict:
    return feed_history(session, days)


@router.get("/api/kev-pace")
def kev_pace_api(session: Session = Depends(get_session)) -> dict:
    return kev_pace(session)
