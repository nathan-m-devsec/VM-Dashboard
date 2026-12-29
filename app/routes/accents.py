"""/api/kev-calendar and /api/spotlight: the known-exploited list by day, and
the one threat to look at first. Read from what the board already computed."""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import links
from app.db import get_session
from app.models import Action, Confidence, Cve, EpssScore, Finding, FindingState, KevEntry, Source
from app.routes.threats import epss_pct

router = APIRouter()

WEEKS = 52
SHOWN_CVES = 5
KEV_SOURCES = ("CISA KEV", "VulnCheck KEV")
DESCRIPTION_CHARS = 180
HISTORY_DAYS = 30
ESTATE = {"corporate": "Corporate estate", "product": "Product estate"}
_PREAMBLE = re.compile(
    r"^(?:#+\s*[^\n]*?:\s*|In the Linux kernel, the following vulnerability has been resolved:\s*)",
    re.IGNORECASE)

# Open on our hosts: the same definition as report.kev_exposure.
_OPEN_ON_US = (Finding.state == FindingState.OPEN.value,
               Finding.confidence == Confidence.VULNERABLE.value)


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _patch_tuesday(year: int, month: int) -> date:
    first = date(year, month, 1)
    return first + timedelta(days=(1 - first.weekday()) % 7 + 7)


def _patch_tuesdays(start: date, end: date) -> list[date]:
    out, year, month = [], start.year, start.month
    while (year, month) <= (end.year, end.month):
        day = _patch_tuesday(year, month)
        if start <= day <= end:
            out.append(day)
        year, month = (year + 1, 1) if month == 12 else (year, month + 1)
    return out


def _collected_to(session: Session) -> tuple[date | None, str | None]:
    """The last day the list is known to cover, and how that is known.

    A source row keeps only its latest run, so a failed run today says nothing
    about last week's good one: the newest entry held then stands as the lower
    bound ("entries"). None only when nothing has ever arrived."""
    ran = session.execute(select(func.max(Source.last_run_at)).where(
        Source.name.in_(KEV_SOURCES), Source.last_status == "ok")).scalar()
    if ran:
        return ran.date(), "source"
    newest = session.execute(select(func.max(KevEntry.date_added))).scalar()
    return (newest, "entries") if newest else (None, None)


def kev_calendar(session: Session, *, today: date | None = None) -> dict:
    today = today or _today()
    start = today - timedelta(days=today.weekday(), weeks=WEEKS - 1)
    collected, basis = _collected_to(session)
    ours = set(session.execute(select(Finding.cve_id).where(*_OPEN_ON_US)).scalars())

    by_day: dict[date, list[str]] = {}
    for cve, added in session.execute(
            select(KevEntry.cve_id, KevEntry.date_added)
            .where(KevEntry.date_added >= start, KevEntry.date_added <= today)):
        by_day.setdefault(added, []).append(cve)

    days = []
    for day in sorted(by_day):
        # Ours first, so the few that are named include the ones that matter.
        cves = sorted(by_day[day], key=lambda c: (c not in ours, c))
        days.append({"date": day.isoformat(), "count": len(cves), "cves": cves[:SHOWN_CVES],
                     "ours": [c for c in cves if c in ours]})
    return {
        "start": start.isoformat(),
        "end": today.isoformat(),
        "today": today.isoformat(),
        "collected_to": collected.isoformat() if collected else None,
        "collected_basis": basis,
        "days": days,
        "patch_tuesdays": [d.isoformat() for d in _patch_tuesdays(start, today)],
        "total": sum(d["count"] for d in days),
        "ours_total": sum(len(d["ours"]) for d in days),
    }


def _describe(text: str | None, limit: int = DESCRIPTION_CHARS) -> str | None:
    t = " ".join(_PREAMBLE.sub("", (text or "").strip()).split())
    if len(t) <= limit:
        return t or None
    at = t.rfind(" ", 0, limit)
    if at < limit * 0.6:
        at = limit - 1
    return t[:at].rstrip(" ,;:.-–—(") + "…"


def _featured(session: Session) -> tuple[str | None, str | None]:
    # Action ids are the ranking score.py wrote them in (wall.queue).
    cve = session.execute(
        select(Finding.cve_id).select_from(Action)
        .join(Finding, Finding.id == Action.finding_id)
        .where(Action.state == "open", Action.priority == "P1", *_OPEN_ON_US)
        .order_by(Action.id).limit(1)).scalar()
    if cve:
        return cve, "p1"
    cve = session.execute(
        select(Finding.cve_id).join(KevEntry, KevEntry.cve_id == Finding.cve_id)
        .where(*_OPEN_ON_US)
        .order_by(Finding.score.desc(), Finding.cve_id).limit(1)).scalar()
    return (cve, "kev") if cve else (None, None)


def spotlight(session: Session, *, today: date | None = None) -> dict:
    today = today or _today()
    cve_id, reason = _featured(session)
    if not cve_id:
        assessed = session.execute(select(Finding.id).limit(1)).scalar() is not None
        return {"spotlight": None, "assessed": assessed}

    cve = session.get(Cve, cve_id)
    kev = session.get(KevEntry, cve_id)
    estates = [
        {"plane": plane, "label": ESTATE.get(plane, plane), "hosts": int(hosts or 0)}
        for plane, hosts in session.execute(
            select(Finding.plane, func.sum(Finding.asset_count))
            .where(Finding.cve_id == cve_id, *_OPEN_ON_US)
            .group_by(Finding.plane).order_by(Finding.plane))
    ]
    history = session.execute(
        select(EpssScore.as_of_date, EpssScore.score).where(EpssScore.cve_id == cve_id)
        .order_by(EpssScore.as_of_date.desc()).limit(HISTORY_DAYS)).all()[::-1]
    latest = history[-1].score if history else None

    named = " ".join(x for x in (kev.vendor, kev.product) if x) if kev else ""
    if not named and cve:
        named = " ".join(x for x in (cve.vendor, cve.product) if x)
    cisa = bool(kev and kev.source == "cisa")
    due = kev.due_date if cisa else None

    return {"assessed": True, "spotlight": {
        "cve_id": cve_id,
        "reason": reason,
        "product": named.replace("_", " ") or None,
        "description": _describe((cve.description if cve else None) or (kev.name if kev else None)),
        "hosts": sum(e["hosts"] for e in estates),
        "estates": estates,
        "cvss": cve.cvss_score if cve else None,
        "cvss_source": cve.cvss_source if cve else None,
        "epss": latest,
        "epss_pct": epss_pct(latest) if latest is not None else None,
        "on_kev": kev is not None,
        "due_date": due.isoformat() if due else None,
        "overdue_days": (today - due).days if due and due < today else None,
        "ransomware": bool(kev and kev.known_ransomware),
        "url": links.best(cve_id,
                          advisory_id=cve.advisory_id if cve else None,
                          advisory_url=cve.advisory_url if cve else None,
                          vendor=cve.vendor if cve else None,
                          on_kev=cisa),
        "history": [{"date": d.isoformat(), "score": s, "pct": epss_pct(s)} for d, s in history],
    }}


@router.get("/api/kev-calendar")
def kev_calendar_api(session: Session = Depends(get_session)) -> dict:
    return kev_calendar(session)


@router.get("/api/spotlight")
def spotlight_api(session: Session = Depends(get_session)) -> dict:
    return spotlight(session)
