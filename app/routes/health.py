"""/healthz - per-source freshness, not just {"ok": true}.

The Collection Health tile renders straight from this. A stale source has to be
visible, because a feed that quietly stopped is indistinguishable from a quiet
week unless something says so.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_session
from app.models import AdvisoryCoverage, Source

router = APIRouter()

# How long a source may go unrun before the tile calls it stale.
STALE_AFTER = timedelta(hours=26)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def age_label(last_run_at: datetime | None, now: datetime) -> str:
    if last_run_at is None:
        return "never run"
    delta = now - last_run_at
    if delta < timedelta(minutes=2):
        return "just now"
    if delta < timedelta(hours=1):
        return f"{int(delta.total_seconds() // 60)}m ago"
    if delta < timedelta(days=1):
        return f"{int(delta.total_seconds() // 3600)}h ago"
    return f"{delta.days}d {int(delta.seconds // 3600):02d}h ago"


def on_demand_sources() -> set[str]:
    """Feeds that run only when there is work for them, so going unrun is not
    going stale: "NVD history for newly matched products" may not run for
    days, and the Freshness page would otherwise call the feeds stale."""
    from app.collectors import nvd, redhat

    return {c.name for module in (nvd, redhat) for c in vars(module).values()
            if isinstance(c, type) and getattr(c, "ON_DEMAND", False)}


def source_health(session: Session) -> list[dict]:
    now = _utcnow()
    rows = session.execute(select(Source).order_by(Source.lane, Source.name)).scalars()
    on_demand = on_demand_sources()
    out = []
    for s in rows:
        # A source switched off for want of a key is not stale - it is absent,
        # and deliberately so. Flagging it red every run trains the reader to
        # ignore the colour, which is the only thing making a real failure
        # visible. A failed run of an on-demand feed still counts.
        stale = s.last_status != "disabled" and (
            s.last_status != "ok"
            or (s.name not in on_demand and (
                s.last_run_at is None or (now - s.last_run_at) > STALE_AFTER))
        )
        out.append(
            {
                "name": s.name,
                "lane": s.lane,
                "kind": s.kind,
                "url": s.url,
                "auth_kind": s.auth_kind,
                "enabled": s.enabled,
                "last_run_at": s.last_run_at,
                "last_status": s.last_status,
                "last_error": s.last_error,
                "last_item_count": s.last_item_count,
                "age_label": age_label(s.last_run_at, now),
                "stale": stale,
            }
        )
    return out


def unwired_vendors(session: Session) -> list[dict]:
    rows = session.execute(
        select(AdvisoryCoverage)
        .where(AdvisoryCoverage.feed_wired.is_(False))
        .order_by(AdvisoryCoverage.footprint_count.desc())
    ).scalars()
    return [
        {
            "vendor": r.vendor,
            "footprint_label": r.footprint_label,
            "footprint_count": r.footprint_count,
            "notes": r.notes,
        }
        for r in rows
    ]


@router.get("/healthz")
def healthz(session: Session = Depends(get_session)) -> dict:
    sources = source_health(session)
    unwired = unwired_vendors(session)
    degraded = sum(1 for s in sources if s["stale"])

    from app.jobs.morning import SCHEDULED_JOB_NAME as SCHEDULED_JOB
    from app.jobs.run_all import catchup_due, last_successful_run

    # Asked about the job the SCHEDULER actually runs, not the pipeline. These
    # defaulted to "pipeline" while app/main.py was changed to schedule the
    # morning refresh, so health would have reported catch-up as not needed on
    # the strength of a pipeline run that covered six of the eight stages --
    # the scheduler and the health check disagreeing in a way nobody would see
    # until the data was quietly old.
    last_run = last_successful_run(SCHEDULED_JOB)
    due, why = catchup_due(SCHEDULED_JOB)

    return {
        # A degraded source does not make the app unhealthy - it makes the
        # collection unhealthy, and the tile is where that belongs.
        "ok": True,
        "last_successful_run": last_run,
        "last_run_age_hours": (
            round((_utcnow() - last_run).total_seconds() / 3600, 1) if last_run else None
        ),
        # False means nothing runs on its own, so a growing last_run_age_hours
        # is expected rather than a scheduler fault.
        "auto_refresh": settings.auto_refresh,
        "catchup_due": due,
        "catchup_reason": why,
        "checked_at": _utcnow(),
        "mock_inventory": settings.mock_inventory,
        "sources": sources,
        "degraded": degraded,
        "unwired_vendors": [u["vendor"] for u in unwired],
    }
