"""/api/ai - AI attack vectors, AI incidents, and the live AI intel lane.

Scope is narrow on purpose: new attack vectors introduced by AI, and AI
security incidents in the wild. Not AI governance, not posture management.

The vectors and incidents are curated, sourced, real events (seed/ai_content.py).
The third block is live: whatever the ai_intel lane collected this run. Both are
labelled so nobody has to guess which is which.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Disposition, Item, ItemDisposition, Referral, Source
from seed.ai_content import INCIDENTS, SOURCES, VECTORS, with_sources
from seed.mock_assets import SEEDED_REFERRALS

# Demo rows an older database may still hold: never shown as real referrals.
SEEDED_REFERRAL_TITLES = frozenset(t for t, *_ in SEEDED_REFERRALS)


def real_referrals():
    """Referral rows that are not the old demo seed."""
    return select(Referral).where(Referral.title.not_in(sorted(SEEDED_REFERRAL_TITLES)))

router = APIRouter()

REFERRAL_STATES = {
    "open": {"label": "Open", "cls": "c-unk1"},
    "no_response": {"label": "No response", "cls": "c-bad"},
    "acknowledged": {"label": "Acknowledged", "cls": "c-plain"},
    "actioned": {"label": "Actioned", "cls": "c-good"},
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@router.get("/api/ai/vectors")
def vectors() -> list[dict]:
    return with_sources(VECTORS)


@router.get("/api/ai/incidents")
def incidents() -> list[dict]:
    return with_sources(INCIDENTS)


@router.get("/api/ai/live/total")
def live_total(session: Session = Depends(get_session)) -> dict:
    """How many items the ai_intel lane holds, so the page can say "the 25
    highest-scoring of N" rather than present its cap as the count."""
    n = session.execute(
        select(func.count()).select_from(ItemDisposition).where(ItemDisposition.lane == "ai_intel")
    ).scalar() or 0
    newest = session.execute(
        select(func.max(Item.published_at)).join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .where(ItemDisposition.lane == "ai_intel")
    ).scalar()
    return {"total": n, "newest": newest}


@router.get("/api/ai/live")
def live(session: Session = Depends(get_session),
         limit: int = Query(25, ge=1, le=500)) -> list[dict]:
    """What the ai_intel lane actually collected. This lane never drops."""
    rows = session.execute(
        select(Item, ItemDisposition, Source)
        .join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .join(Source, Source.id == Item.source_id)
        .where(ItemDisposition.lane == "ai_intel")
        .order_by(ItemDisposition.score.desc(), Item.published_at.desc())
        .limit(limit)
    ).all()

    return [
        {
            "title": item.title,
            "url": item.url,
            "summary": (item.summary or "")[:400],
            "cve_id": item.cve_id,
            "source": source.name,
            "matched_on": disp.reason,
            "disposition": disp.disposition,
            "actioned": disp.disposition == Disposition.ACTIONED.value,
            "published_at": item.published_at,
        }
        for item, disp, source in rows
    ]


@router.get("/api/ai/referrals")
def referrals(session: Session = Depends(get_session)) -> list[dict]:
    """Raised to owning teams. Advisory only - nothing here chases anyone."""
    now = _utcnow()
    rows = session.execute(real_referrals().order_by(Referral.raised_at.desc())).scalars()
    out = []
    for r in rows:
        meta = REFERRAL_STATES.get(r.state, REFERRAL_STATES["open"])
        out.append(
            {
                "title": r.title,
                "team": r.team,
                "state": r.state,
                "state_label": meta["label"],
                "state_cls": meta["cls"],
                "raised_at": r.raised_at,
                "age_days": max((now - r.raised_at).days, 0) if r.raised_at else 0,
            }
        )
    return out


@router.get("/api/ai/sources")
def sources() -> list[dict]:
    return [{"key": k, "name": n, "url": u} for k, (n, u) in SOURCES.items()]
