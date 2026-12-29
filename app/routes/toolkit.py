"""One CVE's facts for the share card in its drawer (static/toolkit.js). It
carries no machine's name: the card is made to leave the board.

Which tools know each machine, the script's other half, is worked out on the
Coverage page from the rows it already holds.
"""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.matching import display_name
from app.db import get_session
from app.models import Cve, EpssScore, Finding, KevEntry
from app.routes.accents import _describe, _today

router = APIRouter()


def cve_card(session: Session, cve_id: str, *, today: date | None = None) -> dict | None:
    today = today or _today()
    cve = session.get(Cve, cve_id)
    if cve is None:
        return None
    kev = session.get(KevEntry, cve_id)
    epss = session.execute(select(EpssScore.score).where(EpssScore.cve_id == cve_id)
                           .order_by(EpssScore.as_of_date.desc()).limit(1)).scalar()
    seen, line = None, None
    for f in session.execute(select(Finding).where(Finding.cve_id == cve_id)).scalars():
        seen = max(seen, f.last_seen) if seen else f.last_seen
        line = line or (f.evidence or {}).get("product_line")
    return {
        "cve_id": cve_id, "product": line or display_name(cve.vendor, cve.product),
        "summary": _describe(cve.description), "cvss": cve.cvss_score, "epss": epss,
        "exploited": kev is not None, "ransomware": bool(kev and kev.known_ransomware),
        "due": kev.due_date.isoformat() if kev and kev.due_date else None,
        "days_left": (kev.due_date - today).days if kev and kev.due_date else None,
        "checked": seen.date().isoformat() if seen else None,
        "mock": settings.mock_inventory,
    }


@router.get("/api/cve-card/{cve_id}")
def cve_card_api(cve_id: str, session: Session = Depends(get_session)) -> dict:
    card = cve_card(session, cve_id.upper())
    if card is None:
        raise HTTPException(404, "This CVE is not held here")
    return card
