"""Reports -> Patch Tuesday's API. See app/core/patch_tuesday.py.

Read-only: the breakdowns are built by the refresh step (or the tab's button,
which starts it through /api/run/patch-tuesday like any other step).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core import patch_tuesday as pt
from app.db import get_session

router = APIRouter(prefix="/api/pt-report", tags=["patch-tuesday"])


@router.get("")
def months(session: Session = Depends(get_session)) -> dict:
    """Every month built, newest first."""
    return {"months": pt.listing(session), "start": pt.START}


@router.get("/{month_id}")
def month(month_id: str, session: Session = Depends(get_session)) -> dict:
    if pt.month_order(month_id) == (0, 0):
        raise HTTPException(400, "A month looks like 2026-Nov.")
    try:
        return pt.detail(session, month_id)
    except pt.PatchTuesdayError as exc:
        raise HTTPException(exc.status, str(exc)) from exc
