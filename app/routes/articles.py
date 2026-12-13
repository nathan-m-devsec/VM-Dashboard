"""The article check's API. See app/core/article_check.py.

POST to start a check (it spends money, so the CSRF guard covers it); GET to
list them and to poll one while it runs.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core import article_check
from app.core.bodylimit import bounded
from app.db import get_session

router = APIRouter(prefix="/api/articles", tags=["articles"])


def _call(fn, *args, **kwargs) -> dict:
    try:
        return fn(*args, **kwargs)
    except article_check.CheckError as exc:
        raise HTTPException(exc.status, str(exc)) from exc


@router.get("")
def listing(session: Session = Depends(get_session)) -> dict:
    """Every check, newest first, for the whole team; and today's allowance."""
    return article_check.listing(session)


@router.post("", status_code=202)
def start(payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """Body: {"url": "..."} or {"text": "...", "title": "..."}."""
    if not isinstance(payload, dict):
        raise HTTPException(400, "Send a JSON object.")
    return _call(article_check.start, session,
                 url=bounded("The link", payload.get("url"), 2000),
                 text=bounded("The article's text", payload.get("text"), 200_000),
                 title=bounded("The title", payload.get("title"), 300))


@router.get("/{check_id}")
def one(check_id: int, session: Session = Depends(get_session)) -> dict:
    return _call(article_check.get, session, check_id)


@router.delete("/{check_id}")
def remove(check_id: int, session: Session = Depends(get_session)) -> dict:
    """Take a check off the list: its owner, or someone on the unlimited list."""
    return _call(article_check.delete, session, check_id)
