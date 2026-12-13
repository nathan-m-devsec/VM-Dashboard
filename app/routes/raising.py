"""The "raising to" matrix's API. See app/core/raising.py.

GETs read; a save or restore is a POST, so the CSRF guard covers it.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core import raising
from app.core.bodylimit import bounded
from app.db import get_session

router = APIRouter(prefix="/api/raising", tags=["raising"])


def _call(fn, *args, **kwargs) -> dict:
    try:
        return fn(*args, **kwargs)
    except raising.RaisingError as exc:
        raise HTTPException(exc.status, str(exc)) from exc


def _obj(payload) -> dict:
    if not isinstance(payload, dict):
        raise HTTPException(400, "Send a JSON object.")
    return payload


def _version(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "base_version is a number.") from None


@router.get("")
def matrix(session: Session = Depends(get_session)) -> dict:
    """The matrix now, and its history."""
    return {**raising.current(session), "history": raising.history(session)}


@router.post("")
def save(payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """Body: {"matrix": {...}, "base_version": n}: the version it was edited from."""
    p = _obj(payload)
    return _call(raising.save, session, p.get("matrix"), _version(p.get("base_version")))


@router.post("/restore/{version}")
def restore(version: int, payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    return _call(raising.restore, session, version, _version(_obj(payload).get("base_version")))


@router.get("/lookup")
def lookup(cve: str = "", hosts: str = "", session: Session = Depends(get_session)) -> dict:
    """Who to raise this to: ?cve=CVE-... and/or ?hosts=a,b,c."""
    names = [h for h in bounded("The hosts", hosts, 20_000).replace("\n", ",").split(",") if h.strip()]
    return _call(raising.lookup, session, bounded("The CVE", cve, 40), names)
