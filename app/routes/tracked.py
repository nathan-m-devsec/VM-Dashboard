"""Tracked events' API. See app/core/tracked_events.py.

Reads are GETs; every change is a POST/PATCH/DELETE, so the CSRF guard (an
X-Requested-With header) covers them. Notes are open to the whole team to read
and add; only a note's author can edit or remove it.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core import tracked_events as te
from app.core.bodylimit import bounded
from app.db import get_session

router = APIRouter(prefix="/api/tracked", tags=["tracked"])


def _call(fn, *args, **kwargs) -> dict:
    try:
        return fn(*args, **kwargs)
    except te.TrackedError as exc:
        raise HTTPException(exc.status, str(exc)) from exc


def _obj(payload) -> dict:
    if not isinstance(payload, dict):
        raise HTTPException(400, "Send a JSON object.")
    return payload


@router.get("")
def listing(session: Session = Depends(get_session)) -> dict:
    """Every event, newest first, the trending CVEs and the new-count."""
    return te.listing(session)


@router.get("/badge")
def badge(session: Session = Depends(get_session)) -> dict:
    """Events with developments nobody has opened: the nav badge and Wall tile."""
    return {"new": te.new_count(session)}


@router.get("/tickets")
def tickets(ref: str = "", session: Session = Depends(get_session)) -> dict:
    return {"notes": te.search_tickets(session, bounded("The reference", ref, 60) or "")}


@router.get("/suggest")
def suggest(q: str = "", session: Session = Depends(get_session)) -> dict:
    """CVEs from the last week matching what is typed, to fill the new-event form."""
    return {"options": te.suggest(session, bounded("The search", q, 60) or "")}


@router.post("", status_code=201)
def create(payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """Body: {"name": "...", "anchors": [{"kind": "cve|alias|product", "value": "..."}]}."""
    p = _obj(payload)
    anchors = p.get("anchors") or []
    if not isinstance(anchors, list):
        raise HTTPException(400, "anchors is a list.")
    return _call(te.create, session, bounded("The name", p.get("name"), 300), anchors[:te.MAX_ANCHORS + 1])


@router.get("/{event_id}")
def one(event_id: int, session: Session = Depends(get_session)) -> dict:
    return _call(te.detail, session, event_id)


@router.patch("/{event_id}")
def change(event_id: int, payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """Body: {"name": "..."} and/or {"status": "watching|action|closed"}."""
    p = _obj(payload)
    return _call(te.update, session, event_id,
                 name=bounded("The name", p["name"], 300) if "name" in p else None,
                 status=bounded("The status", p["status"], 20) if "status" in p else None)


@router.post("/{event_id}/anchors")
def add_anchor(event_id: int, payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    p = _obj(payload)
    return _call(te.add_anchor, session, event_id, bounded("The kind", p.get("kind"), 20),
                 bounded("The value", p.get("value"), 300))


@router.delete("/{event_id}/anchors/{anchor_id}")
def remove_anchor(event_id: int, anchor_id: int, session: Session = Depends(get_session)) -> dict:
    return _call(te.remove_anchor, session, event_id, anchor_id)


@router.post("/{event_id}/notes", status_code=201)
def add_note(event_id: int, payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    return _call(te.add_note, session, event_id,
                 bounded("The note", _obj(payload).get("text"), te.MAX_NOTE + 100))


@router.patch("/{event_id}/notes/{note_id}")
def edit_note(event_id: int, note_id: int, payload: dict = Body(...),
              session: Session = Depends(get_session)) -> dict:
    return _call(te.edit_note, session, event_id, note_id,
                 bounded("The note", _obj(payload).get("text"), te.MAX_NOTE + 100))


@router.delete("/{event_id}/notes/{note_id}")
def delete_note(event_id: int, note_id: int, session: Session = Depends(get_session)) -> dict:
    return _call(te.delete_note, session, event_id, note_id)


@router.post("/{event_id}/seen")
def seen(event_id: int, session: Session = Depends(get_session)) -> dict:
    return _call(te.mark_seen, session, event_id)
