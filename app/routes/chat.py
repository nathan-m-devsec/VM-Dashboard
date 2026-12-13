"""The AI chat page's API. See app/core/ask_chat.py.

POST for everything that can spend money or change a conversation: the CSRF
guard covers POSTs, so no other page can make the browser ask a question.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core import ask_chat
from app.db import get_session

router = APIRouter(prefix="/api/chat", tags=["chat"])


def _call(fn, *args, **kwargs) -> dict:
    try:
        return fn(*args, **kwargs)
    except ask_chat.ChatError as exc:
        raise HTTPException(exc.status, str(exc)) from exc


@router.post("/send")
def send(payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """Body: {"question": "...", "conversation_id": "<id or omitted to start one>"}"""
    return _call(ask_chat.send, session, payload.get("conversation_id"), payload.get("question"))


@router.get("/{cid}")
def conversation(cid: str) -> dict:
    """The whole conversation, so a page reload can redraw it."""
    return _call(lambda: ask_chat.get(cid).view())


@router.post("/{cid}/forget")
def forget(cid: str) -> dict:
    ask_chat.forget(cid)
    return {"ok": True}
