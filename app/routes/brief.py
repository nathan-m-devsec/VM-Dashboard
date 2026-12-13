"""The AI brief: "summarise today" and "what should <audience> prioritise today?".

See app/core/brief_facts.py (what the model is told, and why the board ranks
rather than the model) and app/core/brief_ai.py (the call, and the check on
what comes back).
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import settings
from app.core import brief_ai, brief_facts
from app.db import get_session

router = APIRouter(prefix="/api/brief", tags=["brief"])


@router.get("/status")
def status() -> dict:
    """What the panel needs before anyone clicks: is a key stored, which model."""
    return {
        "configured": brief_ai.configured(),
        "model": settings.openai_model,
        "ask_model": settings.openai_ask_model,
        "send_hostnames": settings.brief_send_hostnames,
        "audiences": [{"key": k, "label": v[0]} for k, v in brief_facts.AUDIENCES.items()],
    }


@router.post("")
def brief(payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """POST, not GET: each call can spend money on the organisation's OpenAI account, and the
    CSRF guard covers POSTs, so no other page can make the browser run one.

    Body: {"kind": "summary" | "priorities", "audience": "soc"|"workplaceit"|"servers"|"dev",
           "force": bool}
    Always 200 with ok:false and a reason when OpenAI fails, because the facts
    are still worth showing: the page falls back to the ranked lists.
    """
    kind = payload.get("kind")
    audience = payload.get("audience")
    if kind not in brief_facts.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(brief_facts.KINDS)}")
    if kind == "priorities" and audience not in brief_facts.AUDIENCES:
        raise HTTPException(400, f"audience must be one of {', '.join(brief_facts.AUDIENCES)}")
    return brief_ai.generate(session, kind, audience, force=bool(payload.get("force")))


@router.post("/ask")
def ask(payload: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """A typed question, answered by the AI calling the board's own searches.
    See app/core/ask_ai.py. POST for the same reasons as the brief.

    Body: {"question": "...", "force": bool}
    """
    from app.core import ask_ai

    question = " ".join(str(payload.get("question") or "").split())
    if len(question) < 3:
        raise HTTPException(400, "Ask a question.")
    if len(question) > ask_ai.MAX_QUESTION:
        raise HTTPException(400, f"Keep the question under {ask_ai.MAX_QUESTION} characters.")
    from app.core import ai_limits

    try:
        ai_limits.take_question()
    except ai_limits.TooManyQuestions as exc:
        raise HTTPException(429, str(exc)) from None
    return ask_ai.ask(session, question, force=bool(payload.get("force")))
