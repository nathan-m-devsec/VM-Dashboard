"""AI chat: typed questions as a conversation (the /chat page).

The drawer answers one question at a time; follow-ups ("just the SP1 ones",
"export those") had to be restated in full. Here a conversation keeps:

  - ONE Pack for every turn, so HOST-3 means the same host throughout and refs
    never collide -- an answer may cite a fact found three turns ago;
  - the earlier turns, sent back to the model in COMPACT form: the question as
    sent, the checked answer, and only the facts that answer cited. Full tool
    results are not resent (OpenAI keeps nothing between calls -- store=false --
    so every turn resends whatever context it gets); the model searches again
    when the cited facts are not enough;
  - the same checks on every turn, against everything found so far.

SESSION ONLY, by design: conversations live in this process's memory, never
on disk. They end after IDLE_TTL_S without use, on a server restart, or when
"New conversation" forgets them. A saved history would put real hostnames on
disk.

Real names never leave: the Pack maps placeholders to names here; the page
gets the map, OpenAI gets placeholders. CSVs stay attached to their turn for
the page and are never part of what is resent.
"""
from __future__ import annotations

import json
import secrets
import threading
import time

from app.config import settings
from app.core.identity import current_user_key
from app.core import ai_limits, ai_usage, ask_ai, brief_facts as bf

MAX_TURNS = 15
IDLE_TTL_S = 4 * 3600
# 20 was for one analyst; a team of about seven shares one process now.
MAX_CONVERSATIONS = 60
# Earlier turns resent in compact form. Older ones drop out of the model's
# context (their placeholders and refs still mean the same thing).
HISTORY_TURNS = 8
MAX_CITED_FACTS = 30


class ChatError(Exception):
    """A refusal with an HTTP status and a message fit for the page."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Conversation:
    def __init__(self, pack: bf.Pack | None = None):
        self.id = secrets.token_urlsafe(12)
        self.pack = pack or bf.Pack(settings.brief_send_hostnames)
        self.turns: list[dict] = []      # results as the page shows them
        self.sent: list[str] = []        # each question as sent (placeholders)
        self.created = self.used = time.time()
        self.lock = threading.Lock()     # one turn at a time
        # Whose it is. Behind Cloudflare Access each person's conversations
        # are their own: an id from someone else's tab opens nothing.
        self.owner = current_user_key()

    def view(self) -> dict:
        """Everything the page needs to draw the whole conversation."""
        return {"conversation_id": self.id, "turns": self.turns,
                "names": {**self.pack.hosts.real, **self.pack.repos.real},
                "facts": {"sections": self.pack.sections},
                "turns_left": MAX_TURNS - len(self.turns), "max_turns": MAX_TURNS,
                "idle_hours": IDLE_TTL_S // 3600}


_convs: dict[str, Conversation] = {}
_lock = threading.Lock()


def _expire(now: float | None = None) -> None:
    now = now or time.time()
    with _lock:
        for cid in [c for c, v in _convs.items() if now - v.used > IDLE_TTL_S]:
            del _convs[cid]
        while len(_convs) > MAX_CONVERSATIONS:
            del _convs[min(_convs, key=lambda c: _convs[c].used)]


def _new(pack: bf.Pack | None = None) -> Conversation:
    conv = Conversation(pack)
    with _lock:
        _convs[conv.id] = conv
    _expire()
    return conv


def get(cid: str) -> Conversation:
    _expire()
    conv = _convs.get(str(cid or ""))
    if conv is not None and conv.owner != current_user_key():
        conv = None                      # not yours: the same answer as gone
    if conv is None:
        raise ChatError(404, "This conversation has ended (idle for "
                             f"{IDLE_TTL_S // 3600} hours, or the dashboard restarted). "
                             "Start a new one.")
    conv.used = time.time()
    return conv


def forget(cid: str) -> None:
    with _lock:
        conv = _convs.get(str(cid or ""))
        if conv is not None and conv.owner == current_user_key():
            del _convs[conv.id]


def _page_turn(result: dict) -> dict:
    """A turn as stored and sent to the page: the conversation-wide names and
    facts travel once, at the top, not inside every turn."""
    return {k: v for k, v in result.items() if k not in ("names", "facts")}


def prior_messages(conv: Conversation) -> list[dict]:
    """The earlier turns, compact, as Responses input messages. Placeholders
    only: the questions as sent, the checked answers, the cited facts."""
    by_ref = {it["ref"]: it for sec in conv.pack.sections.values() for it in sec["items"]}
    msgs: list[dict] = []
    for sent, turn in list(zip(conv.sent, conv.turns))[-HISTORY_TURNS:]:
        msgs.append({"role": "user", "content": sent})
        if turn.get("ok"):
            cited = list(dict.fromkeys(r for it in turn.get("items") or [] for r in it["refs"]))
            body = {"headline": turn.get("headline", ""),
                    "items": [{"title": it["title"], "text": it["text"], "refs": it["refs"]}
                              for it in turn.get("items") or []],
                    "facts_cited": [by_ref[r] for r in cited if r in by_ref][:MAX_CITED_FACTS],
                    "csv_files": [{"file": x["filename"], "rows": x["rows"]}
                                  for x in turn.get("exports") or []]}
        else:
            body = {"headline": f"(No answer: {turn.get('error', 'failed')})", "items": []}
        msgs.append({"role": "assistant",
                     "content": json.dumps(body, default=str, separators=(",", ":"))})
    return msgs


def send(session, cid: str | None, question: str, *, model: str | None = None) -> dict:
    question = " ".join(str(question or "").split())
    if len(question) < 3:
        raise ChatError(400, "Ask a question.")
    if len(question) > ask_ai.MAX_QUESTION:
        raise ChatError(400, f"Keep the question under {ask_ai.MAX_QUESTION} characters.")
    conv = get(cid) if cid else _new()
    if len(conv.turns) >= MAX_TURNS:
        raise ChatError(400, f"This conversation has reached {MAX_TURNS} questions. "
                             "Start a new one.")
    if not conv.lock.acquire(blocking=False):
        raise ChatError(409, "Still answering the last question.")
    try:
        try:
            ai_limits.take_question()
        except ai_limits.TooManyQuestions as exc:
            raise ChatError(429, str(exc)) from None
        with ai_usage.feature("chat"):
            result, sent = ask_ai.run_turn(session, conv.pack, question, model=model,
                                           prior=prior_messages(conv),
                                           asked_before=" ".join(conv.sent))
        conv.sent.append(sent)
        conv.turns.append(_page_turn(result))
        conv.used = time.time()
    finally:
        conv.lock.release()
    return dict(conv.view(), turn=conv.turns[-1])
