"""How much the AI is used, in tokens and calls, per feature.

Every OpenAI call this app makes goes through one function, brief_ai.post --
the brief, a typed question, the chat page, "software by kind" and the package
names read out of the news. So that is where each call is written down: when,
which feature, which model, the input and output tokens OpenAI reported, and
whether it answered. The Collection page's "AI usage" tile adds them up.

WHICH FEATURE is not something post() can see, so the caller says, by wrapping
its call in `with ai_usage.feature("brief"):`. A context variable rather than
a parameter: post() keeps its signature, and a nested caller wins -- the chat
asking "software by kind" is counted as software_kind, not as chat.

THE LEDGER MUST NEVER COST THE CALL. `record` cannot raise, and the row is
written on a short-lived thread: the refresh holds SQLite's write lock for
minutes at a time, and a chat answer must not sit behind it for the 30 s
busy timeout just to write down that it happened. A row that cannot be
written is logged and lost -- a gap in a usage count, never a failed answer.

TOKENS ONLY. No price is configured anywhere in this app, so no cost is
guessed: OpenAI's own usage page is the bill.
"""
from __future__ import annotations

import contextvars
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

log = logging.getLogger("exposurewall.ai_usage")

# key -> what the Collection page calls it. "other" is a call made outside any
# feature() block: it is still counted, and its name says it was not labelled.
FEATURES = {
    "brief": "AI brief",
    "chat": "Chat",
    "ask": "Single question",
    "software_kind": "Software by kind",
    "package_news": "Package names from news",
    "article_check": "Article check",
    "report_summary": "Report summary",
    "tracked_events": "Tracked events",
    "patch_tuesday": "Patch Tuesday",
    "other": "Unlabelled",
}

# The refresh's own AI steps (app/jobs/run_all.py, the Patch Tuesday step):
# they may spend the share of the daily budget held back from everything else
# (settings.ai_refresh_reserve_pct).
REFRESH_FEATURES = frozenset({"package_news", "tracked_events", "patch_tuesday"})

_feature: contextvars.ContextVar[str] = contextvars.ContextVar("ai_feature", default="other")


@contextmanager
def feature(name: str):
    """Count the OpenAI calls made inside this block against `name`."""
    token = _feature.set(name if name in FEATURES else "other")
    try:
        yield
    finally:
        _feature.reset(token)


def current() -> str:
    return _feature.get()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _count(usage, *keys: str) -> int:
    """The first token count present. Responses says input_tokens /
    output_tokens, chat/completions prompt_tokens / completion_tokens."""
    if not isinstance(usage, dict):
        return 0
    for k in keys:
        v = usage.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            return v
    return 0


def record(model, reply, failed_usage=None) -> None:
    """Write down one call. `reply` is OpenAI's JSON, or None when the call
    failed -- then `failed_usage` is whatever usage the error body reported,
    if any. Never raises."""
    try:
        usage = reply.get("usage") if isinstance(reply, dict) else failed_usage
        row = {"at": _utcnow(), "feature": current(), "model": str(model or "")[:60] or None,
               "input_tokens": _count(usage, "input_tokens", "prompt_tokens"),
               "output_tokens": _count(usage, "output_tokens", "completion_tokens"),
               "ok": isinstance(reply, dict)}
        _spawn(_write, row)
    except Exception:  # noqa: BLE001 -- the ledger must never cost the call
        log.debug("AI usage: could not record a call", exc_info=True)


def _spawn(fn, *args) -> None:
    """Replaced in the tests: by a no-op suite-wide (tests/conftest.py), so no
    test writes to a real database, and by a direct call where the ledger
    itself is tested."""
    threading.Thread(target=fn, args=args, daemon=True, name="ai-usage").start()


def _write(row: dict) -> None:
    try:
        from app.db import session_scope
        from app.models import AiUsage

        with session_scope() as s:
            s.add(AiUsage(**row))
    except Exception:  # noqa: BLE001
        log.warning("AI usage: could not record a %s call", row.get("feature"), exc_info=True)


# ------------------------------------------------------------- the budget

# Tokens used today, looked up at most every 30 s: every AI call asks.
_TODAY: dict = {"checked": 0.0, "day": None, "tokens": 0}
TODAY_TTL_S = 30


def tokens_today() -> int | None:
    """Input plus output tokens since midnight UTC, or None if the ledger
    cannot be read -- the budget then does not stop a call, because the ledger
    must never cost one (above)."""
    import time

    from sqlalchemy import func, select

    now = _utcnow()
    day = now.date()
    if _TODAY["day"] == day and time.monotonic() - _TODAY["checked"] < TODAY_TTL_S:
        return _TODAY["tokens"]
    try:
        from app.db import session_scope
        from app.models import AiUsage

        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        with session_scope() as s:
            used = s.execute(select(func.coalesce(func.sum(AiUsage.input_tokens), 0)
                                    + func.coalesce(func.sum(AiUsage.output_tokens), 0))
                             .where(AiUsage.at >= midnight)).scalar()
    except Exception:  # noqa: BLE001
        log.warning("AI usage: could not read today's total", exc_info=True)
        return None
    _TODAY.update(checked=time.monotonic(), day=day, tokens=int(used or 0))
    return _TODAY["tokens"]


# ------------------------------------------------------------- the tile

WINDOWS = (("today", None), ("7d", 7), ("30d", 30))


def summary(session, now: datetime | None = None) -> dict:
    """Calls and tokens per feature: today (UTC), the last 7 days, the last 30."""
    from sqlalchemy import case, func, select

    from app.models import AiUsage

    now = now or _utcnow()
    starts = {key: (now.replace(hour=0, minute=0, second=0, microsecond=0) if days is None
                    else now - timedelta(days=days)) for key, days in WINDOWS}
    cols = []
    for key, _days in WINDOWS:
        inside = AiUsage.at >= starts[key]
        cols += [func.sum(case((inside, 1), else_=0)),
                 func.sum(case((inside & AiUsage.ok.is_(False), 1), else_=0)),
                 func.sum(case((inside, AiUsage.input_tokens), else_=0)),
                 func.sum(case((inside, AiUsage.output_tokens), else_=0))]
    rows = session.execute(
        select(AiUsage.feature, *cols).where(AiUsage.at >= starts["30d"])
        .group_by(AiUsage.feature)).all()

    def window(vals) -> dict:
        calls, failed, inp, out = (int(v or 0) for v in vals)
        return {"calls": calls, "failed": failed, "input_tokens": inp, "output_tokens": out}

    features = []
    for feat, *vals in rows:
        features.append({"key": feat, "label": FEATURES.get(feat, feat),
                         **{key: window(vals[i * 4:i * 4 + 4]) for i, (key, _d) in enumerate(WINDOWS)}})
    features.sort(key=lambda f: (-f["30d"]["input_tokens"] - f["30d"]["output_tokens"], f["label"]))
    totals = {key: {k: sum(f[key][k] for f in features)
                    for k in ("calls", "failed", "input_tokens", "output_tokens")}
              for key, _d in WINDOWS}
    first = session.execute(select(func.min(AiUsage.at))).scalar()
    return {"features": features, "totals": totals,
            "recording_since": first.isoformat() if first else None,
            "generated_at": now.isoformat(),
            # Said rather than left out: a reader looking for a cost should
            # learn why there is none, not wonder whether it is zero.
            "cost": None, "cost_note": "No price is configured, so no cost is shown."}
