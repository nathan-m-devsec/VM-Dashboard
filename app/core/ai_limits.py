"""How many questions one person may ask the AI per hour.

The daily token budget (brief_ai.post) bounds a day across everyone; nothing
bounded one person, or a script looping on the chat, inside it. This counts
the questions each person asks -- chat turns and single questions -- over a
rolling hour, keyed by who the server says is asking (identity.current_user_key:
the verified email behind Cloudflare Access).

In memory: a restart forgets the counts, which only ever errs towards
letting someone ask. settings.ai_questions_per_hour = 0 turns it off.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from app.config import settings
from app.core.identity import current_user_key

WINDOW_S = 3600

_asked: dict[str, deque[float]] = defaultdict(deque)
_lock = threading.Lock()


class TooManyQuestions(Exception):
    status = 429


def take_question(who: str | None = None, now: float | None = None) -> None:
    """Count one question for `who` (the current person by default), or raise
    TooManyQuestions if they have asked the hour's limit already."""
    limit = settings.ai_questions_per_hour
    if limit <= 0:
        return
    who = who or current_user_key()
    now = time.time() if now is None else now
    with _lock:
        seen = _asked[who]
        while seen and now - seen[0] >= WINDOW_S:
            seen.popleft()
        if len(seen) >= limit:
            wait = max(1, int((WINDOW_S - (now - seen[0])) // 60) + 1)
            raise TooManyQuestions(f"You have asked {limit} questions in the last hour, the "
                                   f"most allowed. Try again in about {wait} minute"
                                   f"{'s' if wait != 1 else ''}.")
        seen.append(now)


def reset() -> None:
    """Forget every count (tests)."""
    with _lock:
        _asked.clear()
