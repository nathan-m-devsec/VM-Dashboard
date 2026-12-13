"""The time windows the board offers, and the filter that honours them.

Lives in core rather than in a route because three views share it and they must
agree: a range control that narrows one number on a page and not the one beside
it is worse than no range control at all - the page then states something
untrue with a filter chip sitting over it saying otherwise.

The window is always on the item's PUBLISHED date, never on when we happened
to poll. "Today" means the story broke today.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

TIME_RANGES: dict[str, int | None] = {
    "today": 1,
    "3d": 3,
    "7d": 7,
    "30d": 30,
    "90d": 90,
    "6m": 182,
    "9m": 274,
    "1y": 365,
    "all": None,
}
DEFAULT_RANGE = "7d"


def resolve(key: str | None, fallback: str = DEFAULT_RANGE) -> str:
    """The requested range, or the fallback if it is not one we offer."""
    return key if key in TIME_RANGES else fallback


def cutoff(key: str) -> datetime | None:
    """The earliest published date inside the window; None means no bound."""
    days = TIME_RANGES.get(key)
    if days is None:
        return None
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return now - timedelta(days=days)


def published_since(stmt, key: str):
    """Restrict a statement to items published inside the range.

    Items with no published date are KEPT. An undated item is nearly always a
    feed that omits the field rather than something genuinely old, and dropping
    those would quietly lose content - the failure this whole view exists to
    make visible.

    The caller is responsible for having Item in the statement's FROM, either
    by selecting it or by joining it.
    """
    from app.models import Item  # local: app.models imports nothing from core

    edge = cutoff(key)
    if edge is None:
        return stmt
    return stmt.where((Item.published_at >= edge) | (Item.published_at.is_(None)))


def within(published_at: datetime | None, key: str) -> bool:
    """The same rule as `published_since`, for a row already in hand.

    A page that wants to say "12 hidden by this range" has to know what the
    range excluded, and the honest way to know is to hold every row and split
    them - not to run a second query and subtract, which silently reports zero
    the moment the two queries disagree about anything else.

    Undated items are inside every window here, exactly as they survive every
    window there. The two must not drift, so they are written next to each
    other and a test asserts they agree.
    """
    edge = cutoff(key)
    return edge is None or published_at is None or published_at >= edge
