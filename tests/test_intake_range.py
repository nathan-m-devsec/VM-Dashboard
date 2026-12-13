"""The range control on the intake view must move every number under it.

The bug: the page defaults to "Today", and only the dropped LIST honoured the
filter. The lane table beside it ("Seen / Actioned / Filed / Dropped") and the
"N dropped - M reinstated" caption were lifetime figures. So the default view
asserted that today had brought 15,599 vendor advisories, over a list of 15
items, above the words "Nothing was dropped in this window".

Not a data error - a board statement that was not true. These tests pin the
property that broke: same payload, one range, no number contradicting another.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Disposition, Item, ItemDisposition, Source
from app.routes.intake import dropped_items, dropped_total
from app.routes.wall import lane_counts

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Source(id=1, name="Feed", lane="vendor_advisory", kind="rss",
                     url="https://example.invalid/f.xml", auth_kind="none",
                     enabled=True))
        s.flush()
        yield s


def add(s, item_id, days_ago, disposition, lane="vendor_advisory",
        published=True, reason="because"):
    s.add(Item(id=item_id, source_id=1, external_id=f"x{item_id}",
               title=f"item {item_id}", url=f"https://example.invalid/{item_id}",
               published_at=(NOW - timedelta(days=days_ago)) if published else None,
               collected_at=NOW, content_hash=f"h{item_id}"))
    s.add(ItemDisposition(item_id=item_id, lane=lane, disposition=disposition,
                          reason=reason, score=0.5, decided_at=NOW))
    s.flush()


def seen(lanes, key="vendor_advisory"):
    return next(l["incoming"] for l in lanes if l["key"] == key)


def test_lane_counts_narrow_with_the_range(session):
    add(session, 1, 0, Disposition.DROPPED.value)       # today
    add(session, 2, 3, Disposition.FILED.value)         # this week
    add(session, 3, 200, Disposition.ACTIONED.value)    # last year

    assert seen(lane_counts(session, "today")[0]) == 1
    assert seen(lane_counts(session, "7d")[0]) == 2
    assert seen(lane_counts(session, "all")[0]) == 3


def test_item_totals_narrow_with_the_range(session):
    add(session, 1, 0, Disposition.DROPPED.value)
    add(session, 2, 300, Disposition.DROPPED.value)

    assert lane_counts(session, "today")[1]["reviewed"] == 1
    assert lane_counts(session, "all")[1]["reviewed"] == 2


def test_dropped_total_agrees_with_the_list_it_captions(session):
    """The specific contradiction: a caption that is not about the list."""
    for n, days in enumerate(range(0, 12), start=1):
        add(session, n, days, Disposition.DROPPED.value)

    for key in ("today", "7d", "30d", "all"):
        listed = dropped_items(session, limit=500, since=key)
        assert dropped_total(session, key) == len(listed), key


def test_an_item_another_lane_kept_is_never_counted_as_dropped(session):
    """`kept` is a property of the item, not of the window - so it is not ranged."""
    add(session, 1, 0, Disposition.DROPPED.value)
    session.add(ItemDisposition(item_id=1, lane="watchlist",
                                disposition=Disposition.FILED.value,
                                reason="vendor match", score=1.0, decided_at=NOW))
    session.flush()

    assert dropped_total(session, "today") == 0
    assert dropped_items(session, since="today") == []


def test_undated_items_survive_every_range(session):
    """A feed that omits the date must not vanish from the view that exists
    to make dropped items visible."""
    add(session, 1, 0, Disposition.DROPPED.value, published=False)

    for key in ("today", "7d", "1y", "all"):
        assert dropped_total(session, key) == 1, key
        assert seen(lane_counts(session, key)[0]) == 1, key


def test_the_default_range_is_not_lifetime(session):
    """Regression: `since` reaching the endpoint but not the counts."""
    add(session, 1, 0, Disposition.DROPPED.value)
    add(session, 2, 400, Disposition.DROPPED.value)

    assert seen(lane_counts(session, "today")[0]) != seen(lane_counts(session, "all")[0])


# ------------------------------------- the SQL filter and the in-hand filter

def test_within_agrees_with_published_since_on_every_range(session):
    """Two expressions of one rule, and they must not drift.

    `published_since` filters in SQL; `within` answers the same question about
    a row already loaded, which is how the intel page can say "12 hidden by
    this range" instead of leaving the reader to wonder. If they disagreed, the
    page would report a count for rows it was in fact still showing.
    """
    from sqlalchemy import select

    from app.core.timerange import TIME_RANGES, published_since, within

    for n, days in enumerate([0, 3, 20, 60, 150, 250, 400], start=1):
        add(session, n, days, Disposition.FILED.value)
    # The case worth pinning: no published date at all.
    session.add(Item(id=99, source_id=1, external_id="x99", title="undated",
                     summary="", url="https://example.invalid/99",
                     published_at=None, collected_at=NOW, content_hash="h99"))
    session.add(ItemDisposition(item_id=99, lane="vendor_advisory",
                                disposition=Disposition.FILED.value,
                                reason="", score=0.5, decided_at=NOW))
    session.flush()

    everything = session.execute(select(Item)).scalars().all()
    for key in TIME_RANGES:
        in_sql = {
            i.id for i in
            session.execute(published_since(select(Item), key)).scalars()
        }
        in_hand = {i.id for i in everything if within(i.published_at, key)}
        assert in_sql == in_hand, key
        assert 99 in in_sql, f"the undated item fell out of {key}"
