"""The front page's sparkline must not cost more than the page it sits on.

`answerable_trend` re-filtered every corporate finding once per day: 14 days x
13,474 findings, which profiled as 188,637 datetime.date() calls and 94,139
enum constructions - the single largest Python cost in /api/wall, for fourteen
numbers.

Bucketing by first-seen date and running a cumulative sweep gives the same
answer in one pass. These tests pin the ANSWER, not the implementation, because
the only thing that made the rewrite safe was that every window produced
byte-identical output.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Confidence, Finding, Plane
from app.routes.wall import ANSWERABLE, answerable_trend

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def add(s, days_ago, confidence, plane=Plane.CORPORATE.value, n=1):
    for i in range(n):
        s.add(Finding(cve_id=f"CVE-{days_ago}-{confidence}-{plane}-{i}", plane=plane,
                      confidence=confidence, asset_count=1, evidence={},
                      first_seen=NOW - timedelta(days=days_ago)))
    s.flush()


ANSWERED = Confidence.VULNERABLE.value
UNANSWERED = Confidence.NOT_SCANNED.value


def reference(session, days=14):
    """The original shape, kept as the oracle."""
    from sqlalchemy import select
    rows = session.execute(select(Finding.first_seen, Finding.confidence)
                           .where(Finding.plane == Plane.CORPORATE.value)).all()
    if not rows:
        return []
    today = NOW.date()
    series = []
    for offset in range(days - 1, -1, -1):
        day = today - timedelta(days=offset)
        seen = [c for first, c in rows if first and first.date() <= day]
        if not seen:
            continue
        ans = sum(1 for c in seen if Confidence(c) in ANSWERABLE)
        series.append(round(ans / len(seen) * 100, 1))
    return series


def test_an_empty_board_draws_nothing(session):
    assert answerable_trend(session) == []


def test_a_finding_is_not_counted_before_it_existed(session):
    """The honesty the docstring claims: day 3 does not know about day 4."""
    add(session, 2, ANSWERED)
    series = answerable_trend(session, days=5)
    assert len(series) == 3, "one point per day the finding could have existed"


def test_the_percentage_is_answerable_over_seen(session):
    add(session, 5, ANSWERED, n=3)
    add(session, 5, UNANSWERED, n=1)
    assert answerable_trend(session, days=3) == [75.0, 75.0, 75.0]


def test_findings_older_than_the_window_still_count(session):
    """They were already there. Dropping them would make the first day of the
    window look like the start of the world."""
    add(session, 400, ANSWERED, n=2)
    add(session, 1, UNANSWERED, n=2)
    series = answerable_trend(session, days=3)
    assert series[0] == 100.0          # only the old, answerable pair exists
    assert series[-1] == 50.0          # both pairs now


def test_the_other_plane_is_not_mixed_in(session):
    """Answerable % is per plane and never averaged - that is the whole rule
    this board is built on."""
    add(session, 1, ANSWERED, plane=Plane.CORPORATE.value)
    add(session, 1, UNANSWERED, plane=Plane.PRODUCT.value, n=9)
    assert answerable_trend(session, days=2)[-1] == 100.0


def test_a_finding_dated_in_the_future_is_not_counted_yet(session):
    add(session, -3, ANSWERED)
    add(session, 1, UNANSWERED)
    assert answerable_trend(session, days=2)[-1] == 0.0


@pytest.mark.parametrize("days", [1, 2, 7, 14, 30, 90, 365])
def test_it_agrees_with_the_original_for_every_window(session, days):
    """The rewrite was only safe because this held at every width."""
    add(session, 400, ANSWERED, n=5)
    add(session, 60, UNANSWERED, n=3)
    add(session, 13, ANSWERED, n=7)
    add(session, 13, UNANSWERED, n=2)
    add(session, 1, ANSWERED, n=4)
    add(session, 0, UNANSWERED, n=1)
    add(session, 20, UNANSWERED, plane=Plane.PRODUCT.value, n=50)
    assert answerable_trend(session, days) == reference(session, days)


def test_it_stays_one_pass_over_the_findings(session):
    """The property that made it slow was re-walking the rows per day. Widening
    the window must not multiply the work."""
    add(session, 500, ANSWERED, n=40)
    add(session, 2, UNANSWERED, n=40)
    import time
    def clock(days):
        start = time.perf_counter()
        for _ in range(30):
            answerable_trend(session, days)
        return time.perf_counter() - start
    clock(14)
    narrow, wide = clock(14), clock(365)
    # 26x the days must not cost anything like 26x the time.
    assert wide < narrow * 8, f"{narrow:.3f}s at 14 days, {wide:.3f}s at 365"
