"""No single lane may fill the dropped list.

THE BUG. Rows were chosen by score alone, so the list was first-past-the-post
and the malicious_package lane -- ~100 drops a day, every one carrying the
identical reason -- took whatever room the other lanes left. Measured on the
live database it took 20 of the 40 rows over "today", and 0 of 40 over "all
time", where vendor_advisory's 4,548 drops outscored it everywhere. The same
lane alternated between shouting and silence depending only on how busy the
news had been, and neither reading was about the rows.

A reserve with backfill was tried first and is NOT what shipped; the last test
here is the one that rejected it.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Disposition, Item, ItemDisposition, Source
from app.routes.intake import PER_LANE_CAP, dropped_items, dropped_lane_summary

NOW = datetime.now(timezone.utc).replace(tzinfo=None)

LANE_SOURCE = {"vendor_advisory": 1, "general_news": 2, "malicious_package": 3}


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'cap.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for lane, sid in LANE_SOURCE.items():
            s.add(Source(id=sid, name=f"{lane} feed", lane=lane, kind="rss",
                         url=f"https://example.invalid/{sid}", auth_kind="none",
                         enabled=True))
        s.flush()
        yield s


def add(s, item_id, lane, score, reason="because"):
    s.add(Item(id=item_id, source_id=LANE_SOURCE[lane], external_id=f"x{item_id}",
               title=f"item {item_id}", url=f"https://example.invalid/{item_id}",
               published_at=NOW, collected_at=NOW, content_hash=f"h{item_id}"))
    s.add(ItemDisposition(item_id=item_id, lane=lane,
                          disposition=Disposition.DROPPED.value,
                          reason=reason, score=score, decided_at=NOW))
    s.flush()


def fill(s, lane, n, score, start=1):
    for i in range(n):
        add(s, start + i, lane, score)
    return start + n


def lanes_of(rows):
    out: dict[str, int] = {}
    for r in rows:
        out[r["lane"]] = out.get(r["lane"], 0) + 1
    return out


# --- the cap ---

def test_one_lane_cannot_fill_the_list(session):
    fill(session, "malicious_package", 100, 0.1)
    rows = dropped_items(session, limit=40)
    assert len(rows) == PER_LANE_CAP


def test_every_lane_is_visible_even_when_another_outscores_it(session):
    """The "all time" half of the bug: vendor advisories scored higher, so the
    other lanes were pushed off the end of the list entirely."""
    nxt = fill(session, "vendor_advisory", 200, 0.3)
    nxt = fill(session, "general_news", 50, 0.2, start=nxt)
    fill(session, "malicious_package", 100, 0.1, start=nxt)

    counts = lanes_of(dropped_items(session, limit=40))
    assert len(counts) == 3, counts
    assert set(counts.values()) == {PER_LANE_CAP}


def test_a_lane_with_fewer_drops_than_the_cap_shows_all_of_them(session):
    """The cap is a ceiling, not a quota -- it must not pad."""
    fill(session, "general_news", 3, 0.2)
    rows = dropped_items(session, limit=40)
    assert lanes_of(rows) == {"General security news": 3}


def test_the_overall_limit_still_wins(session):
    """Three lanes at the cap is 36 rows; a limit below that must be honoured."""
    nxt = fill(session, "vendor_advisory", 50, 0.3)
    nxt = fill(session, "general_news", 50, 0.2, start=nxt)
    fill(session, "malicious_package", 50, 0.1, start=nxt)
    assert len(dropped_items(session, limit=10)) == 10


def test_passing_no_cap_restores_the_old_behaviour(session):
    nxt = fill(session, "vendor_advisory", 50, 0.3)
    fill(session, "malicious_package", 50, 0.1, start=nxt)
    counts = lanes_of(dropped_items(session, limit=40, per_lane=0))
    assert counts == {"Vendor advisories": 40}


# --- the summary that keeps the cap honest ---

def test_the_summary_reports_what_the_cap_left_out(session):
    fill(session, "malicious_package", 100, 0.1)
    rows = dropped_items(session, limit=40)
    summary = dropped_lane_summary(session, "all", rows)
    assert len(summary) == 1
    assert summary[0] == {
        "lane": "Malicious packages",
        "dropped": 100,
        "shown": PER_LANE_CAP,
        "elided": 100 - PER_LANE_CAP,
    }


def test_the_summary_counts_the_rows_actually_returned(session):
    """Not recomputed from PER_LANE_CAP. A summary that disagrees with the list
    beside it is worse than no summary, and the two differ for any lane holding
    fewer drops than the cap."""
    fill(session, "general_news", 5, 0.2)
    rows = dropped_items(session, limit=40)
    summary = dropped_lane_summary(session, "all", rows)
    assert summary[0]["shown"] == 5
    assert summary[0]["elided"] == 0


def test_the_summary_totals_match_the_lanes_actually_shown(session):
    nxt = fill(session, "vendor_advisory", 30, 0.3)
    nxt = fill(session, "general_news", 4, 0.2, start=nxt)
    fill(session, "malicious_package", 60, 0.1, start=nxt)
    rows = dropped_items(session, limit=40)
    summary = dropped_lane_summary(session, "all", rows)
    assert sum(d["shown"] for d in summary) == len(rows)
    assert {d["lane"] for d in summary} == set(lanes_of(rows))


# --- why it is a hard cap and not a reserve ---

def test_a_uniform_score_lane_cannot_win_the_remaining_rows(session):
    """THE TEST THAT REJECTED THE RESERVE DESIGN.

    Reserving each lane some rows and then filling the rest in score order gave
    the malicious_package lane its 20 rows straight back: its drops all score
    exactly 0.1, and that day's vendor drops mostly scored BELOW it, so it won
    the backfill. The fixture reproduces exactly that -- a lane whose uniform
    score sits above a bigger lane's spread -- and the cap must hold anyway.
    """
    nxt = 1
    for i in range(60):                       # a spread, mostly below 0.1
        add(session, nxt, "vendor_advisory", 0.02 if i % 4 else 0.3)
        nxt += 1
    fill(session, "malicious_package", 60, 0.1, start=nxt)

    counts = lanes_of(dropped_items(session, limit=40))
    assert counts["Malicious packages"] == PER_LANE_CAP
