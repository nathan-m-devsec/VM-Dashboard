"""Priority on the queue rows that carry no CVE.

THE BUG. The ladder named only two lanes -- situational at P1, watchlist at P2 --
and everything else fell through to P3. That was fine while "everything else"
meant AI intel and general news. It stopped being fine when malicious_package
arrived: a package we actually ship, found in a malware feed, queued BELOW a
story that merely names a supplier. The board sorts on Action.priority, so P3
put it last on exactly the day it mattered.

A malicious package only reaches this queue when the gate matched it against the
dependency inventory, which means the code is already in a build. There is no
version of that which waits, so it is P1 without a score test.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs.score import _no_cve_actions
from app.models import Disposition, Item, ItemDisposition, Source

NOW = datetime.now(timezone.utc).replace(tzinfo=None)

LANES = {
    "malicious_package": 1,
    "situational": 2,
    "watchlist": 3,
    "ai_intel": 4,
    "general_news": 5,
}


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'p.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for lane, sid in LANES.items():
            s.add(Source(id=sid, name=f"{lane} feed", lane=lane, kind="rss",
                         url=f"https://example.invalid/{sid}", auth_kind="none",
                         enabled=True))
        s.flush()
        yield s


def add(s, item_id, lane, score, reason="because", title=None):
    s.add(Item(id=item_id, source_id=LANES[lane], external_id=f"x{item_id}",
               title=title or f"item {item_id}", summary="",
               url=f"https://example.invalid/{item_id}",
               published_at=NOW, collected_at=NOW, content_hash=f"h{item_id}",
               cve_id=None))
    s.add(ItemDisposition(item_id=item_id, lane=lane,
                          disposition=Disposition.ACTIONED.value,
                          reason=reason, score=score, decided_at=NOW))
    s.flush()


def priorities(session):
    return {a.item_id: a.priority for a in _no_cve_actions(session, NOW)}


def test_a_malicious_package_we_pull_is_p1(session):
    add(session, 1, "malicious_package", 1.0,
        reason="We pull 1 package(s) matching this malicious package: left-pad")
    assert priorities(session) == {1: "P1"}


def test_it_outranks_a_supplier_name_match(session):
    """The inversion this fixes: watchlist was P2, malicious_package was P3."""
    add(session, 1, "watchlist", 0.8, reason="names Okta")
    add(session, 2, "malicious_package", 1.0, reason="We pull 1 package(s)")
    p = priorities(session)
    assert p[2] == "P1" and p[1] == "P2"
    assert sorted(p.values()) == ["P1", "P2"]


def test_no_score_threshold_is_applied(session):
    """situational needs score >= 0.9 to reach P1 because the news gate's score
    is a confidence. This lane's score is not -- the gate only ACTIONS on a
    confirmed inventory match, so reaching here at all is the signal."""
    add(session, 1, "malicious_package", 0.5, reason="We pull 1 package(s)")
    assert priorities(session) == {1: "P1"}


def test_the_other_lanes_are_unchanged(session):
    add(session, 1, "situational", 0.95)
    add(session, 2, "situational", 0.5)
    add(session, 3, "watchlist", 0.8)
    add(session, 4, "ai_intel", 0.9)
    add(session, 5, "general_news", 0.9)
    assert priorities(session) == {1: "P1", 2: "P3", 3: "P2", 4: "P3", 5: "P3"}


def test_the_detail_does_not_call_it_a_missing_cve(session):
    """"no CVE" reads as a gap everywhere else on this queue. A malicious
    package is not a vulnerability, so there was never a CVE to be missing, and
    saying "no CVE" invites a reader to wait for enrichment that never comes."""
    add(session, 1, "malicious_package", 1.0,
        reason="We pull 1 package(s) matching this malicious package: left-pad")
    detail = _no_cve_actions(session, NOW)[0].detail
    assert "not a CVE" in detail
    assert "no CVE" not in detail


def test_the_detail_still_says_no_cve_for_the_other_lanes(session):
    add(session, 1, "general_news", 0.9)
    assert "no CVE" in _no_cve_actions(session, NOW)[0].detail


def test_the_reason_reaches_the_detail_so_the_row_names_the_package(session):
    add(session, 1, "malicious_package", 1.0,
        reason="We pull 2 package(s) matching this malicious package: lodash, left-pad")
    assert "lodash" in _no_cve_actions(session, NOW)[0].detail
