"""Items dropped before a rule that bears on them existed.

When WordPress core is declared, "WordPress Comment2Shell Flaw..." and the
GHSA core advisory, both dropped earlier, would keep "no host runs this": a
disposition is only re-decided when a feed returns the item. The same holds
for the Cisco NX-OS advisories that prompted the Cisco declaration.

And the news lane must know how headlines say "exploited": "WordPress RCE
Flaw Draws Nearly 63,000 Attack Attempts" scored 0.30 for naming WordPress
core and nothing for the attacks, against a 0.35 threshold.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs import collect
from app.models import Item, ItemDisposition, Source


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        yield s


def _item(s, lane, title, summary, decided, reinstated=None, cve=None, n=[0]):
    n[0] += 1
    src = s.execute(select(Source).where(Source.lane == lane)).scalar_one_or_none()
    if src is None:
        src = Source(name=lane, lane=lane, kind="rss", url=f"https://example.test/{lane}")
        s.add(src)
        s.flush()
    item = Item(source_id=src.id, external_id=str(n[0]), title=title, summary=summary,
                content_hash=str(n[0]), cve_id=cve)
    s.add(item)
    s.flush()
    s.add(ItemDisposition(item_id=item.id, lane=lane, disposition="dropped",
                          reason="Dropped by: test", score=0.1, decided_at=decided,
                          reinstated_at=reinstated))
    s.commit()
    return item.id


def _state(s, item_id, lane):
    return s.execute(select(ItemDisposition).where(
        ItemDisposition.item_id == item_id, ItemDisposition.lane == lane)).scalar_one()


def test_an_item_dropped_before_its_product_was_declared_is_gated_again_once(session):
    news = _item(session, "general_news", "WordPress Comment2Shell Flaw Can Turn Comment XSS Into RCE",
                 "A new flaw in WordPress core let an anonymous visitor plant a script.",
                 datetime(2026, 9, 25, 13, 0), cve="CVE-2026-93485")
    advisory = _item(session, "vendor_advisory", "GHSA-p6jj-qrp3-7m4g: WordPress Core is vulnerable",
                     "WordPress Core is vulnerable to Remote Code Execution in versions 4.7 through 7.1.3.",
                     datetime(2026, 11, 2, 8, 43))

    assert collect.regate_dropped(session, collect.collect_gate_inputs(session)) == 2
    assert _state(session, news, "general_news").disposition == "filed"
    assert "estate runs WordPress Core" in _state(session, news, "general_news").reason
    row = _state(session, advisory, "vendor_advisory")
    assert row.disposition == "filed" and "declared it runs" in row.reason

    # Re-decided rows are stamped now, past the declaration: never re-checked again.
    assert collect.regate_dropped(session, collect.collect_gate_inputs(session)) == 0


def test_the_re_check_leaves_what_it_should(session):
    plugin = _item(session, "vendor_advisory",
                   "The SiteOrigin CSS plugin for WordPress is vulnerable to Stored XSS",
                   "via a parameter which WordPress core renders", datetime(2026, 10, 1))
    reinstated = _item(session, "vendor_advisory", "WordPress Core is vulnerable to RCE", "",
                       datetime(2026, 10, 1), reinstated=datetime(2026, 10, 2))
    later = _item(session, "general_news", "Another WordPress core story", "",
                  datetime(2026, 11, 5))

    assert collect.regate_dropped(session, collect.collect_gate_inputs(session)) == 0
    for item_id, lane in ((plugin, "vendor_advisory"), (reinstated, "vendor_advisory"),
                          (later, "general_news")):
        row = _state(session, item_id, lane)
        assert row.disposition == "dropped" and row.reason == "Dropped by: test", item_id


def test_every_collection_runs_it():
    import inspect
    assert "regate_dropped(session, gate_inputs)" in inspect.getsource(collect.run)


# ------------------------------------------------------- exploitation wording

HEADLINES = [
    "WordPress RCE Flaw Draws Nearly 63,000 Attack Attempts in Just 24 Hours",
    "Hackers Exploited Cisco SD-WAN Flaw to Plant Malware Built to Steal Encryption Keys",
    "Amazon says PHP2Shell exploitation began 4 days before patches",
    "CISA warns of hackers now exploiting critical Node2Shell flaw",
    "Attackers Exploit Critical JFrog Artifactory Flaw to Mint Admin Tokens",
    "Drupal warns of critical Commerce Core flaw exploited in attacks",
]


@pytest.mark.parametrize("title", HEADLINES)
def test_how_the_news_says_exploited_counts_as_exploitation(title):
    from app.core.lanes import HIGH_SIGNAL_ADDED, GateContext, relevance_score
    score, hits = relevance_score(GateContext(title=title, summary=""))
    assert score >= 0.30 and set(hits) & set(HIGH_SIGNAL_ADDED[1]), title


def test_the_wording_ranks_news_but_does_not_raise_the_situational_lane():
    from app.core.lanes import HIGH_SIGNAL, HIGH_SIGNAL_ADDED, exploited_now
    assert set(HIGH_SIGNAL_ADDED[1]) <= set(HIGH_SIGNAL)
    assert exploited_now(HEADLINES[1]) is None


def test_news_dropped_before_the_wording_is_gated_again(session):
    news = _item(session, "general_news",
                 "Hackers exploit Sangoma Switchvox flaw to deploy reverse shells", "",
                 datetime(2026, 9, 1), cve="CVE-2026-9586")
    assert collect.regate_dropped(session, collect.collect_gate_inputs(session)) == 1
    row = _state(session, news, "general_news")
    assert row.disposition == "filed" and "hackers exploit" in row.reason


def test_an_item_another_lane_shows_is_left_as_it_stands(session):
    item_id = _item(session, "general_news", "Hackers exploit a flaw", "",
                    datetime(2026, 9, 1), cve="CVE-2026-1")
    session.add(ItemDisposition(item_id=item_id, lane="ai_intel", disposition="filed",
                                reason="kept", score=0.25, decided_at=datetime(2026, 9, 1)))
    session.commit()
    assert collect.regate_dropped(session, collect.collect_gate_inputs(session)) == 0
    assert _state(session, item_id, "general_news").reason == "Dropped by: test"
