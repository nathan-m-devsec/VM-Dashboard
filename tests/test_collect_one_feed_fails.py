"""One feed's failed write must not cost the run every feed after it.

If storing one feed (the Ubuntu notices, say) hits "UNIQUE constraint failed:
vendor_match" and the exception escapes collect.run, the stage rolls back and
NVD, MSRC, KEV, the news feeds and the Red Hat records are all lost for that
refresh. So storing is guarded per feed, as fetching is.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.collectors.base import Collector, RawItem
from app.db import Base
from app.jobs import collect
from app.models import Item, Source

NOW = datetime(2026, 11, 12, 20, 0)


class Feed(Collector):
    lane = "general_news"
    kind = "rss"
    url = "https://example.invalid/feed"

    def __init__(self, name, raws):
        self.name, self._raws = name, raws

    def fetch(self):
        return list(self._raws)


def raw(external_id, title="A thing happened"):
    return RawItem(external_id=external_id, title=title, url=f"https://example.invalid/{external_id}",
                   summary="", published_at=NOW, extra={})


@pytest.fixture
def session(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    for name in ("regate_dropped", "prefer_nvd_text", "prefer_kev_text", "refile_scoped_only",
                 "unescape_stored_names", "restore_kev_filings", "merge_bundled_copies",
                 "drop_layered_product_ranges", "relabel_java_packages", "_collect_epss"):
        monkeypatch.setattr(collect, name, lambda *a, **k: 0)
    with Session(engine, autoflush=False, expire_on_commit=False) as s:
        yield s


def test_a_feed_whose_items_fail_to_store_is_marked_and_the_next_feed_still_runs(session, monkeypatch):
    feeds = [Feed("Broken feed", [raw("b-1")]), Feed("Good feed", [raw("g-1")])]
    monkeypatch.setattr(collect, "build_collectors", lambda s: feeds)
    real = collect.process_raws

    def process(s, src, lane, raws, gate_inputs, summary):
        real(s, src, lane, raws, gate_inputs, summary)
        if src.name == "Broken feed":
            raise RuntimeError("UNIQUE constraint failed: vendor_match.item_id")
    monkeypatch.setattr(collect, "process_raws", process)

    summary = collect.run(session)
    assert summary["errors"] == 1 and summary["ok"] == 1
    by_name = {s.name: s for s in session.execute(select(Source)).scalars()}
    assert by_name["Broken feed"].last_status == "error"
    assert by_name["Broken feed"].last_error
    assert by_name["Good feed"].last_status == "ok"
    assert [i.external_id for i in session.execute(select(Item)).scalars()] == ["g-1"]


def test_an_item_a_feed_returns_twice_is_stored_once(session, monkeypatch):
    monkeypatch.setattr(collect, "build_collectors",
                        lambda s: [Feed("Paged feed", [raw("USN-1"), raw("USN-2"), raw("USN-1")])])
    summary = collect.run(session)
    assert summary["errors"] == 0 and summary["duplicates_skipped"] == 1
    assert sorted(i.external_id for i in session.execute(select(Item)).scalars()) == ["USN-1", "USN-2"]
