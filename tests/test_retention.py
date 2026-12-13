"""Retention: EPSS 45 days, news a year unless linked, ledgers a
year, VM drawer caches a week. See app/jobs/retention.py for why each."""
from __future__ import annotations

import os
import time
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs import morning, retention
from app.models import (Action, AiNewsScan, AiPackageMention, AiUsage, EpssScore, Finding,
                        Item, ItemCve, ItemDisposition, JobRun, Source, VendorMatch)

NOW = datetime(2026, 11, 14, 17, 0)
OLD = NOW - timedelta(days=400)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Source(id=1, name="feed", lane="news", kind="rss", url="https://x"))
        s.flush()
        yield s


def _epss(s, cve, days_ago):
    s.add(EpssScore(cve_id=cve, as_of_date=NOW.date() - timedelta(days=days_ago),
                    score=0.1, percentile=0.5))


def test_epss_keeps_45_days_and_each_cves_newest(session):
    for d in range(0, 60):
        _epss(session, "CVE-1", d)
    _epss(session, "CVE-GONE", 90)           # FIRST stopped scoring it
    _epss(session, "CVE-GONE", 100)
    session.commit()
    removed = retention.prune_epss(session, NOW.date())
    left = dict(session.execute(select(EpssScore.cve_id, func.count())
                                .group_by(EpssScore.cve_id)).all())
    assert left == {"CVE-1": 46, "CVE-GONE": 1} and removed == 14 + 1
    assert session.execute(select(EpssScore.as_of_date).where(
        EpssScore.cve_id == "CVE-GONE")).scalar() == NOW.date() - timedelta(days=90)


def _item(s, ext, published=OLD, collected=OLD, cve=None):
    i = Item(source_id=1, external_id=ext, title=ext, content_hash=ext,
             published_at=published, collected_at=collected, cve_id=cve)
    s.add(i)
    s.flush()
    s.add(ItemDisposition(item_id=i.id, lane="news", disposition="filed", reason="auto"))
    return i


def test_year_old_news_goes_with_its_triage_rows_unless_linked(session):
    plain = _item(session, "plain")
    fresh = _item(session, "fresh", published=NOW - timedelta(days=10), collected=NOW)
    backfilled = _item(session, "backfilled", collected=NOW - timedelta(days=3))
    finding_cve = _item(session, "finding", cve="CVE-OPEN")
    via_link = _item(session, "linked-cve")
    session.add(ItemCve(item_id=via_link.id, cve_id="CVE-OPEN"))
    reinstated = _item(session, "reinstated")
    session.add(ItemDisposition(item_id=reinstated.id, lane="news", disposition="actioned",
                                reason="r", reinstated_by="analyst"))
    actioned = _item(session, "actioned")
    session.add(Action(item_id=actioned.id, priority="P2", title="t"))
    named = _item(session, "named")
    session.add(AiPackageMention(item_id=named.id, registry="npm", package="evil",
                                 claim="malicious", quote="q"))
    session.add(Finding(cve_id="CVE-OPEN", plane="corp", confidence="vulnerable"))
    session.add(ItemCve(item_id=plain.id, cve_id="CVE-OLD"))
    session.add(AiNewsScan(item_id=plain.id, status="ok"))
    session.commit()
    plain_id = plain.id

    assert retention.prune_items(session, NOW) == 1
    session.commit()
    kept = set(session.execute(select(Item.external_id)).scalars())
    assert kept == {"fresh", "backfilled", "finding", "linked-cve", "reinstated",
                    "actioned", "named"}
    for model in (ItemDisposition, ItemCve, AiNewsScan, VendorMatch):
        assert not session.execute(select(model).where(model.item_id == plain_id)).first()


def test_ledgers_keep_a_year_and_each_jobs_newest_run(session):
    session.add_all([
        JobRun(job="full", trigger="t", started_at=OLD, status="ok"),
        JobRun(job="full", trigger="t", started_at=NOW, status="ok"),
        JobRun(job="cutover", trigger="t", started_at=OLD, status="ok"),   # its only run
        AiUsage(at=OLD, feature="brief"), AiUsage(at=NOW, feature="brief"),
    ])
    session.commit()
    out = retention.prune_ledgers(session, NOW)
    assert out == {"job_run": 1, "ai_usage": 1}
    assert sorted(session.execute(select(JobRun.job)).scalars()) == ["cutover", "full"]


def test_drawer_caches_go_after_a_week_and_nothing_else_does(tmp_path):
    for name in ("ttl__asset_vulns_eu_1.json", "ttl__aged_paths_2.json",
                 "rapid7_assets.json", "ttl__notes.txt"):
        (tmp_path / name).write_text("{}")
    week_ago = time.time() - 8 * 86400
    for name in ("ttl__asset_vulns_eu_1.json", "rapid7_assets.json", "ttl__notes.txt"):
        os.utime(tmp_path / name, (week_ago, week_ago))
    assert retention.prune_ttl_cache(str(tmp_path)) == 1
    assert sorted(os.listdir(tmp_path)) == ["rapid7_assets.json", "ttl__aged_paths_2.json",
                                            "ttl__notes.txt"]


def test_run_and_store_records_what_it_removed(session, monkeypatch):
    monkeypatch.setattr(retention, "prune_ttl_cache", lambda: 3)
    _epss(session, "CVE-1", 0)
    _epss(session, "CVE-1", 50)
    session.commit()
    out = retention.run_and_store(session, trigger="test")
    run = session.execute(select(JobRun).where(JobRun.job == "retention")).scalar_one()
    assert run.status == "ok" and out["epss_rows"] == 1 and out["ttl_cache_files"] == 3
    assert run.summary["kept"]["epss_days"] == 45


@pytest.mark.real_retention
def test_the_full_refresh_prunes_after_its_backup_and_a_failure_does_not_stop_it(monkeypatch):
    order = []
    monkeypatch.setattr("app.core.dbbackup.daily_snapshot", lambda: order.append("backup"))

    def boom(session, trigger):
        order.append("retention")
        raise RuntimeError("disk full")
    monkeypatch.setattr(retention, "run_and_store", boom)

    class _Rec:
        id = 1
        summary = None

    class _S:
        def add(self, o): pass
        def flush(self): pass
        def get(self, *_): return _Rec()

    class _Scope:
        def __enter__(self): return _S()
        def __exit__(self, *a): return False

    monkeypatch.setattr(morning, "session_scope", _Scope)
    monkeypatch.setattr(morning, "init_db", lambda: None)
    monkeypatch.setattr(morning, "APP_STAGES", {})
    monkeypatch.setattr(morning, "_vm_refresh", lambda k: order.append(k) or {})
    out = morning._run_stages(morning.FULL_JOB_NAME, (("ninja", "n", "f"),), "test")
    assert order == ["backup", "retention", "ninja"] and out["ok"]

    order.clear()
    morning._run_stages(morning.STAGE_JOB_NAME, (("ninja", "n", "f"),), "test")
    assert order == ["backup", "ninja"]          # a single stage never prunes
