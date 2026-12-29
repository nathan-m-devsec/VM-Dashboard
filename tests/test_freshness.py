"""Whether the board can say how current it is.

The question "is this up to date" had no answer anywhere. `/healthz` covered
the feeds, and nothing covered the estate sweep, the resolver, or the queue -
the sweep did not even write a job_run row, so how old the inventory was could
only be guessed at from console scan dates, which measure a different thing.

Two properties are pinned here because both are easy to get quietly wrong:

1. A resource is stale on whichever of its two ages is WORSE. Fetching a stale
   thing successfully is not freshness.
2. The headline is the OLDEST critical input, never the newest. Reporting the
   newest is how a dashboard says "updated 2 minutes ago" on top of a feed that
   died a week ago.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import (
    Asset, Confidence, EpssScore, Finding, JobRun, KevEntry, Source,
)
from app.routes.freshness import BUDGETS, freshness, resource, resources

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'fresh.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def ago(**kw):
    return NOW - timedelta(**kw)


def job(s, name, when, status="ok"):
    s.add(JobRun(job=name, trigger="manual", started_at=when,
                 finished_at=when, status=status, summary={}))
    s.flush()


def finding(s, when):
    s.add(Finding(cve_id="CVE-2026-1", plane="corporate",
                  confidence=Confidence.VULNERABLE.value, score=50.0,
                  first_seen=when, last_seen=when))
    s.flush()


def host(s, name, scanned):
    s.add(Asset(hostname=name, site="Site", plane="corporate", vendor="Microsoft",
                product="Windows", version="10", source_system="rapid7-console-uk",
                last_scanned_at=scanned, agent_present=True, credentialed_scan=True,
                ip_address="10.0.0.1", console_asset_id=1, assessed_for_vulns=True))
    s.flush()


def by_key(rows):
    return {r["key"]: r for r in rows}


# ------------------------------------------------- the two-age rule

def test_a_fresh_fetch_of_stale_content_is_stale():
    """The whole reason there are two columns."""
    row = resource("inventory", "Sweep", "Estate", "x", NOW,
                   collected_at=ago(minutes=10), data_as_of=ago(days=40))
    assert row["stale"] is True
    assert row["collected_age"] == "just now" or "m ago" in row["collected_age"]


def test_a_stale_fetch_is_stale_even_with_no_content_date():
    row = resource("inventory", "Sweep", "Estate", "x", NOW, collected_at=ago(days=9))
    assert row["stale"] is True


def test_both_ages_inside_budget_is_current():
    row = resource("inventory", "Sweep", "Estate", "x", NOW,
                   collected_at=ago(hours=3), data_as_of=ago(hours=4))
    assert row["stale"] is False
    assert row["never"] is False


def test_a_failed_run_is_stale_however_recent_it_was():
    row = resource("inventory", "Sweep", "Estate", "x", NOW,
                   collected_at=ago(minutes=1), status="error")
    assert row["stale"] is True


def test_never_run_is_distinguished_from_stale():
    row = resource("inventory", "Sweep", "Estate", "x", NOW, status="never")
    assert row["never"] is True and row["stale"] is True
    assert row["age_hours"] is None


# ------------------------------------------------- the headline

def test_the_headline_is_the_oldest_critical_input_not_the_newest(session):
    job(session, "inventory", ago(minutes=5))
    job(session, "pipeline", ago(days=4))          # the stale one
    host(session, "a", ago(hours=2))

    out = freshness(session)
    assert out["current"] is False
    assert "Collect and re-resolve" in out["stale_critical"]


def test_a_stale_corroboration_job_does_not_make_the_board_not_current(session):
    """EOL and reconcile are corroboration. Their absence makes nothing untrue."""
    job(session, "inventory", ago(hours=2))
    job(session, "pipeline", ago(hours=2))
    job(session, "eol-check", ago(days=200))
    host(session, "a", ago(hours=2))
    finding(session, ago(hours=2))
    session.add(Source(name="F", lane="vendor_advisory", kind="rss",
                       url="https://example.invalid/f", auth_kind="none",
                       enabled=True, last_run_at=ago(hours=2), last_status="ok"))
    session.flush()

    out = freshness(session)
    eol = by_key(out["resources"])["eol-check"]
    assert eol["stale"] is True and eol["critical"] is False
    assert out["current"] is True, out["stale_critical"]


def test_an_input_that_never_ran_is_reported_separately_not_averaged_away(session):
    job(session, "pipeline", ago(hours=1))
    host(session, "a", ago(hours=1))

    out = freshness(session)
    assert "Rapid7 estate sweep" in out["unknown_critical"]
    # The Collection page and the AI brief list both, so it was named twice.
    assert not set(out["unknown_critical"]) & set(out["stale_critical"])
    assert out["current"] is False


# ------------------------------------------------- what each row measures

def test_console_scan_recency_uses_the_median_not_the_newest(session):
    """One host scanned an hour ago says nothing about the other 1,370."""
    host(session, "fresh", ago(hours=1))
    for n in range(5):
        host(session, f"old{n}", ago(days=30))

    scan = by_key(resources(session))["console_scan"]
    assert scan["data_as_of"] < ago(days=20)


def test_the_queue_is_dated_by_the_run_that_rebuilt_it(session):
    """`opened_at` is the finding's first_seen and is legitimately old; using it
    would report a correctly-rebuilt queue as a week stale."""
    job(session, "pipeline", ago(hours=2))
    rows = by_key(resources(session))
    assert rows["queue"]["collected_at"] == rows["pipeline"]["collected_at"]
    assert rows["queue"]["stale"] is False


def test_kev_and_epss_dates_survive_being_dates_not_datetimes(session):
    """Both columns are DATE. Comparing one to a datetime raises."""
    session.add(KevEntry(cve_id="CVE-2026-1", vendor="v", product="p", name="n",
                         date_added=date.today(), known_ransomware=False))
    session.add(EpssScore(cve_id="CVE-2026-1", as_of_date=date.today(),
                          score=0.5, percentile=0.9))
    session.flush()

    rows = by_key(resources(session))
    assert rows["kev"]["stale"] is False
    assert rows["epss"]["stale"] is False


def test_one_dead_feed_is_visible_rather_than_averaged_with_the_healthy_ones(session):
    for n in range(4):
        session.add(Source(name=f"live{n}", lane="vendor_advisory", kind="rss",
                           url=f"https://example.invalid/{n}", auth_kind="none",
                           enabled=True, last_run_at=ago(hours=1), last_status="ok"))
    session.add(Source(name="dead", lane="general_news", kind="rss",
                       url="https://example.invalid/dead", auth_kind="none",
                       enabled=True, last_run_at=ago(days=6), last_status="ok"))
    session.flush()

    feeds = by_key(resources(session))["feeds"]
    assert feeds["stale"] is True
    assert "dead" in feeds["detail"]


def test_every_resource_declares_a_budget(session):
    for row in resources(session):
        assert row["key"] in BUDGETS, f"{row['key']} falls back to the default budget"
