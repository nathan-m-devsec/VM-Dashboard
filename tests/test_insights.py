"""The deadline timeline, software map, feed history and year comparison
(app/routes/insights.py): each says what it does not know."""
from __future__ import annotations

from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs.collect import _note_run
from app.models import Asset, Cve, Finding, KevEntry, Source, SourceRun
from app.routes.insights import deadlines, feed_history, kev_pace, software_map

ROOT = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 20)
SEEN = datetime(2026, 12, 13, 21)


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def add(s, cve, confidence="vulnerable", *, plane="corporate", state="open", hosts=3, due=None, kev=True, **cve_fields):
    if s.get(Cve, cve) is None:
        s.add(Cve(cve_id=cve, **{"vendor": "Example", "product": "Widget", **cve_fields}))
        if kev:
            s.add(KevEntry(cve_id=cve, date_added=date(2026, 12, 1), due_date=due, source="cisa"))
    s.add(Finding(cve_id=cve, plane=plane, confidence=confidence, state=state, asset_count=hosts,
                  first_seen=SEEN, last_seen=SEEN))
    s.flush()


# --------------------------------------------------------------- deadlines

def test_deadlines_run_from_the_most_overdue(session):
    add(session, "CVE-2026-1", due=date(2026, 12, 25))
    add(session, "CVE-2026-2", due=date(2026, 12, 4))
    add(session, "CVE-2026-3", due=TODAY)
    d = deadlines(session, today=TODAY)
    assert [(r["cve_id"], r["days_left"]) for r in d["rows"]] == [
        ("CVE-2026-2", -16), ("CVE-2026-3", 0), ("CVE-2026-1", 5)]
    assert d["overdue"] == 1                    # due today is not overdue yet
    assert d["checked"] == "2026-12-13"         # when the machines were last looked at


def test_a_deadline_needs_an_open_vulnerable_verdict(session):
    add(session, "CVE-2026-1", "confirmed_absent", due=TODAY)
    add(session, "CVE-2026-2", "present_version_unknown", due=TODAY)
    add(session, "CVE-2026-3", state="accepted", due=TODAY)
    add(session, "CVE-2026-4", kev=False)
    d = deadlines(session, today=TODAY)
    assert d["rows"] == d["undated"] == [] and d["checked"] is None


def test_an_exploited_cve_with_no_date_is_listed_apart(session):
    add(session, "CVE-2026-1", due=None)
    d = deadlines(session, today=TODAY)
    assert d["rows"] == [] and [r["cve_id"] for r in d["undated"]] == ["CVE-2026-1"]


def test_a_cve_on_both_planes_is_one_bar(session):
    add(session, "CVE-2026-1", hosts=3, due=TODAY)
    add(session, "CVE-2026-1", hosts=4, plane="product")
    (row,) = deadlines(session, today=TODAY)["rows"]
    assert row["hosts"] == 7 and row["planes"] == ["corporate", "product"]


# ------------------------------------------------------------ software map

def install(s, host, product, version="1.0", vendor="Example"):
    s.add(Asset(hostname=host, vendor=vendor, product=product, version=version, plane="corporate", site="Site A",
                source_system="rapid7"))
    s.flush()


def test_the_map_colours_each_product_by_its_worst_cve(session):
    for h in ("edi-uk-0001", "edi-uk-0002"):
        install(session, h, "Widget")
    install(session, "edi-uk-0003", "Gadget")
    install(session, "edi-uk-0003", "Doubtful", version=None)
    add(session, "CVE-2026-1", due=TODAY, fixed_versions=["2.0"])
    add(session, "CVE-2026-2", "present_version_unknown", kev=False, product="Doubtful", fixed_versions=["2.0"])
    got = {p["product"]: p for p in software_map(session)["products"]}
    assert got["Widget"]["state"] == "exploit" and got["Widget"]["hosts"] == 2
    assert got["Widget"]["exploited"] == ["CVE-2026-1"]
    assert got["Doubtful"]["state"] == "none"   # unknown, never drawn as clear
    assert got["Gadget"]["state"] == "clear"


def test_the_map_follows_a_changed_verdict(session):
    install(session, "edi-uk-0001", "Widget")
    add(session, "CVE-2026-1", due=TODAY, fixed_versions=["2.0"])
    assert software_map(session)["products"][0]["state"] == "exploit"
    session.execute(select(Finding)).scalars().one().confidence = "confirmed_absent"
    session.flush()
    assert software_map(session)["products"][0]["state"] == "clear"


# ------------------------------------------------------------ feed history

def feed(s, name, status="ok", at=SEEN, items=5):
    src = Source(name=name, lane="kev_epss", kind="json", url="https://example.com", last_run_at=at,
                 last_status=status, last_item_count=items)
    s.add(src)
    s.flush()
    return src


def test_every_run_is_kept_and_the_last_of_a_day_counts(session):
    src = feed(session, "Feed", "error", datetime(2026, 12, 12, 6))
    _note_run(session, src)
    src.last_run_at, src.last_status = datetime(2026, 12, 13, 6), "error"
    _note_run(session, src)
    src.last_run_at, src.last_status, src.last_item_count = datetime(2026, 12, 13, 9), "ok", 8
    _note_run(session, src)
    session.flush()
    (got,) = feed_history(session, 10, today=TODAY)["feeds"]
    assert got["days"] == {"2026-12-12": {"status": "error", "items": 0},
                           "2026-12-13": {"status": "ok", "items": 8}}


def test_a_day_without_a_run_is_left_out_not_called_ok(session):
    feed(session, "Feed")
    d = feed_history(session, 10, today=TODAY)
    assert list(d["feeds"][0]["days"]) == ["2026-12-13"]    # and nothing since
    assert d["since"] == "2026-12-13" and d["simulated"] is None


def test_a_switched_off_feed_is_named_not_drawn(session):
    feed(session, "Off", "disabled", at=None)
    d = feed_history(session, 10, today=TODAY)
    assert d["feeds"] == [] and d["off"] == ["Off"]


def test_made_up_runs_are_declared(session):
    feed(session, "Feed")
    session.add(SourceRun(source="Feed", ran_at=datetime(2026, 12, 12, 6), status="ok", item_count=1, simulated=True))
    session.flush()
    assert feed_history(session, 10, today=TODAY)["simulated"] == ["2026-12-12", "2026-12-12"]


def test_the_demo_history_replaces_only_itself(session):
    from seed.feed_history_demo import seed
    src = feed(session, "Feed")
    _note_run(session, src)
    first = seed(session)
    assert first and seed(session) == first
    rows = session.execute(select(SourceRun)).scalars().all()
    assert len(rows) == first + 1 and sum(not r.simulated for r in rows) == 1


# ---------------------------------------------------------------- kev pace

def listed(s, n, added, days=3, source="cisa"):
    s.add(KevEntry(cve_id=f"CVE-2020-{n}", date_added=added, due_date=added + timedelta(days=days), source=source))


def test_the_same_weeks_are_compared(session):
    feed(session, "CISA KEV")
    listed(session, 1, date(2024, 1, 1))
    listed(session, 2, date(2025, 12, 1), days=21)
    listed(session, 3, date(2026, 12, 1))
    listed(session, 4, date(2026, 12, 2))
    listed(session, 5, date(2026, 12, 2), source="vulncheck")   # optional list, so left out
    session.flush()
    d = kev_pace(session)
    assert (d["end"], d["now"]["added"], d["before"]["added"]) == ("2026-12-13", 2, 1)
    assert (d["now"]["allowed_days"], d["before"]["allowed_days"]) == (3, 21)
    assert len(d["series"]) == 53 and d["series"][-1] == {"date": "2026-12-13", "now": 2, "before": 1}


def test_a_year_not_held_is_unknown_not_zero(session):
    feed(session, "CISA KEV")
    listed(session, 1, date(2026, 6, 1))
    session.flush()
    d = kev_pace(session)
    assert d["before"] is None and d["series"][0]["now"] is None
    assert kev_pace_empty()["ready"] is False


def kev_pace_empty():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        return kev_pace(s)


# ------------------------------------------------------------------- pages

@pytest.mark.parametrize("page, host, call", [
    ("analyst.html", "deadlines", "nxDeadlines("), ("vm/reports.html", "kevpace", "nxKevPace("),
    ("vm/software.html", "softmap", "nxSoftwareMap("), ("freshness.html", "feedhistory", "nxFeedHistory(")])
def test_each_picture_has_a_place_and_is_drawn(page, host, call):
    text = (ROOT / "app" / "templates" / page).read_text(encoding="utf-8")
    assert f'id="{host}"' in text and call in text


def test_the_reach_diagram_says_what_it_is_not():
    js = (ROOT / "app" / "static" / "insights.js").read_text(encoding="utf-8")
    assert "not how an attacker could move" in js
    assert "nxReach(" in (ROOT / "app" / "static" / "look.js").read_text(encoding="utf-8")
