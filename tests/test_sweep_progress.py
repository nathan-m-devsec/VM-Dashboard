"""The estate sweep: shorter waits, and progress you can see.

A sweep that normally takes 2 minutes can take 23 when one page sits the full
10-minute read limit with nothing arriving, then comes back at once when asked
again, while the Collection page says nothing but "Rapid7 estate sweep" the
whole time. So: a 2-minute limit, up to three retries each at half the
page size on a fresh connection, paging by record offset so a smaller page is
never followed by a gap or a repeat -- and the sweep writes where it has got to
(site, page, assets so far, how long it has been waiting) for the page to show.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.collectors import rapid7
from app.routes.jobs import sweep_sub

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


class Resp:
    def __init__(self, records, total):
        self.records, self.total = records, total

    def raise_for_status(self):
        pass

    def json(self):
        return {"resources": [{"id": i} for i in self.records],
                "page": {"totalResources": self.total,
                         "totalPages": -(-self.total // 200)}}


class FakeConsole:
    """`total` records; times out the listed (offset, size) requests."""

    def __init__(self, total, time_out=()):
        self.total = total
        self.time_out = list(time_out)
        self.asked: list[tuple[int, int]] = []

    def get(self, url):
        size = int(re.search(r"size=(\d+)", url).group(1))
        page = int(re.search(r"page=(\d+)", url).group(1))
        offset = page * size
        self.asked.append((offset, size))
        if (offset, size) in self.time_out:
            self.time_out.remove((offset, size))
            raise httpx.ReadTimeout("no answer")
        return Resp(range(offset, min(offset + size, self.total)), self.total)


def ids(console, **kw):
    return [r["id"] for r in rapid7._iter_paged(console, "/api/3/assets", "assets", 200, **kw)]


def test_a_dead_connection_costs_two_minutes_not_ten():
    assert rapid7.TIMEOUT.read <= 120
    assert rapid7.PAGE_RETRIES >= 2


def test_a_page_that_times_out_is_asked_again_smaller_with_nothing_missed_or_repeated():
    console = FakeConsole(450, time_out=[(200, 200)])
    assert ids(console) == list(range(450))
    # 200 at 0, then the timed-out 200 at 200, then 100 at 200, 100 at 300,
    # and back to full size at 400.
    assert console.asked == [(0, 200), (200, 200), (200, 100), (300, 100), (400, 200)]


def test_it_keeps_halving_down_to_25_before_giving_up():
    console = FakeConsole(300, time_out=[(0, 200), (0, 100), (0, 50), (0, 25)])
    with pytest.raises(httpx.ReadTimeout):
        ids(console)
    assert console.asked == [(0, 200), (0, 100), (0, 50), (0, 25)]


def test_two_timeouts_on_one_page_still_recover():
    console = FakeConsole(260, time_out=[(0, 200), (0, 100)])
    assert ids(console) == list(range(260))


def test_progress_is_reported_as_it_goes():
    events = []
    console = FakeConsole(450, time_out=[(200, 200)])
    ids(console, on_progress=events.append)
    kinds = [e["event"] for e in events]
    assert kinds[:2] == ["asking", "page"] and "retry" in kinds
    pages = [e for e in events if e["event"] == "page"]
    assert sum(e["records"] for e in pages) == 450
    assert pages[0]["pages"] == 3


# ------------------------------------------------- what the page shows

def test_the_line_says_site_page_and_count():
    line = sweep_sub({"site": 7, "sites": 18, "page": 2, "pages": 3, "assets": 812,
                      "asking_since": (NOW - timedelta(seconds=3)).isoformat()}, NOW)
    assert line == "site 7 of 18 · page 2 of 3 · 812 assets so far"


def test_a_slow_page_says_it_is_waiting_on_rapid7():
    line = sweep_sub({"site": 7, "sites": 18, "page": 2, "assets": 812,
                      "asking_since": (NOW - timedelta(seconds=130)).isoformat()}, NOW)
    assert line.endswith("waiting on Rapid7 2 min 10s")


def test_a_retry_says_so():
    line = sweep_sub({"site": 3, "sites": 18, "page": 1, "assets": 0, "retry": 100,
                      "asking_since": NOW.isoformat()}, NOW)
    assert "asked again with smaller pages (100)" in line


def test_the_sweep_records_progress_on_its_own_row(monkeypatch):
    from contextlib import contextmanager

    from app.jobs import inventory

    class Row:
        status = "running"
        summary = None

    row = Row()

    @contextmanager
    def scope():
        class S:
            def get(self, _m, _i):
                return row
        yield S()

    monkeypatch.setattr("app.db.session_scope", scope)
    prog = inventory.SweepProgress(5)
    prog({"event": "site", "site": 7, "sites": 18, "name": "UK Servers"})
    prog({"event": "asking", "page": 1, "pages": 2})
    prog({"event": "page", "page": 1, "pages": 2, "records": 200})
    assert row.summary["progress"]["site"] == 7
    assert row.summary["progress"]["assets"] == 200
    assert row.summary["progress"]["asking_since"] is None


def test_a_failed_progress_write_never_fails_the_sweep(monkeypatch):
    from app.jobs import inventory

    def boom():
        raise RuntimeError("database is locked")

    monkeypatch.setattr("app.db.session_scope", boom)
    inventory.SweepProgress(5)({"event": "asking", "page": 1})       # no exception


def test_the_collection_page_shows_the_sweeps_line(tmp_path):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.db import Base, get_session
    from app.main import app
    from app.models import JobRun

    engine = create_engine(f"sqlite:///{tmp_path / 's.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    # Its own clock, not the module's NOW: the endpoint reads the real time, and
    # in a full run this test is reached minutes after the module was loaded.
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    started = now - timedelta(minutes=3)
    s.add(JobRun(job="full", status="running", trigger="dashboard", started_at=now - timedelta(minutes=5),
                 summary={"progress": {"index": 4, "total": 14, "stage": "inventory",
                                       "label": "Rapid7 estate sweep",
                                       "stage_started_at": started.isoformat()}, "done": []}))
    s.add(JobRun(job="inventory", status="running", trigger="morning", started_at=started,
                 summary={"progress": {"site": 7, "sites": 18, "page": 2, "pages": 3, "assets": 812,
                                       "asking_since": (now - timedelta(seconds=95)).isoformat()}}))
    s.commit()
    app.dependency_overrides[get_session] = lambda: s
    try:
        with TestClient(app) as c:
            sub = c.get("/api/run/live").json()["current"]["sub"]
    finally:
        app.dependency_overrides.pop(get_session, None)
        s.close()
    assert sub.startswith("site 7 of 18 · page 2 of 3 · 812 assets so far · waiting on Rapid7 1 min")
