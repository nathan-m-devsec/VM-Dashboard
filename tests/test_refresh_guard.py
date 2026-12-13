"""One refresh at a time, from the first click.

A double click on "Run full refresh" started two full refreshes six seconds
apart. The one-at-a-time check read job_run, but a job writes its row only once
it is under way -- after the day's database copy -- so the second request saw
nothing running. Both reached the estate sweep, which from the dashboard ran
without the heavy-job lock the command line always took, wrote to the database
together and stuck there for over an hour; the second database copy pushed an
older day's copy out of the three kept; and the stuck rows would have blocked
every button for six hours after the restart that cleared them.

Each of those is pinned here.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import dbbackup, runguard
from app.core.dbbackup import daily_snapshot as REAL_DAILY_SNAPSHOT  # before conftest stubs it
from app.db import Base, get_session
from app.main import app
from app.models import JobRun

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
PAGE = (Path(__file__).resolve().parents[1] / "app" / "templates" / "freshness.html").read_text(
    encoding="utf-8")
H = {"X-Requested-With": "fetch"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    """A temporary database, and a launcher that starts nothing and -- like a
    real job in its first seconds -- has not released the slot yet."""
    engine = create_engine(f"sqlite:///{tmp_path / 'g.db'}")
    Base.metadata.create_all(engine)
    session = Session(engine)
    launched: list[str] = []
    monkeypatch.setattr("app.routes.jobs._launch", lambda step: launched.append(step))
    monkeypatch.setattr("app.routes.jobs._launch_stage", lambda key: launched.append(f"stage:{key}"))
    monkeypatch.setattr("app.routes.jobs._too_soon", lambda key: None)
    app.dependency_overrides[get_session] = lambda: session
    with TestClient(app, headers=H) as c:
        yield c, session, launched
    app.dependency_overrides.pop(get_session, None)
    session.close()


# ------------------------------------------------------ the double click

def test_a_double_click_starts_one_refresh(client):
    c, _, launched = client
    first, second = c.post("/api/run/full"), c.post("/api/run/full")
    assert first.status_code == 200
    assert second.status_code == 409 and "already starting or running" in second.json()["detail"]
    assert launched == ["full"]


def test_a_step_cannot_start_while_a_full_refresh_is_starting(client):
    c, _, launched = client
    assert c.post("/api/run/full").status_code == 200
    assert c.post("/api/run/stage/aged").status_code == 409
    assert c.post("/api/run/pipeline-skip-collect").status_code == 409
    assert launched == ["full"]


def test_a_refused_request_does_not_keep_the_slot(client):
    """409 from a running row, 429 from the rate limit, 404: none may leave
    the slot taken, or every button would stay dead until a restart."""
    c, session, launched = client
    session.add(JobRun(job="eol-check", status="running", trigger="dashboard", started_at=NOW))
    session.commit()
    assert c.post("/api/run/full").status_code == 409
    assert runguard.current() is None
    assert c.post("/api/run/stage/everything").status_code == 404
    assert runguard.current() is None


def test_the_rate_limit_refusal_frees_the_slot(client, monkeypatch):
    c, _, _ = client
    monkeypatch.setattr("app.routes.jobs._too_soon", lambda key: 12)
    assert c.post("/api/run/stage/ninja").status_code == 429
    assert runguard.current() is None


def test_status_says_starting_before_the_job_has_a_row(client):
    """So the page shows "starting" in those first seconds instead of idle."""
    c, _, _ = client
    c.post("/api/run/full")
    body = c.get("/api/run/status").json()
    assert body["starting"] == "full" and body["running"] == "full"


def test_the_slot_is_released_when_the_job_ends_even_if_it_fails(monkeypatch):
    from app.routes import jobs

    monkeypatch.setitem(jobs.WORK, "eol-check", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert runguard.claim("eol-check")
    jobs._launch("eol-check")
    for _ in range(50):
        if runguard.current() is None:
            break
        time.sleep(0.05)
    assert runguard.current() is None


# ------------------------------------------------------- the schedule too

def test_seven_oclock_does_not_start_beside_a_pressed_refresh(monkeypatch):
    from app import main
    from app.jobs import morning

    ran = []
    monkeypatch.setattr(morning, "run_full", lambda **kw: ran.append(kw))
    assert runguard.claim("stage:aged")
    main._scheduled_run()
    assert ran == []
    runguard.release()
    main._scheduled_run()
    assert ran == [{"trigger": "scheduled"}] and runguard.current() is None


def test_the_catch_up_waits_its_turn_too(monkeypatch):
    from app import main
    from app.jobs import morning

    ran = []
    monkeypatch.setattr(morning, "run_full_if_due", lambda **kw: ran.append(kw))
    assert runguard.claim("full")
    main._catchup_run()
    assert ran == []


# ---------------------------------------------- the estate sweep's lock

@pytest.mark.parametrize("stage", ["_inventory", "_reconcile"])
def test_the_estate_sweep_and_reconcile_take_the_heavy_job_lock(stage, monkeypatch):
    """As the command line always did. From the dashboard they ran without
    it, which is how two estate sweeps wrote the database at once."""
    from app.jobs import morning

    @contextmanager
    def taken(label):
        yield False

    monkeypatch.setattr("app.core.heavyjob.heavy_job", taken)
    monkeypatch.setattr("app.core.heavyjob.holder", lambda: "pipeline")
    out = getattr(morning, stage)()
    assert out == {"skipped": "waiting on pipeline"}


# ------------------------------------------------------ the daily copy

def test_two_refreshes_starting_together_make_one_daily_copy(monkeypatch):
    made = []
    today = set()

    def slow_snapshot():
        if today:                       # what once_per_day sees on disk
            return None
        time.sleep(0.2)                 # the copy takes a few seconds for real
        today.add(1)
        made.append(1)
        return "copy"

    monkeypatch.setattr(dbbackup, "snapshot", slow_snapshot)
    threads = [threading.Thread(target=REAL_DAILY_SNAPSHOT) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert made == [1]


# ------------------------------------- runs a dead server left "running"

def test_start_up_closes_runs_a_previous_server_left_running(tmp_path, monkeypatch):
    from app import main
    from app.config import settings

    engine = create_engine(f"sqlite:///{tmp_path / 'o.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for i, (job, trigger) in enumerate([("full", "dashboard"), ("inventory", "morning"),
                                            ("pipeline", "scheduled"), ("inventory", "manual")]):
            s.add(JobRun(id=i + 1, job=job, trigger=trigger, status="running",
                         started_at=NOW - timedelta(hours=1)))
        s.add(JobRun(id=9, job="full", trigger="dashboard", status="ok",
                     started_at=NOW - timedelta(days=1), finished_at=NOW - timedelta(days=1)))
        s.commit()

    @contextmanager
    def scope():
        with Session(engine) as s:
            yield s
            s.commit()

    monkeypatch.setattr("app.db.session_scope", scope)
    monkeypatch.setattr(settings, "close_orphaned_runs", True)
    main._abandon_orphaned_runs()

    with Session(engine) as s:
        rows = {r.id: r for r in s.query(JobRun)}
    assert [rows[i].status for i in (1, 2, 3)] == ["error"] * 3
    assert all("abandoned" in rows[i].error and rows[i].finished_at for i in (1, 2, 3))
    assert rows[4].status == "running", "a command-line run may still be going"
    assert rows[9].status == "ok"


def test_the_test_suite_never_closes_real_runs():
    """TestClient starts the app beside the real server on the same DB."""
    from app.config import settings

    assert settings.close_orphaned_runs is False


# ------------------------------------------------------------- the page

def test_the_page_blocks_the_second_click_before_anything_is_awaited():
    assert "let STARTING = false;" in PAGE
    assert "return STARTING || runningComposite()" in PAGE
    assert "async function guarded(fn)" in PAGE
    i = PAGE.index("async function startStage(key)")
    body = PAGE[i:PAGE.index("\n}\n", i)]
    assert body.index("STARTING = true;") < body.index("await ")



def test_a_second_copy_of_the_server_leaves_the_first_ones_runs_alone(tmp_path, monkeypatch):
    """A second copy started beside a running server (a second click on a
    desktop shortcut) must not close that server's live runs before failing
    to bind the port. Only the process holding the data folder's server lock
    may clean up."""
    import asyncio

    from app import main
    from app.config import settings
    from app.core import instance

    lock = tmp_path / "server.lock"
    monkeypatch.setattr(instance, "LOCK_PATH", lock)
    monkeypatch.setattr(instance, "_held", None)
    monkeypatch.setattr(settings, "close_orphaned_runs", True)
    monkeypatch.setattr(settings, "auto_refresh", False)
    cleaned = []
    monkeypatch.setattr(main, "_abandon_orphaned_runs", lambda: cleaned.append(1))

    # The first server: holds the lock through its own handle.
    first = open(lock, "a+b")
    if instance._fcntl:
        instance._fcntl.flock(first.fileno(), instance._fcntl.LOCK_EX | instance._fcntl.LOCK_NB)
    else:
        first.seek(0)
        instance._msvcrt.locking(first.fileno(), instance._msvcrt.LK_NBLCK, 1)
    try:
        async def boot():
            async with main.lifespan(None):
                pass
        asyncio.run(boot())
        assert cleaned == [], "the second copy closed the first server's runs"
    finally:
        if instance._fcntl:
            instance._fcntl.flock(first.fileno(), instance._fcntl.LOCK_UN)
        else:
            first.seek(0)
            instance._msvcrt.locking(first.fileno(), instance._msvcrt.LK_UNLCK, 1)
        first.close()

    # The first server gone: the next start owns the data and cleans up.
    asyncio.run(boot())
    assert cleaned == [1]
    if instance._held is not None:
        instance._held.close()


def test_the_server_lock_sits_beside_the_database_it_protects():
    """A test run with a scratch EW_DATA_DIR but the real database would take
    a lock in the scratch folder, think it was the only server, and close the
    live server's refresh. The runs are rows in the database, so the lock
    is keyed to the database."""
    from app.config import settings
    from app.core import instance

    assert instance.LOCK_PATH.parent.parent == settings.db_file.parent


def test_a_test_run_never_cleans_up_runs_whatever_its_fixtures_scope():
    """The session-wide guard in tests/conftest.py, in force before any
    module-scoped TestClient starts the app."""
    from app.config import settings

    assert settings.close_orphaned_runs is False


@pytest.mark.parametrize("module", ["reconcile", "eol_check", "audit_absent"])
def test_dashboard_runs_record_who_started_them(module):
    """They all said "manual", so a run a restart cut off looked like a
    command-line one and was never closed."""
    import inspect
    import importlib

    src = inspect.getsource(importlib.import_module(f"app.jobs.{module}").run_and_store)
    assert 'trigger: str = "manual"' in src and "trigger=trigger" in src
