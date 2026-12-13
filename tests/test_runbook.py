"""The morning sequence belongs on the board, not in someone's memory.

Three jobs have to run and only one of them runs itself: the pipeline is on a
06:00 UTC cron with a startup catch-up, while the Rapid7 estate pull and the
console reconcile are manual. Nothing on the dashboard said so, so the two that
matter most for accuracy were the two most likely to be forgotten.

ORDER IS LOAD-BEARING. Findings count hosts, so the estate must be swept before
they are resolved - do it the other way round and every percentage on the wall
describes yesterday's estate while looking exactly as confident. That mistake
was made during this board's own build. Reconcile goes last because it compares
our verdicts against the console's, and running it mid-refresh reports a
disagreement that is really a timing gap.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import JobRun
from app.routes.freshness import RUNBOOK, runbook

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def ran(s, job, hours_ago, seconds=60, status="ok"):
    started = NOW - timedelta(hours=hours_ago)
    s.add(JobRun(job=job, status=status, trigger="manual", started_at=started,
                 finished_at=started + timedelta(seconds=seconds)))
    s.flush()


def steps(s):
    return {x["job"]: x for x in runbook(s, NOW)}


# --------------------------------------------------------------- the order

def test_the_estate_is_pulled_before_anything_resolves():
    """The whole reason the sequence is numbered."""
    order = [entry["job"] for entry in RUNBOOK]
    assert order == ["inventory", "pipeline", "reconcile", "eol-check", "audit-absent",
                     "accuracy-check", "patch-tuesday"]


def test_every_step_carries_a_command_a_reason_and_a_number():
    """A runbook a reader has to interpret is not a runbook."""
    for entry in RUNBOOK:
        assert entry["command"].startswith("python -m app.jobs.")
        assert entry["why"].strip()
        assert isinstance(entry["step"], int)
    assert [e["step"] for e in RUNBOOK] == [1, 2, 3, 4, 5, 6, 7]


def test_every_runbook_step_claims_to_run_itself():
    """All three ARE stages of the 06:00 morning refresh now.

    This asserted {"pipeline"} while the estate pull and the reconcile were
    genuinely manual-only, and the point stands in the other direction: the page
    must not tell a reader to press a button the cron already pressed. An exact
    set either way, because both errors are invisible to the person reading it.
    """
    automatic = {e["job"] for e in RUNBOOK if e["scheduled"]}
    assert automatic == {"inventory", "pipeline", "reconcile"}


# ------------------------------------------------- due comes from the history

def test_a_step_that_has_never_run_is_due(session):
    for step in runbook(session, NOW):
        assert step["due"] is True
        assert step["last_status"] == "never"
        assert step["last_age"] == "never run"


def test_a_step_run_this_morning_is_not_due(session):
    ran(session, "inventory", hours_ago=2)
    assert steps(session)["inventory"]["due"] is False


def test_a_step_past_its_budget_is_due_again(session):
    """Inventory's budget is 26h - a sweep from the day before yesterday is
    not a sweep you can stand a percentage on."""
    ran(session, "inventory", hours_ago=30)
    step = steps(session)["inventory"]
    assert step["due"] is True and step["budget_hours"] == 26


def test_the_latest_run_is_the_one_reported(session):
    ran(session, "reconcile", hours_ago=200)
    ran(session, "reconcile", hours_ago=3, seconds=445)
    step = steps(session)["reconcile"]
    assert step["due"] is False
    assert step["took_seconds"] == 445


def test_how_long_it_took_is_shown_so_the_morning_can_be_planned(session):
    ran(session, "pipeline", hours_ago=1, seconds=874)
    assert steps(session)["pipeline"]["took_seconds"] == 874


def test_an_unfinished_run_reports_no_duration(session):
    started = NOW - timedelta(minutes=5)
    session.add(JobRun(job="pipeline", status="running", trigger="manual",
                       started_at=started, finished_at=None))
    session.flush()
    step = steps(session)["pipeline"]
    assert step["took_seconds"] is None
    assert step["last_status"] == "running"


def test_a_failed_run_still_counts_as_recent_but_says_it_failed(session):
    """Due is about age. Whether it WORKED is a separate column, and
    collapsing the two would hide a job that has been failing all week."""
    ran(session, "inventory", hours_ago=1, status="error")
    step = steps(session)["inventory"]
    assert step["due"] is False
    assert step["last_status"] == "error"


def test_the_steps_come_back_in_order_whatever_the_history(session):
    ran(session, "reconcile", hours_ago=1)
    ran(session, "inventory", hours_ago=40)
    assert [s["job"] for s in runbook(session, NOW)] == [
        "inventory", "pipeline", "reconcile", "eol-check", "audit-absent", "accuracy-check",
        "patch-tuesday"]


def test_the_pipeline_offers_the_cheaper_command_too(session):
    """Re-resolving against a fresh estate must not mean re-hitting NVD for
    ten minutes when the 06:00 run already collected."""
    step = steps(session)["pipeline"]
    assert step["alt_command"].endswith("--skip-collect")
    assert step["alt_when"].strip()


# ---------------------------------------------------------------------------
# catching up after the machine sleeps
# ---------------------------------------------------------------------------

@pytest.fixture
def scheduling_on(monkeypatch):
    """These pin how the schedule behaves WHEN IT IS ON. The suite runs with it
    off (tests/conftest.py), and the contract they guard has to hold on the
    server, where it is on."""
    from app.config import settings

    monkeypatch.setattr(settings, "auto_refresh", True)


def test_the_catchup_is_polled_not_only_run_at_startup(scheduling_on):
    """A cron only fires while this process is awake, and the startup catch-up
    only fires when the app restarts. A laptop that sleeps from Friday to Monday
    does neither: observed exactly that, with the server still up, the board 67
    hours stale, and the scheduler reporting nothing wrong.

    The poll asks the same question on a timer. It cannot over-collect --
    catchup_due is the guard and declines inside the window -- so the test pins
    that the job EXISTS and repeats, not what it decides.
    """
    from apscheduler.triggers.interval import IntervalTrigger

    from app.main import lifespan, scheduler  # noqa: F401  (import side effects)
    import asyncio

    async def _boot():
        async with lifespan(None):
            return {j.id: j for j in scheduler.get_jobs()}

    jobs = asyncio.run(_boot())

    assert "catchup-poll" in jobs, "nothing re-checks after a sleep"
    poll = jobs["catchup-poll"]
    assert isinstance(poll.trigger, IntervalTrigger), "a one-shot cannot cover a wake"
    assert poll.trigger.interval.total_seconds() <= 3600, (
        "a wake should be noticed within the hour")

    # The daily cron is keyed on whatever job it runs -- it was "pipeline" and
    # is now "morning". Read from the app rather than retyped, so renaming the
    # scheduled job does not fail a test about the catch-up poll.
    from app.main import SCHEDULED_JOB

    assert SCHEDULED_JOB in jobs and "catchup" in jobs, (
        "the poll is an addition; the daily cron and startup catch-up both stay")


def test_the_catchup_jobs_run_however_late_they_are(scheduling_on):
    """THE BUG THIS CAUGHT, TWICE.

    APScheduler defaults misfire_grace_time to ONE SECOND, and a job that fires
    later than its grace window is skipped rather than run. While a machine
    sleeps, an interval job's fire times pass unfired; on wake every one of them
    is more than a second late and is discarded. So the poll written specifically
    to survive a sleep was defeated by exactly that.

    Observed over a weekend: the server stayed up from Friday afternoon, the
    board was 66 hours stale, and not one catch-up had even been attempted.

    None means "run it however late it is", which is the correct policy here
    because lateness is the trigger rather than a problem -- run_morning_if_due
    is itself the guard and declines inside the window, so a late firing is
    either needed or a no-op. A number here, of any size, reintroduces a sleep
    longer than that number.
    """
    import asyncio

    from app.main import lifespan, scheduler

    async def _boot():
        async with lifespan(None):
            return {j.id: j for j in scheduler.get_jobs()}

    jobs = asyncio.run(_boot())
    for jid in ("catchup", "catchup-poll"):
        assert jobs[jid].misfire_grace_time is None, (
            f"{jid} would be skipped after a sleep longer than its grace window")
