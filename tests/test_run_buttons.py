"""Starting a refresh from the page it is reported on.

The morning sequence was three terminal commands in an order that matters, two
of which nothing automates. Printing them on the Freshness page made the order
visible; it still left the reader alt-tabbing to a shell, which is one busy
morning away from being skipped.

WHAT THIS IS NOT. The advisory-only rule is intact: these endpoints refresh
this board's own view of the world - the same feeds, the same GET-only,
certificate-pinned console client the scheduled runs already use. Nothing here
remediates a host, raises a ticket, notifies anyone, or writes a byte to a
system outside this application.

ONE AT A TIME, ACROSS ALL THREE, which is the property most of these tests
pin. Not one of each: findings count hosts, so an estate sweep running
alongside a resolve produces exactly the stale-estate percentages the ordering
exists to prevent. And a queue was rejected on purpose - it would let four
clicks stack four sweeps and be discovered an hour later.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db import Base, get_session
from app.main import app
from app.models import JobRun
from app.routes.jobs import STALE_RUN_HOURS, STEPS, running_job

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """A temporary database, and no job is ever actually launched."""
    engine = create_engine(f"sqlite:///{tmp_path / 'run.db'}")
    Base.metadata.create_all(engine)
    session = Session(engine)

    started: list[str] = []
    monkeypatch.setattr("app.routes.jobs._launch", lambda step: started.append(step))

    app.dependency_overrides[get_session] = lambda: session
    # The browser sends X-Requested-With on every mutating request (wall.js
    # adds it centrally), and app/main.py rejects writes without it. A test
    # client that omitted it would be testing a caller nothing resembles.
    with TestClient(app, headers={"X-Requested-With": "fetch"}) as client:
        yield client, session, started
    app.dependency_overrides.pop(get_session, None)
    session.close()


def running(s, job, hours_ago=0.0):
    s.add(JobRun(job=job, status="running", trigger="dashboard",
                 started_at=NOW - timedelta(hours=hours_ago)))
    s.commit()


# ------------------------------------------------------------ starting a step

@pytest.mark.parametrize("step", sorted(STEPS))
def test_every_step_the_page_offers_can_be_started(scratch, step):
    client, _, started = scratch
    r = client.post(f"/api/run/{step}")
    assert r.status_code == 200, r.text
    assert started == [step]
    assert r.json()["job"] == STEPS[step]["job"]


def test_an_unknown_step_is_refused(scratch):
    client, _, started = scratch
    assert client.post("/api/run/rm-rf").status_code == 404
    assert started == []


def test_the_pipeline_can_be_run_without_recollecting(scratch):
    """Re-resolving against a fresh estate must not mean ten more minutes of
    NVD when the 06:00 run already collected."""
    client, _, started = scratch
    assert client.post("/api/run/pipeline-skip-collect").status_code == 200
    assert started == ["pipeline-skip-collect"]


# --------------------------------------------------------------- one at a time

def test_a_second_run_of_the_same_step_is_refused(scratch):
    client, session, started = scratch
    running(session, "inventory")
    r = client.post("/api/run/inventory")
    assert r.status_code == 409
    assert started == []


def test_a_DIFFERENT_step_is_refused_while_one_is_running(scratch):
    """The property that matters. Two of these overlapping produces the exact
    stale-estate percentages the ordering exists to prevent."""
    client, session, started = scratch
    running(session, "inventory")
    assert client.post("/api/run/pipeline").status_code == 409
    assert client.post("/api/run/reconcile").status_code == 409
    assert started == []


def test_the_refusal_says_what_is_running(scratch):
    """"409" tells a reader nothing about what to do next."""
    client, session, _ = scratch
    running(session, "reconcile")
    assert "reconcile" in client.post("/api/run/inventory").json()["detail"]


def test_an_abandoned_run_stops_blocking_the_button(scratch):
    """A killed process or a closed laptop leaves a row saying "running"
    forever. Without this the button is dead until somebody edits the table."""
    client, session, started = scratch
    running(session, "pipeline", hours_ago=STALE_RUN_HOURS + 1)
    assert client.post("/api/run/pipeline").status_code == 200
    assert started == ["pipeline"]


def test_a_finished_run_does_not_block_anything(scratch):
    client, session, started = scratch
    session.add(JobRun(job="inventory", status="ok", trigger="manual",
                       started_at=NOW - timedelta(hours=1),
                       finished_at=NOW - timedelta(minutes=58)))
    session.commit()
    assert client.post("/api/run/inventory").status_code == 200


def test_a_job_this_page_does_not_offer_never_blocks_it(scratch):
    """A JobRun row for something the page has no button for (a one-off
    script, say) must not hold the buttons. eol-check and audit-absent are not
    examples: the page offers both, so they DO block -- see the next test."""
    client, session, started = scratch
    running(session, "some-one-off-script")
    assert running_job(session) is None
    assert client.post("/api/run/inventory").status_code == 200


def test_the_checks_block_like_every_other_step_now_the_page_runs_them(scratch):
    client, session, started = scratch
    running(session, "eol-check")
    assert running_job(session) == "eol-check"
    assert client.post("/api/run/inventory").status_code == 409


# ------------------------------------------------------------------- status

def test_status_reports_what_is_running(scratch):
    client, session, _ = scratch
    running(session, "pipeline")
    body = client.get("/api/run/status").json()
    assert body["running"] == "pipeline"
    assert body["jobs"]["pipeline"]["status"] == "running"


def test_status_with_nothing_running(scratch):
    client, _, _ = scratch
    body = client.get("/api/run/status").json()
    assert body["running"] is None
    assert set(body["jobs"]) == {"inventory", "pipeline", "reconcile", "morning",
                                 "full", "eol-check", "audit-absent", "accuracy-check", "stage",
                                 "patch-tuesday"}
    assert all(j["status"] == "never" for j in body["jobs"].values())


def test_status_carries_the_last_error_so_the_page_can_show_it(scratch):
    """A step that failed at 06:00 must not read as merely "not due"."""
    client, session, _ = scratch
    session.add(JobRun(job="inventory", status="error", trigger="scheduled",
                       started_at=NOW - timedelta(hours=2),
                       finished_at=NOW - timedelta(hours=2),
                       error="console unreachable"))
    session.commit()
    body = client.get("/api/run/status").json()
    assert body["jobs"]["inventory"]["status"] == "error"
    assert body["jobs"]["inventory"]["error"] == "console unreachable"


def test_the_latest_run_is_the_one_reported(scratch):
    client, session, _ = scratch
    session.add(JobRun(job="reconcile", status="error", trigger="manual",
                       started_at=NOW - timedelta(days=2),
                       finished_at=NOW - timedelta(days=2), error="old failure"))
    session.add(JobRun(job="reconcile", status="ok", trigger="manual",
                       started_at=NOW - timedelta(hours=1),
                       finished_at=NOW - timedelta(minutes=50)))
    session.commit()
    assert client.get("/api/run/status").json()["jobs"]["reconcile"]["status"] == "ok"


# ------------------------------------------- the page and the API agree

def test_every_runbook_step_maps_to_a_real_endpoint():
    """A button pointing at a step that does not exist would fail only when
    somebody pressed it on a busy morning."""
    from app.routes.freshness import RUNBOOK

    for entry in RUNBOOK:
        assert entry["key"] in STEPS
        if entry.get("alt_command"):
            assert f"{entry['key']}-skip-collect" in STEPS


def test_the_buttons_cover_every_step_the_runbook_lists():
    from app.routes.freshness import RUNBOOK

    keys = {e["key"] for e in RUNBOOK}
    # Composite steps are excluded on purpose: the runbook is a per-source
    # "when was this last pulled, is it overdue" table, and a button that runs
    # the other steps has no freshness of its own to report. The set is named in
    # jobs.py rather than matched by suffix here, so a new convenience button
    # cannot quietly acquire a runbook row that could never go stale.
    from app.routes.jobs import COMPOSITE_STEPS

    assert keys == set(STEPS) - COMPOSITE_STEPS


def test_a_later_finished_run_supersedes_an_orphan_of_the_same_job(scratch):
    """STALE_RUN_HOURS is the backstop for "nothing happened since". It is the
    wrong answer when the same job has since started AND finished: the two can
    never legitimately overlap, so the completed run proves the earlier row
    belongs to a dead process.

    Seen live: the scheduler's catch-up pipeline was killed by a server restart
    at 07:36, a manual pipeline ran cleanly 07:45-07:57, and the page still
    reported "pipeline is running" with every button disabled -- with the
    successful run sitting one row above the orphan.
    """
    client, session, started = scratch
    running(session, "pipeline", hours_ago=1)                  # killed mid-run
    session.add(JobRun(job="pipeline", status="ok", trigger="manual",
                       started_at=NOW - timedelta(minutes=50),  # started later
                       finished_at=NOW - timedelta(minutes=38)))
    session.commit()

    assert running_job(session) is None
    assert client.post("/api/run/pipeline").status_code == 200


def test_an_orphan_still_blocks_when_nothing_has_finished_since(scratch):
    """The guard above must not become a way to start a second concurrent run:
    a job that finished BEFORE the running row says nothing about it."""
    client, session, started = scratch
    session.add(JobRun(job="pipeline", status="ok", trigger="manual",
                       started_at=NOW - timedelta(hours=3),
                       finished_at=NOW - timedelta(hours=2, minutes=50)))
    session.commit()
    running(session, "pipeline", hours_ago=1)                  # the current run

    assert running_job(session) == "pipeline"
    assert client.post("/api/run/pipeline").status_code == 409


def test_one_job_finishing_does_not_unblock_a_different_one(scratch):
    """Supersession is per job. A completed inventory says nothing about a
    pipeline that is genuinely still going."""
    client, session, started = scratch
    running(session, "pipeline", hours_ago=1)
    session.add(JobRun(job="inventory", status="ok", trigger="manual",
                       started_at=NOW - timedelta(minutes=50),
                       finished_at=NOW - timedelta(minutes=40)))
    session.commit()

    assert running_job(session) == "pipeline"
