"""A banner on every page when the last
full refresh went wrong. Failed steps and an overdue scheduled refresh are red;
warnings and skips are amber; a step re-run cleanly since clears itself."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.refresh_alert import alert
from app.db import Base
from app.models import JobRun

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 20, 9, 0)


@pytest.fixture
def s(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'a.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def stage(key, ok=True, error=None, warning=None, skipped=None, label=None):
    return key, {"stage": key, "label": label or key.title(), "ok": ok, "error": error,
                 "warning": warning, "skipped": skipped}


def run(s, job, started, *stages, status="ok", error=None):
    row = JobRun(job=job, trigger="t", status=status, started_at=started,
                 finished_at=started + timedelta(minutes=40), error=error,
                 summary={**dict(stages), "progress": {"index": 1}})
    s.add(row)
    s.commit()
    return row


def test_a_clean_refresh_says_nothing(s):
    run(s, "full", NOW - timedelta(hours=2), stage("ninja"), stage("crowdstrike"))
    assert alert(s, NOW, scheduled=True)["level"] is None


def test_nothing_before_the_first_refresh(s):
    assert alert(s, NOW, scheduled=True)["level"] is None


def test_a_failed_step_is_red_and_named(s):
    run(s, "full", NOW - timedelta(hours=2), stage("ninja"),
        stage("crowdstrike", ok=False, error="RuntimeError: HTTP 403", label="CrowdStrike sensors"),
        status="error")
    a = alert(s, NOW, scheduled=False)
    assert a["level"] == "red"
    assert a["failed"] == [{"stage": "crowdstrike", "label": "CrowdStrike sensors",
                            "error": "RuntimeError: HTTP 403"}]


def test_a_warning_or_a_skip_is_amber(s):
    run(s, "full", NOW - timedelta(hours=2), stage("pipeline", warning="12 of 17 feeds failed"),
        stage("ninja", ok=False, skipped="already refreshing"), status="degraded")
    a = alert(s, NOW, scheduled=False)
    assert a["level"] == "amber" and a["failed"] == []
    assert [w["stage"] for w in a["warnings"]] == ["pipeline"]
    assert [k["stage"] for k in a["skipped"]] == ["ninja"]


def test_a_step_rerun_cleanly_since_clears_itself(s):
    full = run(s, "full", NOW - timedelta(hours=3),
               stage("crowdstrike", ok=False, error="boom"), stage("osv", ok=False, error="boom"),
               status="error")
    run(s, "stage", full.started_at + timedelta(hours=1), stage("crowdstrike"))
    a = alert(s, NOW, scheduled=False)
    assert [f["stage"] for f in a["failed"]] == ["osv"]


def test_a_rerun_that_failed_again_does_not_clear(s):
    full = run(s, "full", NOW - timedelta(hours=3), stage("osv", ok=False, error="boom"), status="error")
    run(s, "stage", full.started_at + timedelta(hours=1), stage("osv"))
    run(s, "stage", full.started_at + timedelta(hours=2), stage("osv", ok=False, error="again"),
        status="error")
    assert [f["stage"] for f in alert(s, NOW, scheduled=False)["failed"]] == ["osv"]


def test_a_stopped_schedule_is_red_only_where_the_refresh_is_scheduled(s):
    run(s, "full", NOW - timedelta(hours=30), stage("ninja"))
    assert alert(s, NOW, scheduled=True)["overdue_hours"] == 29
    assert alert(s, NOW, scheduled=True)["level"] == "red"
    # The laptop runs it by hand (EW_AUTO_REFRESH=false): a missed day is not a fault.
    assert alert(s, NOW, scheduled=False)["level"] is None


def test_a_run_in_progress_is_not_overdue(s):
    run(s, "full", NOW - timedelta(hours=30), stage("ninja"))
    s.add(JobRun(job="full", trigger="t", status="running", started_at=NOW - timedelta(minutes=5)))
    s.commit()
    a = alert(s, NOW, scheduled=True)
    assert a["running"] is True and a["overdue_hours"] is None and a["level"] is None


def test_a_run_that_died_before_its_stages_is_a_failure(s):
    run(s, "full", NOW - timedelta(hours=2), status="error", error="abandoned: server restarted")
    a = alert(s, NOW, scheduled=False)
    assert a["level"] == "red" and a["failed"][0]["error"] == "abandoned: server restarted"


def test_every_page_carries_the_banner():
    base = (ROOT / "app/templates/base.html").read_text(encoding="utf-8")
    js = (ROOT / "app/static/look.js").read_text(encoding="utf-8")
    assert 'id="refresh-alert"' in base and 'href="/collection"' in base
    assert "if ($('#refresh-alert')) nxRefreshAlert();" in js
    assert "api('/api/run/alert')" in js
    # Hidden until the problem changes, not forever.
    assert "`nx-refalert:${d.run_id}:${d.level}:${bits.join('|')}`" in js
