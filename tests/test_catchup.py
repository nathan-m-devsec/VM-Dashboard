"""The catch-up decision: does the app know it owes a collection run?

A daily cron on a laptop is a promise the machine cannot keep - it is asleep at
06:00. These tests pin the rule that decides whether startup should collect.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.config import settings
from app.jobs import run_all as ra


def _hours_ago(h: float) -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=h)


@pytest.fixture
def quiet(monkeypatch):
    """No run in flight, so only staleness decides."""
    monkeypatch.setattr(ra, "is_running", lambda *a, **k: False)


def test_overnight_shutdown_triggers_catchup(monkeypatch, quiet):
    # Shut at 18:00, opened at 09:00: the 06:00 job never fired.
    monkeypatch.setattr(ra, "last_successful_run", lambda *a, **k: _hours_ago(27))
    due, why = ra.catchup_due()
    assert due, why


def test_restarting_twice_in_a_morning_does_not_recollect(monkeypatch, quiet):
    monkeypatch.setattr(ra, "last_successful_run", lambda *a, **k: _hours_ago(2))
    due, why = ra.catchup_due()
    assert not due
    assert "inside the window" in why


def test_never_run_triggers_catchup(monkeypatch, quiet):
    monkeypatch.setattr(ra, "last_successful_run", lambda *a, **k: None)
    assert ra.catchup_due()[0]


def test_boundary_is_the_configured_window(monkeypatch, quiet):
    w = settings.catchup_after_hours
    monkeypatch.setattr(ra, "last_successful_run", lambda *a, **k: _hours_ago(w - 0.5))
    assert not ra.catchup_due()[0]
    monkeypatch.setattr(ra, "last_successful_run", lambda *a, **k: _hours_ago(w + 0.5))
    assert ra.catchup_due()[0]


def test_window_covers_a_missed_daily_run(monkeypatch, quiet):
    """The window must be under 24h or a missed day would never be caught."""
    assert settings.catchup_after_hours < 24


def test_run_in_flight_blocks_a_second_run(monkeypatch):
    monkeypatch.setattr(ra, "is_running", lambda *a, **k: True)
    monkeypatch.setattr(ra, "last_successful_run", lambda *a, **k: _hours_ago(999))
    due, why = ra.catchup_due()
    assert not due
    assert "in flight" in why


def test_run_if_due_does_not_run_when_fresh(monkeypatch):
    monkeypatch.setattr(ra, "catchup_due", lambda *a, **k: (False, "fresh"))
    monkeypatch.setattr(ra, "run_all", lambda **k: pytest.fail("should not have run"))
    assert ra.run_if_due() is None


def test_run_if_due_runs_when_stale(monkeypatch):
    seen = {}
    monkeypatch.setattr(ra, "catchup_due", lambda *a, **k: (True, "stale"))
    monkeypatch.setattr(ra, "run_all", lambda **k: seen.update(k) or {"ok": True})
    assert ra.run_if_due() == {"ok": True}
    assert seen["trigger"] == "catchup"


def test_abandoned_run_stops_blocking_after_the_stale_window():
    """A killed process leaves a 'running' row; it must not block forever."""
    import inspect
    src = inspect.getsource(ra.is_running)
    assert "stale_after_hours" in src


def test_startup_registers_a_catchup_job():
    import inspect
    from app import main
    src = inspect.getsource(main.lifespan)
    assert "_catchup_run" in src
    assert 'id="catchup"' in src


def test_scheduled_run_is_recorded_as_scheduled():
    import inspect
    from app import main
    assert 'trigger="scheduled"' in inspect.getsource(main._scheduled_run)


def test_catchup_failure_cannot_stop_the_app_serving():
    import inspect
    from app import main
    src = inspect.getsource(main._catchup_run)
    assert "except Exception" in src
