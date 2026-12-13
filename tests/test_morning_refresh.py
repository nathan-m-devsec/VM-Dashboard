"""The morning refresh: one button, eight stages, in an order that matters.

WHY THE ORDER IS THE FEATURE. Two pairs of stages genuinely depend on each
other, and getting either wrong leaves a board that LOOKS refreshed:

  - the malicious-package lane matches GitHub's malware advisories against the
    Checkmarx inventory, so collecting before refreshing that inventory matches
    today's advisories against yesterday's dependencies;
  - the OSV sweep reads the same cached inventory, so it is after it too.

Pressed by hand these were four separate buttons across two halves of the app
with nothing on screen saying they had an order.
"""
from __future__ import annotations

import pytest

from app.jobs import morning


@pytest.fixture
def ran(monkeypatch):
    """Record the order stages run in, without running any of them."""
    order: list[str] = []

    def fake_vm(key):
        order.append(key)
        return {"source": key}

    monkeypatch.setattr(morning, "_vm_refresh", fake_vm)
    monkeypatch.setattr(morning, "APP_STAGES", {
        name: (lambda n=name: (order.append(n), {"ok": True})[1])
        for name in ("inventory", "pipeline", "reconcile")})
    monkeypatch.setattr(morning, "init_db", lambda: None)
    monkeypatch.setattr(morning, "session_scope", _null_scope)
    return order


class _Rec:
    id = 1
    def __init__(self): self.status = None; self.summary = None; self.error = None
    finished_at = None


class _Session:
    def __init__(self): self._rec = _Rec()
    def add(self, obj): obj.id = 1
    def flush(self): pass
    def get(self, _model, _id): return self._rec


class _null_scope:
    _session = _Session()
    def __enter__(self): return self._session
    def __exit__(self, *a): return False
    def __init__(self, *a, **k): pass


# --- the order ---

def test_checkmarx_runs_before_the_pipeline_that_matches_against_it(ran):
    morning.run_morning()
    assert ran.index("checkmarx") < ran.index("pipeline")


def test_checkmarx_runs_before_the_osv_sweep_that_reads_it(ran):
    morning.run_morning()
    assert ran.index("checkmarx") < ran.index("osv")


def test_the_vendor_pulls_run_before_the_estate_sweep_that_loads_them(ran):
    """inventory scopes the Rapid7 asset records by NinjaOne's roster; run
    first it would scope them by yesterday's."""
    morning.run_morning()
    for src in ("ninja", "freshservice"):
        assert ran.index(src) < ran.index("inventory")


def test_reconcile_is_last(ran):
    morning.run_morning()
    assert ran[-1] == "reconcile"


def test_every_declared_stage_actually_runs(ran):
    morning.run_morning()
    assert ran == [key for key, _, _ in morning.STAGES]


# --- resilience ---

def test_a_failed_stage_does_not_stop_the_rest(monkeypatch, ran):
    """These are independent sources behind different credentials and network
    paths. One being down is a normal Tuesday."""
    def boom(key):
        ran.append(key)
        if key == "ninja":
            raise RuntimeError("NinjaOne token expired")
        return {"source": key}

    monkeypatch.setattr(morning, "_vm_refresh", boom)
    out = morning.run_morning()
    assert ran == [key for key, _, _ in morning.STAGES]
    assert out["ok"] is False
    assert out["failed"] == ["ninja"]


def test_a_failure_is_reported_with_its_reason(monkeypatch, ran):
    def boom(key):
        ran.append(key)
        if key == "checkmarx":
            raise RuntimeError("credentials not set up")
        return {"source": key}

    monkeypatch.setattr(morning, "_vm_refresh", boom)
    stage = next(s for s in morning.run_morning()["stages"] if s["stage"] == "checkmarx")
    assert stage["ok"] is False
    assert "credentials not set up" in stage["error"]


def test_a_stage_already_running_elsewhere_is_skipped_not_failed(monkeypatch, ran):
    """The individual buttons take the same advisory lock. Pressing both is a
    collision, not a fault."""
    def busy(key):
        ran.append(key)
        return {"skipped": "already refreshing"} if key == "freshservice" else {"source": key}

    monkeypatch.setattr(morning, "_vm_refresh", busy)
    out = morning.run_morning()
    assert out["failed"] == []
    assert next(s for s in out["stages"] if s["stage"] == "freshservice")["skipped"]


def test_a_clean_run_reports_ok(ran):
    out = morning.run_morning()
    assert out["ok"] is True and out["failed"] == []
    assert len(out["stages"]) == len(morning.STAGES)


# ------------------------------------------------- what the scheduler now runs

"""The 06:00 cron runs the whole chain, not just the pipeline.

It used to call run_all, which is stage 6 of 8. So the scheduled run refreshed
intel against a Checkmarx inventory nothing had told it to update, and never ran
the OSV sweep -- the Malicious versions view only moved when somebody pressed a
button. These pin the wiring, because it is the kind of thing that silently
reverts to "pipeline" in a later edit and looks fine.
"""


def test_the_catchup_asks_about_the_morning_job_not_the_pipeline():
    """Keyed on the pipeline, a bare pipeline run would convince the scheduler
    that the inventory and the OSV sweep were current too."""
    import inspect

    from app.jobs import morning as m

    src = inspect.getsource(m.run_morning_if_due)
    assert "catchup_due(JOB_NAME)" in src
    assert m.JOB_NAME == "morning"


def test_health_reports_on_the_job_the_scheduler_runs():
    import inspect

    from app.routes import health

    src = inspect.getsource(health)
    assert "SCHEDULED_JOB" in src
    assert "catchup_due(SCHEDULED_JOB)" in src


def test_the_scheduled_run_calls_the_full_refresh():
    """Parsed, not grepped. The docstring on _scheduled_run names run_all
    deliberately -- to record what it used to call and why that changed -- so a
    substring search over the source finds the word there and fails on correct
    code. Read the call nodes instead."""
    import ast
    import inspect
    import textwrap

    from app import main

    fn = ast.parse(textwrap.dedent(inspect.getsource(main._scheduled_run))).body[0]
    if (fn.body and isinstance(fn.body[0], ast.Expr)
            and isinstance(fn.body[0].value, ast.Constant)):
        fn.body = fn.body[1:]                       # drop the docstring node
    called = {n.func.id for n in ast.walk(ast.Module(body=fn.body, type_ignores=[]))
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    # The full refresh (the server has no VPN to wait for).
    assert "run_full" in called
    assert "run_all" not in called and "run_morning" not in called



def test_a_runbook_step_is_scheduled_exactly_when_the_morning_runs_it():
    """The three morning stages are scheduled, so the page must not tell a
    reader to press a button the cron already pressed. The EOL check and the
    absence audit ride on the FULL refresh only, so claiming the 06:00
    run covers them would be the opposite lie."""
    from app.routes.freshness import RUNBOOK

    stages = {key for key, _label, _feeds in morning.STAGES}
    for entry in RUNBOOK:
        assert entry["scheduled"] is (entry["job"] in stages), entry["job"]
