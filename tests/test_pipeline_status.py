"""What a pipeline run is allowed to call itself.

`collect` deliberately catches per-source errors so one dead feed cannot kill
the whole run, and returns a tally instead of raising. Nothing read that tally:
a run in which 12 of 17 feeds failed TLS verification recorded `status="ok"`,
and the Freshness page drew a green "done" against it. The pipeline reported
success for a run that collected almost nothing.

These pin the three outcomes apart: nothing ran, everything ran, and everything
ran but the sources did not answer.
"""
from __future__ import annotations

from app.jobs import run_all as ra


def test_reported_source_failures_are_a_degradation():
    """The real shape: collect finishes cleanly, having mostly failed."""
    notes = ra._degradations({
        "collect": {"sources": 17, "ok": 4, "errors": 12, "items_new": 193},
        "enrich": {"advisory_coverage": 419},
    })
    assert notes == ["collect: 12 of 17 sources failed"]


def test_a_clean_run_reports_nothing():
    assert ra._degradations({
        "collect": {"sources": 17, "ok": 16, "errors": 0, "items_new": 473},
        "resolve": {"findings": 29577},
        "score": {"queue": 12},
    }) == []


def test_a_stage_that_raised_is_not_mistaken_for_a_degradation():
    """A raised stage is already handled as an error; it carries no tally."""
    assert ra._degradations({"collect": {"error": "boom"}}) == []


def test_counts_without_a_source_total_still_report():
    assert ra._degradations({"resolve": {"errors": 3}}) == ["resolve: 3 error(s)"]


def test_non_dict_summaries_are_ignored():
    assert ra._degradations({"collect": None, "score": "skipped"}) == []


def test_a_degraded_run_still_counts_as_having_run(monkeypatch):
    """Otherwise catch-up decides the pipeline never ran and restarts it on
    every launch -- hammering the very feeds that are already failing."""
    seen = []

    class _FakeSession:
        def execute(self, stmt):
            seen.append(" ".join(str(stmt).split()))

            class _R:
                def scalar(self_inner):
                    return None
            return _R()

    class _Scope:
        def __enter__(self):
            return _FakeSession()

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(ra, "session_scope", lambda: _Scope())
    ra.last_successful_run()

    job_query = next((q for q in seen if "job_run" in q), None)
    assert job_query is not None, seen
    # "ok" alone would exclude degraded runs; it must accept both.
    assert " IN " in job_query, job_query
    assert "job_run.status =" not in job_query, job_query
