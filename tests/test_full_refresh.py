"""The Freshness page rebuilt around one button.

A daily routine is "the refresh, then the console sweeps" -- by hand, as two
things, the second one easy to forget. Rather than several "run everything"
buttons, none of which is that:

  - ONE full refresh, chained on the server: the morning stages, then the four
    console sweeps, then the end-of-life check and the absence audit;
  - its progress on the job's own row, because the VM stages write no row of
    their own and "running" was all the page could otherwise say;
  - a live VPN check, so the VPN-only steps can warn before they fail;
  - one list of every source, each with its own Refresh (or the step that
    refreshes it), and the explanations folded under Details.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base, get_session
from app.jobs import morning
from app.main import app
from app.models import JobRun

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app" / "templates" / "freshness.html").read_text(encoding="utf-8")
NOW = datetime.now(timezone.utc).replace(tzinfo=None)


# ------------------------------------------------------------- the full job

class _Rec:
    id = 1
    finished_at = None

    def __init__(self):
        self.status = None
        self.summary = None
        self.error = None


class _Session:
    def __init__(self):
        self.rec = _Rec()
        self.progress: list[dict] = []

    def add(self, obj):
        obj.id = 1

    def flush(self):
        pass

    def get(self, _model, _id):
        return self.rec


@pytest.fixture
def full(monkeypatch):
    """Run the full job with every stage faked; record the order and the
    progress the page would have seen."""
    order: list[str] = []
    session = _Session()

    class _Scope:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return session

        def __exit__(self, *a):
            summary = session.rec.summary
            if isinstance(summary, dict) and "progress" in summary:
                if not session.progress or session.progress[-1] != summary["progress"]:
                    session.progress.append(summary["progress"])
            return False

    def fake(key):
        order.append(key)
        return {"source": key}

    monkeypatch.setattr(morning, "_vm_refresh", fake)
    monkeypatch.setattr(morning, "_vm_sweep", fake)
    monkeypatch.setattr(morning, "APP_STAGES", {
        name: (lambda n=name: fake(n))
        for name in ("inventory", "pipeline", "reconcile", "eol-check", "re-resolve",
                     "audit-absent", "accuracy-check", "patch-tuesday")})
    monkeypatch.setattr(morning, "init_db", lambda: None)
    monkeypatch.setattr(morning, "session_scope", _Scope)
    return order, session


def test_the_full_refresh_is_the_morning_then_the_sweeps_then_the_checks(full):
    order, _ = full
    morning.run_full()
    keys = [k for k, _, _ in morning.STAGES]
    assert order[:len(keys)] == keys
    assert order[len(keys):] == ["aged", "pt", "fresh", "solutions", "eol-check", "re-resolve",
                                 "audit-absent", "accuracy-check", "patch-tuesday"]


def test_the_board_is_resolved_again_once_rapid7_is_current(full):
    """Resolved only before reconcile and the sweeps, after a weekend it would
    find Rapid7's reports too old to use and thousands of findings would go
    unknown."""
    order, _ = full
    morning.run_full()
    last_rapid7 = max(order.index(s) for s in ("reconcile", "aged", "pt", "fresh", "solutions"))
    assert order.index("re-resolve") > last_rapid7
    assert order.index("eol-check") < order.index("re-resolve") < order.index("audit-absent")


def test_the_sweeps_never_run_alongside_the_pipeline(full):
    """They share the heavy-job lock because a sweep during the NVD pull loses
    its console read; in one job that means strictly after, never during."""
    order, _ = full
    morning.run_full()
    assert all(order.index(s) > order.index("pipeline") for s in ("aged", "pt", "fresh"))


def test_fix_resolution_runs_after_the_three_sweeps_it_resolves(full):
    order, _ = full
    morning.run_full()
    assert all(order.index(s) < order.index("solutions") for s in ("aged", "pt", "fresh"))


def test_the_checks_run_after_what_they_read(full):
    """The EOL check reads the estate; the absence audit reads the findings."""
    order, _ = full
    morning.run_full()
    assert order.index("inventory") < order.index("eol-check")
    assert order.index("pipeline") < order.index("audit-absent")


def test_the_morning_job_itself_is_unchanged(full):
    """The 06:00 run is still the morning stages only: the sweeps need the VPN,
    which nothing guarantees at six in the morning."""
    order, _ = full
    morning.run_morning()
    assert order == [k for k, _, _ in morning.STAGES]


def test_every_stage_reports_its_progress_on_the_jobs_own_row(full):
    _, session = full
    morning.run_full()
    total = len(morning.FULL_STAGES)
    assert [p["index"] for p in session.progress] == list(range(1, total + 1))
    assert all(p["total"] == total for p in session.progress)
    assert session.progress[5]["stage"] == "checkmarx"
    assert session.progress[-1]["label"] == "Patch Tuesday breakdown"


def test_a_check_that_reports_an_error_is_a_failed_stage(monkeypatch):
    """run_and_store catches its own failure and RETURNS it; counted as done,
    the page would say "all 14 ok" over a check that never ran."""
    class _Scope:
        def __enter__(self):
            return object()

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(morning, "session_scope", lambda: _Scope())
    import app.jobs.eol_check as eol

    monkeypatch.setattr(eol, "run_and_store", lambda s, **kw: {"error": "endoflife.date unreachable"})
    with pytest.raises(RuntimeError, match="unreachable"):
        morning._check("eol_check")


def test_a_sweep_that_cannot_get_the_heavy_lock_is_skipped_not_failed(monkeypatch):
    import contextlib
    import sys
    import types

    calls = []
    server = types.SimpleNamespace(
        _refresh_aged_vulns=lambda: calls.append("ran"),
        _refresh_pt_findings=None, _refresh_fresh_findings=None, _refresh_solutions=None,
        _heavy_job=lambda label: contextlib.nullcontext(False),
        _heavy_holder=lambda: "pipeline")
    cache = types.SimpleNamespace(refresh_lock=lambda key: contextlib.nullcontext(True))
    monkeypatch.setitem(sys.modules, "server", server)
    monkeypatch.setitem(sys.modules, "cache", cache)
    out = morning._vm_sweep("aged")
    assert out == {"skipped": "waiting on pipeline"} and calls == []


# --------------------------------------------------------- the run endpoints

@pytest.fixture
def client(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'f.db'}")
    Base.metadata.create_all(engine)
    session = Session(engine)
    started: list[str] = []
    monkeypatch.setattr("app.routes.jobs._launch", lambda step: started.append(step))
    app.dependency_overrides[get_session] = lambda: session
    with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
        yield c, session, started
    app.dependency_overrides.pop(get_session, None)
    session.close()


@pytest.mark.parametrize("step", ["full", "eol-check", "audit-absent"])
def test_the_new_buttons_start_real_steps(client, step):
    c, _, started = client
    r = c.post(f"/api/run/{step}")
    assert r.status_code == 200, r.text
    assert started == [step]


def test_the_full_refresh_is_refused_while_anything_runs(client):
    c, session, started = client
    session.add(JobRun(job="eol-check", status="running", trigger="dashboard", started_at=NOW))
    session.commit()
    r = c.post("/api/run/full")
    assert r.status_code == 409 and started == []


def test_status_carries_the_progress_of_a_running_full_refresh(client):
    c, session, _ = client
    session.add(JobRun(job="full", status="running", trigger="dashboard", started_at=NOW,
                       summary={"progress": {"index": 9, "total": 14, "stage": "aged",
                                             "label": "Old vulns sweep"}}))
    session.commit()
    body = c.get("/api/run/status").json()
    assert body["running"] == "full"
    assert body["jobs"]["full"]["progress"]["label"] == "Old vulns sweep"


def test_a_finished_full_refresh_carries_no_progress(client):
    c, session, _ = client
    session.add(JobRun(job="full", status="ok", trigger="dashboard", started_at=NOW,
                       finished_at=NOW, summary={"aged": {"ok": True}}))
    session.commit()
    assert "progress" not in c.get("/api/run/status").json()["jobs"]["full"]


def test_freshness_lists_the_full_refresh_steps_and_which_need_the_vpn(client):
    c, _, _ = client
    stages = c.get("/api/freshness").json()["full_stages"]
    assert [s["key"] for s in stages] == [k for k, _, _ in morning.FULL_STAGES]
    vpn = {s["key"] for s in stages if s["vpn"]}
    assert vpn == {"inventory", "reconcile", "aged", "pt", "fresh", "solutions"}


# ------------------------------------------------------------------ the VPN

@pytest.fixture
def vpn(monkeypatch):
    from app.routes import jobs

    jobs._VPN_MEMO.clear()
    yield jobs
    jobs._VPN_MEMO.clear()


def test_the_vpn_answer_is_reused_for_a_minute(client, vpn, monkeypatch):
    c, _, _ = client
    calls = []
    monkeypatch.setattr(vpn, "_probe_console",
                        lambda: calls.append(1) or {"state": "up", "detail": None})
    assert c.get("/api/vpn", headers={"X-Requested-With": "fetch"}).json()["state"] == "up"
    assert c.get("/api/vpn", headers={"X-Requested-With": "fetch"}).json()["state"] == "up"
    assert len(calls) == 1


def test_a_probe_that_blows_up_is_unknown_not_a_500(client, vpn, monkeypatch):
    c, _, _ = client

    def boom():
        raise ImportError("rapid7_console")

    monkeypatch.setattr(vpn, "_probe_console", boom)
    r = c.get("/api/vpn", headers={"X-Requested-With": "fetch"})
    assert r.status_code == 200 and r.json()["state"] == "unknown"


def test_the_probe_uses_the_pinned_client_and_never_a_bare_request():
    """A bare requests call fails on the console's self-signed certificate, and
    a raw socket probe is one of the Rapid7-alert suspects. _g only."""
    import inspect

    from app.routes import jobs

    src = inspect.getsource(jobs._probe_console)
    assert "rc._g(" in src and "rc._client(" in src
    assert "requests.get(" not in src and "socket." not in src and "import socket" not in src


def test_any_http_answer_means_the_vpn_is_up(monkeypatch):
    import sys
    import types

    from app.routes import jobs

    fake = types.SimpleNamespace(
        available=lambda inst: True,
        _client=lambda inst: (object(), "https://console/api/3"),
        _g=lambda s, url, **kw: types.SimpleNamespace(status_code=401))
    monkeypatch.setitem(sys.modules, "rapid7_console", fake)
    out = jobs._probe_console()
    assert out["state"] == "up" and "refused the login" in out["detail"]

    def down(s, url, **kw):
        raise TimeoutError("connect")

    fake._g = down
    assert jobs._probe_console()["state"] == "down"


# ----------------------------------------------------------------- the page

def test_the_page_has_one_primary_button_and_it_is_the_full_refresh():
    assert PAGE.count("btn-primary") == 1
    assert 'id="run-full"' in PAGE and "Run full refresh" in PAGE
    assert 'id="run-reresolve"' in PAGE


def test_the_old_competing_buttons_are_gone():
    for gone in ("run-morning", "run-all-intel", "run-all-vm", "Refresh all seven",
                 "Intel only (3 steps)"):
        assert gone not in PAGE, gone


def test_every_threat_intel_input_is_on_the_list():
    """A resource the API reports but the list does not name would still show
    (under Other), but it would be unlabelled and without its button."""
    from app.routes.freshness import BUDGETS

    listed = set(re.findall(r"fresh: '([a-z_-]+)'", PAGE))
    assert set(BUDGETS) <= listed


def test_every_vuln_management_source_is_on_the_list_with_a_refresh():
    import sys

    sys.path.insert(0, str(ROOT / "vm"))
    from server import SOURCE_STATUS  # noqa: E402

    for source, _key, _label, _manual in SOURCE_STATUS:
        # Rapid7's asset records are written by the estate sweep,
        # so their row names that step instead of a button of its own.
        assert (f"vm: '{source}', run: '{source}'" in PAGE
                or re.search(rf"vm: '{source}', via: '[^']+'", PAGE)), source


def test_every_row_button_is_a_step_of_the_full_refresh():
    """Every Refresh on the list starts the same one-step job its tile does,
    so the panel draws it whichever was clicked -- and all eighteen steps
    have exactly one row."""
    runs = re.findall(r"run: '([a-z0-9:_-]+)'", PAGE)
    assert sorted(runs) == sorted(k for k, _l, _f in morning.FULL_STAGES)


def test_the_details_are_collapsed_and_keep_the_commands():
    assert '<details class="fx-details"' in PAGE and "<details class=\"fx-details\" open" not in PAGE
    assert 'id="fx-cmds"' in PAGE and 'id="freshbody"' in PAGE


def test_the_vpn_only_steps_ask_first_when_the_vpn_is_down():
    assert "await vpnOk(" in PAGE and "window.confirm(" in PAGE


def test_the_page_is_called_collection_and_the_old_address_still_lands(client):
    """Formerly Freshness; bookmarks to /freshness must not 404."""
    c, _, _ = client
    page = c.get("/collection")
    assert page.status_code == 200 and "<title>Collection" in page.text
    assert '>Collection<' in page.text
    moved = c.get("/freshness", follow_redirects=False)
    assert moved.status_code == 308 and moved.headers["location"] == "/collection"
