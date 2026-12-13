"""The Rapid7 estate gate's reference follows the estate.

A fixed expected asset count goes stale: once retired agents are cleaned out
of the console (680 assets down to 600, every one of its 5 sites still
present), a constant of 680 stops the estate sweep. The gate compares with
the largest estate a good sweep saw in the week up to the latest good sweep,
and a person can accept a smaller estate on the Collection page. A drop of
more than 10% inside a week, or a missing site, still stops the sweep.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.collectors.rapid7 import EstateRefused, preflight
from app.db import Base, get_session
from app.jobs import inventory
from app.jobs.inventory import ACCEPT_JOB, estate_reference
from app.main import app
from app.models import JobRun

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 11, 25, 8, 45)


class FakeConsole:
    def __init__(self, assets, sites):
        self.assets, self.sites = assets, sites

    def get(self, path):
        if path.startswith("/api/3/assets"):
            body, code = {"page": {"totalResources": self.assets}}, 200
        elif path.startswith("/api/3/sites"):
            body, code = {"page": {"totalResources": self.sites}}, 200
        else:
            body, code = {}, 404
        return httpx.Response(code, json=body, request=httpx.Request("GET", "https://c" + path))


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'estate.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    yield s
    s.close()


def sweep(s, at, assets=None, sites=None, legacy=None, status="ok", summary=None):
    if summary is None:
        summary = ({"assets_from_console": legacy} if legacy is not None else
                   {"preflight": {"assets_visible": assets, "sites_visible": sites}})
    row = JobRun(job="inventory", trigger="manual", started_at=at - timedelta(minutes=2),
                 finished_at=at, status=status, summary=summary)
    s.add(row)
    s.commit()
    return row


# ------------------------------------------------------------ the reference


def test_no_good_sweep_means_the_fallback_constants(session):
    assert estate_reference(session) is None
    sweep(session, T0, status="error", summary={"error": "x"})
    assert estate_reference(session) is None


def test_the_largest_good_sweep_in_the_week_is_the_reference(session):
    sweep(session, T0 - timedelta(days=5), 640, 5)
    sweep(session, T0 - timedelta(days=1), 630, 5)
    sweep(session, T0, 635, 5)
    ref = estate_reference(session)
    assert ref["assets"] == 640 and ref["sites"] == 5
    assert ref["from"] == "The sweep of 20 Nov 08:45 UTC"


def test_sweeps_older_than_a_week_before_the_latest_do_not_count(session):
    sweep(session, T0 - timedelta(days=8), 680, 5)
    sweep(session, T0, 635, 5)
    assert estate_reference(session)["assets"] == 635


def test_a_long_gap_still_uses_the_last_good_sweep(session):
    """Laptop off for a fortnight: the reference is the last good sweep, not
    nothing."""
    sweep(session, T0 - timedelta(days=20), 635, 5)
    assert estate_reference(session)["assets"] == 635


def test_older_sweeps_are_read_from_what_they_collected(session):
    sweep(session, T0, legacy=635)
    ref = estate_reference(session)
    assert ref["assets"] == 635 and ref["sites"] is None  # sites: the constant


def test_a_refused_sweep_never_becomes_the_reference(session):
    sweep(session, T0, 635, 5)
    sweep(session, T0 + timedelta(days=5), status="error",
          summary={"error": "x", "estate_refused": {"assets_visible": 420, "sites_visible": 5}})
    assert estate_reference(session)["assets"] == 635


def test_an_acceptance_resets_the_reference(session):
    sweep(session, T0, 635, 5)
    at = T0 + timedelta(days=5)
    session.add(JobRun(job=ACCEPT_JOB, trigger="manual", started_at=at, finished_at=at,
                       status="ok", summary={"assets": 520, "sites": 4, "accepted_by": "Pat"}))
    session.commit()
    ref = estate_reference(session)
    assert (ref["assets"], ref["sites"]) == (520, 4)
    assert ref["from"] == "The count Pat accepted on 30 Nov 08:45 UTC"
    # ...and the sweeps after it take over, without the older, larger ones.
    sweep(session, at + timedelta(hours=1), 525, 4)
    assert estate_reference(session)["assets"] == 525


# ------------------------------------------------------------ the gate with it


def test_a_shrunk_estate_passes_against_the_week_and_would_fail_against_an_old_count():
    ref = {"assets": 640, "sites": 5, "from": "The sweep of 20 Nov 08:24 UTC"}
    assert preflight(FakeConsole(600, 5), strict=True, reference=ref)["full_visibility"]
    with pytest.raises(EstateRefused):
        preflight(FakeConsole(600, 5), strict=True, reference={"assets": 680, "sites": 5})


def test_a_big_drop_or_a_missing_site_still_stops_it():
    ref = {"assets": 635, "sites": 5, "from": "The sweep of 25 Nov 08:45 UTC"}
    with pytest.raises(EstateRefused) as exc:
        preflight(FakeConsole(560, 5), strict=True, reference=ref)
    assert exc.value.report["assets_expected"] == 635
    assert "The sweep of 25 Nov 08:45 UTC saw 635 across 5" in str(exc.value)
    assert "accept the new count on the Collection page" in str(exc.value)
    with pytest.raises(EstateRefused):
        preflight(FakeConsole(635, 4), strict=True, reference=ref)


def test_the_sweep_records_what_the_gate_saw_and_why_it_refused():
    src = (ROOT / "app/jobs/inventory.py").read_text(encoding="utf-8")
    assert 'reference=estate_reference(session)' in src
    assert '"preflight": {k: gate.get(k) for k in (' in src
    assert 'failed["estate_refused"] = exc.report' in src


# ------------------------------------------------------------ accepting it


@pytest.fixture
def client(session):
    app.dependency_overrides[get_session] = lambda: session
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.pop(get_session, None)


H = {"X-Requested-With": "fetch"}


def refused(session, assets=520, sites=5):
    sweep(session, T0, 635, 5)
    return sweep(session, T0 + timedelta(days=5), status="error", summary={
        "error": "refused", "estate_refused": {
            "assets_visible": assets, "sites_visible": sites, "assets_expected": 635,
            "sites_expected": 5, "reference_from": "The sweep of 25 Nov 08:45 UTC"}})


def test_nothing_to_accept_when_the_last_sweep_was_not_refused(client, session):
    sweep(session, T0, 635, 5)
    assert client.get("/api/estate").json()["refused"] is None
    assert client.post("/api/estate/accept", headers=H).status_code == 409


def test_accepting_records_the_refused_runs_counts_and_who(client, session, monkeypatch):
    import app.core.identity as identity
    monkeypatch.setattr(identity, "current_user", lambda: "Pat Example")
    row = refused(session)
    body = client.get("/api/estate").json()
    assert body["refused"]["assets_visible"] == 520 and body["refused"]["run_id"] == row.id
    assert body["accepted"] is None

    # The body is ignored: the counts come from the refused run.
    r = client.post("/api/estate/accept", headers=H, json={"assets": 5, "accepted_by": "x"})
    assert r.status_code == 200, r.text
    assert (r.json()["assets"], r.json()["sites"], r.json()["accepted_by"]) == (520, 5, "Pat Example")
    acc = session.execute(select(JobRun).where(JobRun.job == ACCEPT_JOB)).scalar_one()
    assert acc.summary["from_run"] == row.id and acc.summary["previous"]["assets"] == 635

    assert client.get("/api/estate").json()["accepted"]["accepted_by"] == "Pat Example"
    assert estate_reference(session)["assets"] == 520
    # Once is enough.
    assert client.post("/api/estate/accept", headers=H).status_code == 409


def test_an_acceptance_counts_by_row_order_not_clock(client, session):
    """A refusal stamped later than the clock (a skewed laptop clock, or a
    hand-made row) must still see the acceptance made after it."""
    refused(session)  # finished 30 Nov 08:45, after "now" in a test on any earlier date
    assert client.post("/api/estate/accept", headers=H).status_code == 200
    assert client.post("/api/estate/accept", headers=H).status_code == 409


def test_an_unreadable_count_cannot_be_accepted(client, session):
    refused(session, assets=None)
    assert client.post("/api/estate/accept", headers=H).status_code == 409


def test_accepting_needs_the_csrf_header(client, session):
    refused(session)
    assert client.post("/api/estate/accept").status_code == 403


def test_the_collection_page_shows_the_refusal_and_the_button():
    page = (ROOT / "app/templates/freshness.html").read_text(encoding="utf-8")
    assert 'id="fx-estate"' in page and 'id="fx-estate-accept"' in page
    assert "loadStatus(), loadLive(), loadEstate()]" in page
    assert "api('/api/estate/accept', { method: 'POST' })" in page
    assert "check the account's site grant in the console first" in page


def test_the_acceptance_row_is_not_a_step_on_the_page():
    """It is a record, not a job: the live view lists only known steps."""
    from app.routes.jobs import STEPS
    assert ACCEPT_JOB not in STEPS and inventory.JOB_NAME == "inventory"
