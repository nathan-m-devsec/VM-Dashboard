"""Who a decision is recorded against.

The board lets a person accept a live vulnerability and leave it accepted. The
Finding docstring says an accepted risk "records who accepted it and why", and
that promise is why accepting is allowed to be a button rather than a
conversation.

It was not being kept. `state_by` was read out of the request body, the UI
never sent it, so every decision on the board carried the constant "analyst" -
a field, not an audit trail.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.core import identity
from app.core.identity import UNIDENTIFIED, current_user
from app.db import Base, get_session
from app.main import app
from app.models import Confidence, Finding, FindingState


@pytest.fixture(scope="module")
def scratch(tmp_path_factory):
    """A database of this module's own.

    These tests DECIDE a finding, and a decision is built to survive: reopening
    deliberately keeps `state_by` and prefixes the reason with "REOPENED.
    Previous decision: ...". Run against the real database they therefore leave
    a decision nobody made, on a real CVE, permanently.

    Which is what they did - nine of them, on live findings, until this fixture
    existed. They were missed when the acceptance tests were marked because
    they write through TestClient(app) rather than over HTTP, so nothing in
    them names the live instance the acceptance suite looks for.

    A marker would have stopped the writes and stopped the tests with them. The
    contract below - that a caller cannot sign a risk acceptance in someone
    else's name - is load-bearing and belongs in every run, so the module gets
    its own database instead and keeps its place in the default suite.
    """
    engine = create_engine(
        f"sqlite:///{tmp_path_factory.mktemp('identity') / 'identity.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session)

    with factory() as seed:
        seed.add(Finding(
            cve_id="CVE-2026-00001", plane="corporate",
            confidence=Confidence.VULNERABLE.value, score=50.0,
            state=FindingState.OPEN.value,
            first_seen=datetime(2026, 9, 1), last_seen=datetime(2026, 9, 1),
        ))
        seed.commit()

    def _scratch_session():
        # Mirrors app.db.get_session: yield, then close. Routes commit.
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_session] = _scratch_session
    try:
        yield factory
    finally:
        app.dependency_overrides.pop(get_session, None)


@pytest.fixture(scope="module")
def client(scratch):
    # The browser sends X-Requested-With on every mutating request (wall.js
    # adds it centrally), and app/main.py rejects writes without it. A test
    # client that omitted it would be testing a caller nothing resembles.
    with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
        yield c


@pytest.fixture
def no_override(monkeypatch):
    monkeypatch.setattr(settings, "operator", "")


@pytest.fixture
def finding_id(scratch):
    """The seeded finding, returned to OPEN with no decision after each test."""
    with scratch() as s:
        fid = s.query(Finding.id).scalar()
    yield fid
    with scratch() as s:
        row = s.get(Finding, fid)
        row.state = FindingState.OPEN.value
        row.state_by = row.state_at = row.state_reason = row.review_at = None
        s.commit()


def stored(scratch, finding_id: int) -> Finding:
    with scratch() as s:
        return s.get(Finding, finding_id)


# ------------------------------------------------------- where identity comes from


def test_the_operator_is_a_real_name_not_a_placeholder(no_override):
    who = current_user()
    assert who and who != "analyst"


def test_the_os_account_is_used(monkeypatch, no_override):
    monkeypatch.setattr(identity.getpass, "getuser", lambda: "jbloggs")
    monkeypatch.setenv("USERDOMAIN", "ACME")
    assert current_user() == r"ACME\jbloggs"


def test_a_machine_with_no_domain_still_names_the_user(monkeypatch, no_override):
    monkeypatch.setattr(identity.getpass, "getuser", lambda: "jbloggs")
    monkeypatch.delenv("USERDOMAIN", raising=False)
    assert current_user() == "jbloggs"


def test_the_server_setting_overrides_the_os(monkeypatch):
    """For a service account whose name names nobody. It is server config, not
    request data, so a caller still cannot reach it."""
    monkeypatch.setattr(settings, "operator", "Security Team")
    assert current_user() == "Security Team"


def test_an_unknowable_operator_says_so_rather_than_naming_someone(monkeypatch, no_override):
    def boom():
        raise OSError("no passwd entry")

    monkeypatch.setattr(identity.getpass, "getuser", boom)
    assert current_user() == UNIDENTIFIED


def test_a_blank_username_is_not_recorded_as_a_domain_alone(monkeypatch, no_override):
    monkeypatch.setattr(identity.getpass, "getuser", lambda: "   ")
    monkeypatch.setenv("USERDOMAIN", "ACME")
    assert current_user() == UNIDENTIFIED


def test_the_name_fits_the_column(monkeypatch, no_override):
    monkeypatch.setattr(identity.getpass, "getuser", lambda: "x" * 200)
    monkeypatch.setenv("USERDOMAIN", "y" * 200)
    assert len(current_user()) <= 80


# ------------------------------------------------ the caller cannot assert identity


def test_a_decision_is_recorded_against_the_server_not_the_caller(
        client, scratch, finding_id):
    """The load-bearing test. A caller claiming to be someone else must not be
    able to sign a risk acceptance in their name."""
    r = client.post(
        f"/api/threats/{finding_id}/decide",
        json={"state": "accepted", "reason": "identity must not come from the body",
              "by": "Someone Else Entirely", "review_days": 1},
    )
    assert r.status_code == 200

    who = stored(scratch, finding_id).state_by
    assert who == current_user()
    assert who != "Someone Else Entirely"
    assert who != "analyst"


def test_reopening_is_also_attributed(client, scratch, finding_id):
    client.post(f"/api/threats/{finding_id}/decide",
                json={"state": "closed", "reason": "closing", "by": "Ghost"})
    r = client.post(f"/api/threats/{finding_id}/decide",
                    json={"state": "open", "reason": "reopening", "by": "Ghost"})
    assert r.status_code == 200
    assert stored(scratch, finding_id).state_by == current_user()


def test_the_body_cannot_name_the_decider_on_a_close_either(
        client, scratch, finding_id):
    """`by` is ignored rather than rejected - it is not an error, it is just
    not evidence. Worth asserting on every state, not only acceptance."""
    client.post(f"/api/threats/{finding_id}/decide",
                json={"state": "closed", "reason": "remediated", "by": "Ghost"})
    assert stored(scratch, finding_id).state_by == current_user()


def test_an_acceptance_carries_a_review_date_so_it_expires(
        client, scratch, finding_id):
    """An acceptance with no review date silently becomes permanent."""
    client.post(f"/api/threats/{finding_id}/decide",
                json={"state": "accepted", "reason": "accepted for now",
                      "review_days": 30})
    assert stored(scratch, finding_id).review_at is not None


def test_reopening_keeps_the_previous_decision_in_the_reason(
        client, scratch, finding_id):
    """Reopening clears the decision and keeps the audit trail - which is also
    why these tests cannot be allowed near the real database."""
    client.post(f"/api/threats/{finding_id}/decide",
                json={"state": "accepted", "reason": "accepted once"})
    client.post(f"/api/threats/{finding_id}/decide",
                json={"state": "open", "reason": ""})
    row = stored(scratch, finding_id)
    assert row.state == FindingState.OPEN.value
    assert "accepted once" in (row.state_reason or "")


def test_the_analyst_page_shows_who_the_decision_will_be_recorded_against(client):
    """Shown before the buttons: it is a fact about the decision the reader is
    about to make, not a footnote after it."""
    body = client.get("/analyst").text
    assert "Recorded as" in body
    assert current_user() in body


# ---------------------------------------------------------------------------
# User-Agent
# ---------------------------------------------------------------------------

def test_the_user_agent_names_the_http_client():
    """CISA sits behind Akamai, which allowlists recognised client tokens and
    403s everything else. Measured against the live endpoint: python-httpx,
    python-requests, curl and Wget all returned 200; feedparser, a bare
    "ExposureWall/0.1", our old full string, and even a Chrome string all
    returned 403. Dropping the library token silently loses that feed, and the
    pipeline only reports it as one degraded source among seventeen.
    """
    from app.config import settings

    ua = settings.user_agent
    assert "python-httpx/" in ua, "Akamai refuses a UA that names no known client"


def test_the_user_agent_still_says_who_we_are():
    """The library token is an addition, not a disguise. A UA that dropped the
    dashboard's identity would be anonymous scraping; one that claimed to be a browser
    would be impersonation -- and Akamai scores that worse than being an honest
    robot, so it fails on both ethics and effectiveness."""
    from app.config import settings

    ua = settings.user_agent
    assert ua.startswith("ExposureWall/")
    assert "Exposure Dashboard" in ua
    assert "Mozilla" not in ua and "Chrome" not in ua


def test_the_client_version_is_read_not_written_down():
    """A hardcoded version becomes a lie at the next upgrade."""
    import httpx

    from app.config import settings

    assert f"python-httpx/{httpx.__version__}" in settings.user_agent
