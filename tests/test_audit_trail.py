"""The audit trail.

Three gaps: an annotation recorded no author and only a date; a decision kept
only the latest decider, so a reopen lost who had accepted it; and AI chats
were owned by display name, which two people can share.
"""
from __future__ import annotations

import re
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.core import identity
from app.db import Base, get_session
from app.main import app
from app.models import Confidence, DecisionHistory, Finding, FindingState

H = {"X-Requested-With": "fetch"}


@pytest.fixture
def db(tmp_path):
    """Its own database: decisions are built to survive (see test_identity)."""
    engine = create_engine(f"sqlite:///{tmp_path / 'audit.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session)
    with factory() as seed:
        seed.add(Finding(cve_id="CVE-2026-00012", plane="corporate",
                         confidence=Confidence.VULNERABLE.value, score=50.0,
                         state=FindingState.OPEN.value,
                         first_seen=datetime(2026, 9, 1), last_seen=datetime(2026, 9, 1)))
        seed.commit()

    def _session():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_session] = _session
    try:
        yield factory
    finally:
        app.dependency_overrides.pop(get_session, None)


@pytest.fixture
def vm_cache(tmp_path, monkeypatch):
    """The VM half's store pointed at a temporary folder, never the real one."""
    import app.vm_mount  # noqa: F401  (puts vm/ on sys.path)
    import cache

    monkeypatch.setattr(cache, "CACHE_DIR", str(tmp_path / "vm-cache"))
    return cache


# ------------------------------------------------------------ decisions

def test_every_decision_is_kept_with_who_made_it(db, monkeypatch):
    monkeypatch.setattr(settings, "access_identity", False)
    with TestClient(app) as c:
        fid = 1
        monkeypatch.setattr(settings, "operator", "Alex Analyst")
        assert c.post(f"/api/threats/{fid}/decide", headers=H,
                      json={"state": "accepted", "reason": "compensating control"}).status_code == 200
        monkeypatch.setattr(settings, "operator", "Sam Taylor")
        assert c.post(f"/api/threats/{fid}/decide", headers=H,
                      json={"state": "open"}).status_code == 200
        hist = c.get(f"/api/threats/{fid}/history").json()["history"]

    assert [(h["state"], h["by"]) for h in hist] == [("accepted", "Alex Analyst"),
                                                       ("open", "Sam Taylor")]
    assert hist[0]["reason"] == "compensating control" and hist[0]["review_at"]
    # The finding itself still shows only the latest, as before.
    with db() as s:
        f = s.get(Finding, 1)
        assert f.state == "open" and f.state_by == "Sam Taylor"
        assert s.query(DecisionHistory).count() == 2


def test_history_of_an_unknown_finding_is_404(db):
    with TestClient(app) as c:
        assert c.get("/api/threats/999/history").status_code == 404


# ------------------------------------------------------------ annotations

def test_an_annotation_records_who_and_when(vm_cache, monkeypatch):
    monkeypatch.setattr(settings, "access_identity", False)
    monkeypatch.setattr(settings, "operator", "Alex Analyst")
    with TestClient(app) as c:
        r = c.post("/vmapi/api/annotations", headers=H,
                   json={"key": "vuln:CVE-2099-0001", "status": "raised", "note": "n"})
    assert r.status_code == 200
    _, store = vm_cache.load("annotations")
    rec = store["vuln:CVE-2099-0001"]
    assert rec["by"] == "Alex Analyst"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00", rec["updated"])


def test_an_annotation_author_cannot_be_sent_by_the_caller(vm_cache, monkeypatch):
    monkeypatch.setattr(settings, "access_identity", False)
    monkeypatch.setattr(settings, "operator", "Alex Analyst")
    with TestClient(app) as c:
        c.post("/vmapi/api/annotations", headers={**H, "X-Ew-Operator": "Someone Else"},
               json={"key": "vuln:CVE-2099-0002", "status": "raised", "by": "Someone Else"})
    _, store = vm_cache.load("annotations")
    assert store["vuln:CVE-2099-0002"]["by"] == "Alex Analyst"


def test_the_vm_half_alone_names_nobody(vm_cache):
    """Without the host there is no verified person: "unidentified", whatever
    the request says."""
    import server

    with server.app.test_client() as c:
        c.post("/api/annotations", headers={**H, "X-Ew-Operator": "Someone"},
               json={"key": "vuln:CVE-2099-0003", "status": "raised"})
    _, store = vm_cache.load("annotations")
    assert store["vuln:CVE-2099-0003"]["by"] == "unidentified"


# ------------------------------------------------------------ chat owners

@pytest.fixture
def access(monkeypatch):
    monkeypatch.setattr(settings, "access_identity", True)
    monkeypatch.setattr(settings, "operator", "")
    return monkeypatch


def test_two_people_with_the_same_display_name_do_not_share_chats(access):
    from app.core import ask_chat

    token = identity.set_request_user("Jane Doe", "jane.doe1@example.com")
    try:
        conv = ask_chat._new()
    finally:
        identity.reset_request_user(token)

    token = identity.set_request_user("Jane Doe", "jane.doe2@example.com")
    try:
        with pytest.raises(ask_chat.ChatError):
            ask_chat.get(conv.id)
    finally:
        identity.reset_request_user(token)

    token = identity.set_request_user("Jane Doe", "jane.doe1@example.com")
    try:
        assert ask_chat.get(conv.id) is conv
        ask_chat.forget(conv.id)
    finally:
        identity.reset_request_user(token)


def test_the_owner_key_is_the_name_off_access(monkeypatch):
    monkeypatch.setattr(settings, "access_identity", False)
    monkeypatch.setattr(settings, "operator", "Alex Analyst")
    assert identity.current_user_key() == "Alex Analyst"
