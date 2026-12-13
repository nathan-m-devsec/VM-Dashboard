"""Escalation rules by area and severity. See app/core/raising.py."""
from __future__ import annotations

import copy
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import raising as rz
from app.db import Base
from app.models import Asset, Cve, Item, KevEntry, RaisingVersion, Source

CVE = "CVE-2026-111497"


@pytest.fixture
def session(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    monkeypatch.setattr(rz, "_who", lambda: "alice")
    with Session(engine) as s:
        s.add(Source(id=1, name="BleepingComputer", lane="general_news", kind="rss", url="https://b"))
        s.add(Cve(cve_id=CVE, cvss_score=8.1, product="brotli"))
        s.flush()
        yield s


def _asset(s, host, plane):
    s.add(Asset(hostname=host, site="Rapid7 Insight Agents", plane=plane, vendor="v", product="p", source_system="rapid7"))


def test_the_starting_matrix_is_what_the_user_described(session):
    state = rz.current(session)
    m = state["matrix"]
    assert state["version"] == 0
    assert [a["name"] for a in m["areas"]] == ["Workplace IT", "Cloud Ops", "DemoApp"]
    assert rz._who_text(rz.cell_for(m, "workplace-it", "big")) == "Raise a ticket or Service Desk Lead or Endpoint On-Call"
    assert rz._who_text(rz.cell_for(m, "workplace-it", "other")) == "Workplace IT Queue"
    assert rz._who_text(rz.cell_for(m, "cloudops", "big")) == "Cloud Operations On-Call"
    assert rz._who_text(rz.cell_for(m, "demoapp", "other")) == "Application Owner or Application On-Call"


def test_saving_keeps_every_version_and_says_what_changed(session):
    m = copy.deepcopy(rz.DEFAULT)
    first = rz.save(session, m, 0)
    assert first["version"] == 1
    m["areas"].append({"id": "new-1", "name": "Infrastructure", "match": {"planes": [], "hosts": ["INF-*"]}})
    m["cells"]["new-1"] = {"*": {"to": [{"kind": "person", "name": "Sam K"}], "how": "any"}}
    m["cells"]["workplace-it"]["other"]["to"].append({"kind": "person", "name": "Quinn B"})
    saved = rz.save(session, m, 1)
    assert saved["version"] == 2
    assert saved["matrix"]["areas"][-1]["id"] == "infrastructure"     # a new row gets a real id
    assert rz.cell_for(saved["matrix"], "infrastructure", "big")["to"][0]["name"] == "Sam K"
    summary = rz.history(session)[0]["summary"]
    assert "added area Infrastructure" in summary
    assert "Workplace IT · Anything else: Workplace IT Queue → Workplace IT Queue or Quinn B" in summary
    # Nothing changed: no new version.
    assert rz.save(session, saved["matrix"], 2)["version"] == 2


def test_a_save_over_a_newer_version_is_refused(session):
    rz.save(session, rz.DEFAULT, 0)
    with pytest.raises(rz.RaisingError) as exc:
        rz.save(session, rz.DEFAULT, 0)
    assert exc.value.status == 409


def test_restore_makes_an_old_version_current_as_a_new_one(session):
    rz.save(session, rz.DEFAULT, 0)
    m = copy.deepcopy(rz.DEFAULT)
    m["areas"][0]["name"] = "Workplace Tech"
    rz.save(session, m, 1)
    back = rz.restore(session, 1, 2)
    assert back["version"] == 3 and back["matrix"]["areas"][0]["name"] == "Workplace IT"
    assert rz.history(session)[0]["summary"].startswith("restored version 1")


def test_clean_drops_junk_and_refuses_an_empty_matrix():
    with pytest.raises(rz.RaisingError):
        rz.clean({"levels": [], "areas": [{"name": "x"}]})
    with pytest.raises(rz.RaisingError):
        rz.clean({"levels": [{"name": "x", "rules": {"cvss_min": "high"}}], "areas": [{"name": "a"}]})
    m = rz.clean({"levels": [{"id": "a", "name": "  Big  ", "rules": {"kev": 1, "evil": True}}],
                  "areas": [{"id": "x", "name": "X", "match": {"planes": ["corporate", "mars"]}}],
                  "cells": {"x": {"a": {"to": [{"kind": "wizard", "name": " Bo "}, {"name": ""}]},
                                  "ghost": {"to": [{"name": "Z"}]}},
                            "nobody": {"a": {"to": [{"name": "Q"}]}}}})
    assert m["levels"] == [{"id": "a", "name": "Big", "rules": {"kev": True}}]
    assert m["areas"][0]["match"] == {"planes": ["corporate"], "hosts": []}
    assert m["cells"] == {"x": {"a": {"to": [{"kind": "person", "name": "Bo"}], "how": "any", "note": ""}}}


def test_level_is_suggested_from_kev_cvss_and_zero_day_news(session):
    m = rz.DEFAULT
    assert rz.level_for(session, m, CVE) == ("other", [])           # CVSS 8.1, not KEV
    session.add(Item(source_id=1, external_id="z", title="Hackers exploit Brotli zero-day", content_hash="z",
                     cve_id=CVE, collected_at=datetime(2026, 11, 1)))
    session.commit()
    level, why = rz.level_for(session, m, CVE)
    assert level == "big" and "zero-day" in why[0]
    session.add(KevEntry(cve_id=CVE, source="cisa"))
    session.commit()
    assert "CISA KEV" in rz.level_for(session, m, CVE)[1][0]
    assert rz.level_for(session, m, None) == ("other", [])


def test_area_patterns_win_over_planes(session):
    m = rz.DEFAULT
    assert rz.area_of(m, "DEMOAPP-DEMO-01", "product") == "demoapp"
    assert rz.area_of(m, "web01.prod.demoapp.example", "product") == "demoapp"
    assert rz.area_of(m, "PROD-WEB-01", "product") == "cloudops"
    assert rz.area_of(m, "ACME-LT-DEMO-9999", "corporate") == "workplace-it"
    assert rz.area_of(m, "mystery", None) is None


def test_lookup_by_hosts_counts_each_area(session):
    _asset(session, "ACME-LT-DEMO-9999.acme.test", "corporate")
    _asset(session, "PROD-WEB-01", "product")
    _asset(session, "DEMOAPP-DEMO-01", "product")
    session.commit()
    out = rz.lookup(session, CVE, ["ACME-LT-DEMO-9999", "PROD-WEB-01", "DEMOAPP-DEMO-01", "nowhere"])
    assert out["level"] == "other"
    assert out["areas"] == [{"id": "workplace-it", "hosts": 1}, {"id": "cloudops", "hosts": 1},
                            {"id": "demoapp", "hosts": 1}]
    assert out["unplaced"] == ["nowhere"]
    with pytest.raises(rz.RaisingError):
        rz.lookup(session, "Brotli", [])


def test_lookup_by_cve_uses_the_cve_lookups_hosts(session, monkeypatch):
    monkeypatch.setattr(rz, "_cve_hosts", lambda s, c: [{"hostname": "ACME-LT-DEMO-1", "plane": "corporate"},
                                                      {"hostname": "DEMOAPP-X-1", "plane": "product"}])
    out = rz.lookup(session, CVE.lower(), [])
    assert out["cve_id"] == CVE and out["source"] == "the CVE's affected hosts"
    assert {a["id"] for a in out["areas"]} == {"workplace-it", "demoapp"}


def test_transfer_treats_matrix_changes_as_decisions():
    from app.core import transfer

    assert "raising_version" in {t for t, *_ in transfer.DECISION_TIMES}


def test_escalation_api_remains_available_without_a_page():
    from app.main import app

    with TestClient(app) as c:
        assert c.get("/raising").status_code == 404
        assert 'href="/raising"' not in c.get("/collection").text
        body = c.get("/api/raising").json()
        assert {"version", "matrix", "history"} <= body.keys()
        assert c.get("/api/raising/lookup?cve=nonsense").status_code == 400


def test_a_note_only_change_says_so():
    m = copy.deepcopy(rz.DEFAULT)
    m2 = copy.deepcopy(m)
    m2["cells"]["workplace-it"]["other"]["note"] = "Out of hours: ticket only"
    assert rz.describe_change(rz.clean(m), rz.clean(m2)) == "Workplace IT · Anything else: changed the note"
