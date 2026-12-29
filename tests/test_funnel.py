"""The triage funnel on Posture: each stage inside the one before it, and
nothing unanswered passed off as cleared (app/routes/funnel.py)."""
from __future__ import annotations

from datetime import date, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Action, Asset, Cve, Finding, KevEntry
from app.routes.funnel import exploited_hosts, funnel

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 1)


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def add(s, n, confidence=None, *, plane="corporate", state="open", kev=False, p1=False):
    cve = f"CVE-2026-{n}"
    if s.get(Cve, cve) is None:
        s.add(Cve(cve_id=cve))
    if kev:
        s.add(KevEntry(cve_id=cve, date_added=date(2026, 12, 1)))
    if confidence:
        f = Finding(cve_id=cve, plane=plane, confidence=confidence, state=state, evidence={}, first_seen=NOW)
        s.add(f)
        s.flush()
        if p1:
            s.add(Action(finding_id=f.id, priority="P1", title=cve, state="open", opened_at=NOW))
    s.flush()


def inventory(s):
    s.add(Asset(hostname="edi-uk-0007", site="Office", plane="corporate", vendor="acme", product="widget",
                source_system="seed"))
    s.flush()


def test_every_cve_is_counted_once_and_the_stages_nest(session):
    inventory(session)
    add(session, 1, "vulnerable", kev=True, p1=True)
    add(session, 2, "vulnerable", kev=True)
    add(session, 3, "vulnerable")
    add(session, 4, "not_scanned", kev=True)
    add(session, 5, "outside_toolset")
    add(session, 6, "confirmed_absent")
    add(session, 7)
    f = funnel(session)
    assert (f["tracked"], f["affected"], f["exploited"], f["first"]) == (7, 3, 2, 1)
    assert (f["unknown"], f["unknown_exploited"], f["absent"], f["set_aside"]) == (2, 1, 1, 1)
    assert f["tracked"] == f["affected"] + f["unknown"] + f["absent"] + f["decided"] + f["set_aside"]


def test_one_cve_on_both_planes_is_one_and_its_strongest_answer_speaks(session):
    inventory(session)
    add(session, 1, "vulnerable")
    add(session, 1, "confirmed_absent", plane="product")
    add(session, 2, "confirmed_absent")
    add(session, 2, "present_version_unknown", plane="product")
    f = funnel(session)
    assert (f["affected"], f["unknown"], f["absent"]) == (1, 1, 0)


def test_a_decision_takes_a_cve_out_unless_it_is_still_open_somewhere(session):
    inventory(session)
    add(session, 1, "vulnerable", state="accepted", kev=True)
    add(session, 2, "vulnerable", state="accepted")
    add(session, 2, "vulnerable", plane="product")
    f = funnel(session)
    assert (f["affected"], f["exploited"], f["decided"], f["set_aside"]) == (1, 0, 1, 0)


def test_a_p1_that_is_not_an_exploited_cve_of_ours_is_said_apart(session):
    inventory(session)
    add(session, 1, "vulnerable", kev=True, p1=True)
    session.add(Action(priority="P1", title="A malicious package", state="open", opened_at=NOW))
    session.flush()
    f = funnel(session)
    assert f["first"] == 1 and f["p1_other"] == 1


def test_no_inventory_is_not_an_all_clear(session):
    add(session, 1)
    assert funnel(session)["inventory"] is False
    js = (ROOT / "app/static/visuals.js").read_text(encoding="utf-8")
    assert "no inventory to check them against" in js


def test_the_map_takes_its_hosts_from_the_cve_drawers_verdicts(session, monkeypatch):
    inventory(session)
    for host in ("a.example.com", "b", "c", "d"):
        session.add(Asset(hostname=host, site="Office", plane="corporate", vendor="acme", product="widget",
                          source_system="seed"))
    add(session, 1, "vulnerable", kev=True)
    add(session, 2, "vulnerable", kev=True)
    add(session, 3, "vulnerable")                               # not exploited
    add(session, 4, "vulnerable", kev=True, state="accepted")   # decided
    rows = {"CVE-2026-1": {"affected": ["A.example.com"], "unknown": ["b", "c"]},
            "CVE-2026-2": {"affected": ["a", "b"], "unknown": []}}

    def buckets(_s, finding, _cve, _reports):
        got = rows[finding.cve_id]
        return ({k: [{"hostname": h} for h in got.get(k, [])]
                 for k in ("affected", "unknown", "unsupported", "absent")}, [], None)

    monkeypatch.setattr("app.routes.funnel._host_buckets", buckets)
    monkeypatch.setattr("app.core.scanner_reports.load", lambda s: None)
    out = exploited_hosts(session)
    assert out["cves"] == 2 == funnel(session)["exploited"]
    assert {h: sorted(c) for h, c in out["hosts"].items()} == {
        "a": ["CVE-2026-1", "CVE-2026-2"], "b": ["CVE-2026-2"]}
    assert out["unsure"] == ["c"]                 # b is settled: affected by another
    assert {"a", "b", "c", "d", "edi-uk-0007"} <= set(out["known"])


def test_the_host_map_never_calls_an_unreliable_scan_clear():
    js = (ROOT / "app/static/visuals.js").read_text(encoding="utf-8")
    assert "return blind(a) ? 'none' : 'clear';" in js
    css = (ROOT / "app/static/visuals.css").read_text(encoding="utf-8")
    rule = css[css.index(".nxh-h.is-none polygon"):]
    assert "fill:none" in rule[:200] and "stroke-dasharray" in rule[:200]
