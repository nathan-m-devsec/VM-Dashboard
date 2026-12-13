"""The Reports page's threat-intel half (app/routes/report.py):
known-exploited CVEs counted the way the KEV banner counts them, the trends
read back from the stored daily runs, and the page's own anchors."""

from __future__ import annotations

from datetime import date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base, get_session
from app.jobs import accuracy_check
from app.main import app
from app.models import Finding, JobRun, KevEntry
from app.routes import report

TODAY = date(2026, 11, 9)


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session)
    s = factory()
    try:
        yield s
    finally:
        s.close()


def _finding(s, cve, plane="corporate", hosts=1, confidence="vulnerable", state="open",
             first_seen=datetime(2026, 9, 1)):
    s.add(Finding(cve_id=cve, plane=plane, confidence=confidence, asset_count=hosts,
                  state=state, first_seen=first_seen, last_seen=first_seen))


def _estate(s):
    s.add_all([
        KevEntry(cve_id="CVE-2013-3900", vendor="Microsoft", product="WinVerifyTrust",
                 source="cisa", due_date=date(2022, 7, 10), date_added=date(2022, 1, 10)),
        KevEntry(cve_id="CVE-2026-1000", vendor="Acme", product="Widget", source="cisa",
                 due_date=date(2026, 11, 20), date_added=date(2026, 11, 3), known_ransomware=True),
        KevEntry(cve_id="CVE-2026-2000", vendor="Acme", product="Gadget", source="vulncheck"),
        KevEntry(cve_id="CVE-2026-3000", source="cisa", due_date=date(2020, 1, 1)),
        KevEntry(cve_id="CVE-2026-4000", source="cisa", due_date=date(2020, 1, 1)),
    ])
    # One CVE on both planes: one CVE, its hosts added up.
    _finding(s, "CVE-2013-3900", "product", hosts=368)
    _finding(s, "CVE-2013-3900", "corporate", hosts=58, first_seen=datetime(2026, 10, 8))
    _finding(s, "CVE-2026-1000", hosts=12, first_seen=datetime(2026, 11, 5))
    _finding(s, "CVE-2026-2000", hosts=3)
    # Not counted: decided, or not judged vulnerable, or not on KEV at all.
    _finding(s, "CVE-2026-3000", hosts=50, state="accepted")
    _finding(s, "CVE-2026-4000", hosts=50, confidence="present_version_unknown")
    _finding(s, "CVE-2026-9999", hosts=500)
    s.commit()


def test_kev_exposure_counts_like_the_banner(db, monkeypatch):
    _estate(db)
    monkeypatch.setattr(report, "_utcnow", lambda: datetime(2026, 11, 9, 12, 0))
    k = report.kev_exposure(db, days=7, today=TODAY)
    assert k["cves"] == 3
    assert (k["cisa"], k["vulncheck_only"], k["ransomware"]) == (2, 1, 1)
    # CISA's date passed for 2013-3900 only; 2026-1000's is still ahead, and a
    # VulnCheck-only CVE has no CISA date to pass.
    assert k["past_due"] == 1
    assert k["new_in_period"] == 1 and k["added_to_kev_in_period"] == 1
    assert k["oldest_first_seen"] == "2026-09-01"
    top = k["top"][0]
    assert top["cve_id"] == "CVE-2013-3900" and top["hosts"] == 426
    assert sorted(top["planes"]) == ["corporate", "product"]
    assert top["product"] == "Microsoft WinVerifyTrust" and top["past_due"] and top["days_open"] == 69
    assert [r["cve_id"] for r in k["top"]] == ["CVE-2013-3900", "CVE-2026-1000", "CVE-2026-2000"]


def test_all_time_has_no_new_this_period(db):
    _estate(db)
    k = report.kev_exposure(db, days=None, today=TODAY)
    assert k["new_in_period"] is None and k["added_to_kev_in_period"] is None


def test_the_accuracy_check_keeps_a_daily_kev_point_and_never_fails_for_it(db, monkeypatch):
    _estate(db)
    # Pinned: the fixture's CISA date of 20 Nov 2026 passed on the real clock.
    monkeypatch.setattr(report, "_utcnow", lambda: datetime(2026, 11, 9, 12, 0))
    assert accuracy_check._kev_snapshot(db) == {"cves": 3, "past_due": 1, "ransomware": 1, "cisa": 2}

    def broken(_s):
        raise RuntimeError("boom")
    monkeypatch.setattr(report, "kev_snapshot", broken)
    assert accuracy_check._kev_snapshot(db) is None


def test_the_endpoint_reads_the_trends_from_the_stored_runs(db):
    _estate(db)
    day = datetime(2026, 11, 1, 9, 0)
    for i, cves in enumerate((190, 188)):
        db.add(JobRun(job="accuracy-check", trigger="scheduled", status="ok",
                      started_at=day + timedelta(days=i), finished_at=day + timedelta(days=i, hours=1),
                      summary={"agreement_pct": 100.0, "kev_cves_compared": 172,
                               "beyond_kev": {"compared": 14502, "agreement_pct": 95.5},
                               "kev_exposure": {"cves": cves, "past_due": 125, "ransomware": 18,
                                                "cisa": 126}}))
    # A run from before the snapshot existed adds no point; a failed run neither.
    db.add(JobRun(job="accuracy-check", trigger="manual", status="ok",
                  started_at=day - timedelta(days=3), summary={"agreement_pct": 99.0}))
    db.add(JobRun(job="accuracy-check", trigger="manual", status="error",
                  started_at=day + timedelta(days=1, hours=3), summary={"kev_exposure": {"cves": 1}}))
    db.add(JobRun(job="eol-check", trigger="scheduled", status="ok", started_at=day,
                  summary={"hosts_unpatchable": 18,
                           "releases_unsupported": [{"product": "fedora", "cycle": "40", "hosts": 6,
                                                     "eol": "2025-05-13"}]}))
    db.commit()
    app.dependency_overrides[get_session] = lambda: db
    try:
        out = TestClient(app).get("/api/report?days=30").json()
    finally:
        app.dependency_overrides.pop(get_session, None)
    assert [p["cves"] for p in out["kev_trend"]] == [190, 188]
    assert out["kev"]["cves"] == 3
    assert out["eol"]["hosts"] == 18 and out["eol"]["trend"] == [{"date": "2026-11-01", "hosts": 18}]
    assert out["eol"]["releases"][0]["product"] == "fedora"
    g = out["governance"]
    assert g["decisions"] == {"accepted": 1, "closed": 0, "overdue_reviews": 0}
    assert g["accuracy"]["kev_agreement_pct"] == 100.0 and g["accuracy"]["beyond_agreement_pct"] == 95.5
    assert [p["plane"] for p in g["planes"]] == ["corporate", "product"]


def test_the_page_has_its_anchors():
    """What the page's script and the PDF export read (#period, #summary li,
    #hero svg) plus the new strip and tables."""
    html = TestClient(app).get("/vm/reports").text
    for anchor in ("period", "pdf", "summary", "hero", "rag", "rag-rules", "kev-table",
                   "kev-stats", "eol", "blind", "answer", "decide"):
        assert html.count(f'id="{anchor}"') == 1, anchor
    assert "/api/report?days=" in html


def test_a_period_longer_than_the_board_has_run_has_no_new_this_period(db, monkeypatch):
    """A quarter's view would call every KEV CVE new: nothing can be first
    seen before the board's first run, so the count is withheld."""
    _estate(db)
    monkeypatch.setattr(report, "_utcnow", lambda: datetime(2026, 11, 9, 12, 0))
    k = report.kev_exposure(db, days=90, today=TODAY)
    assert k["new_in_period"] is None and k["tracking_since"] == "2026-09-01"
    assert k["added_to_kev_in_period"] == 1

