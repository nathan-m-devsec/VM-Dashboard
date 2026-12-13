"""Refresh guards: a daily refresh that runs unattended has to say
when its numbers should not be trusted, and the accuracy check that says so has
to notice when it compared nothing.

  1. host names: brackets, ports, IPv6
  2. hand-kept name rules: an OS at the end of a name, Copilot, kernel packages
  3. the morning refresh: a stage that reported an error, and warnings
  4. the accuracy check: Rapid7 missing or stale, a collapsed comparison,
     a board that shows nothing, browsers Rapid7 has no check for
  5. the accuracy API: a failed latest check is not hidden
"""
from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.confidence import CveView, kernel_userspace
from app.core.hostnames import short_host
from app.core.matching import products_match
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.jobs import accuracy_check as ac
from app.jobs.morning import _pipeline_ran, warning
from app.models import JobRun


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


# ------------------------------------------------------------ 1. host names

@pytest.mark.parametrize("name,short", [
    ("acmeuk-lap-demo-258.acme.test:3389", "acmeuk-lap-demo-258"),
    ("10.0.0.5:22", "10.0.0.5"),
    ("[fe80::1]:443", "fe80::1"),
    ("fe80::1", "fe80::1"),
    ("[acmeuk-lap-demo-258]", "acmeuk-lap-demo-258"),
    ("ACMEUK-LAP-DEMO-258 (198.51.100.100)", "acmeuk-lap-demo-258"),
])
def test_a_host_is_one_name_however_it_is_written(name, short):
    assert short_host(name) == short


# ------------------------------------------------------------ 2. hand-kept name rules

def test_an_os_at_the_end_of_a_name_is_what_it_runs_on():
    assert not products_match("windows", "NVM for Windows")
    assert not products_match("Windows", "Windows Notepad")
    assert products_match("Windows Server", "windows server 2022")


def test_a_products_copilot_is_another_product():
    assert not products_match("Microsoft 365", "microsoft 365 copilot chat")
    assert products_match("Microsoft 365 Copilot", "microsoft 365 copilot chat")


@pytest.mark.parametrize("package,userspace", [
    ("kernel", False), ("kernel-core", False), ("kernel-modules-extra", False),
    ("kernel-uek", False), ("kernel-64k-core", False),
    ("kernel-libbpf", True), ("kerneloops", True), ("kernel-headers", True), ("kernel-tools", True),
])
def test_only_the_kernel_build_takes_a_kernel_cve(package, userspace):
    assert kernel_userspace(package) is userspace


# ------------------------------------------------------------ 3. the morning refresh

def test_a_pipeline_stage_that_reported_an_error_fails():
    with pytest.raises(RuntimeError, match="resolve: boom"):
        _pipeline_ran({"collect": {"sources": 17}, "resolve": {"error": "boom"}})
    assert _pipeline_ran({"collect": {"sources": 17}}) == {"collect": {"sources": 17}}


def test_what_a_finished_stage_wants_read_first():
    assert warning("pipeline", {"collect": {"errors": 2, "sources": 17}}) == "collect: 2 of 17 sources failed"
    assert warning("pipeline", {"collect": {"errors": 0, "sources": 17}}) is None
    assert warning("aged", {"warning": "19,000 findings against a cap of 20,000"}).startswith("19,000")
    assert warning("accuracy-check", {"attention": "red", "attention_reasons": ["no Rapid7 data"]}) \
        == "accuracy check red: no Rapid7 data"
    assert warning("accuracy-check", {"attention": "green"}) is None


# ------------------------------------------------------------ 4. the accuracy check

def _finding(count, confidence="vulnerable", **evidence):
    return SimpleNamespace(confidence=confidence, asset_count=count, evidence=evidence)


class _Reports:
    """Rapid7's reports as the check reads them."""

    def __init__(self, by_host, feeds=("verdicts", "sweep")):
        self.by_host = by_host
        self.feeds = {f: (None, {}) for f in feeds}
        self.pairs = {}
        self.as_of_text = "2026-10-28"

    def products_by_host(self, view):
        return dict(self.by_host)

    def products_for(self, view):
        return {p for ps in self.by_host.values() for p in ps}

    def hosts_reporting(self, view):
        return set(self.by_host)

    def elsewhere(self, view):
        return {}


CHROME = CveView(cve_id="CVE-2026-112992", vendor="google", product="chrome",
                 fixed_versions=["156.0.8078.47"], cvss_score=8.8)


def test_a_browser_rapid7_has_no_check_for_is_left_out():
    rows = [_finding(318, affected_hosts_by_product="Microsoft Edge 184, Google Chrome 134")]
    reports = _Reports({f"h{i}": {"google-chrome"} for i in range(139)})
    board, rapid7, left_out = ac._comparison(CHROME, rows, reports, {f"h{i}" for i in range(400)})
    assert (board, rapid7, left_out) == (134, 139, ["microsoft edge 184"])
    assert not ac._disagrees(board, rapid7)


def test_a_browser_rapid7_checks_stays_in():
    rows = [_finding(10, affected_hosts_by_product="Microsoft Edge 6, Google Chrome 4")]
    reports = _Reports({"a": {"google-chrome"}, "b": {"microsoft-edge"}})
    assert ac._comparison(CHROME, rows, reports, {"a", "b"}) == (10, 2, [])


def test_one_affected_product_unnamed_is_compared_whole():
    reports = _Reports({"a": {"google-chrome"}})
    assert ac._comparison(CHROME, [_finding(3)], reports, {"a"}) == (3, 1, [])


def test_no_rapid7_report_is_not_comparable():
    assert ac._comparison(CHROME, [_finding(3)], _Reports({}), {"a"}) is None


@pytest.mark.parametrize("board,rapid7,disagree", [
    (0, 1, True),        # the board shows nothing Rapid7 reports
    (8, 4, False),       # timing
    (164, 67, True),
    (100, 75, False),    # within 30%
    (2, 40, True),       # "at least 2" is no excuse
])
def test_what_counts_as_disagreeing(board, rapid7, disagree):
    assert ac._disagrees(board, rapid7) is disagree


def _stub_estate(monkeypatch, reports):
    monkeypatch.setattr("app.core.scanner_reports.load", lambda session: reports)
    monkeypatch.setattr(ac, "_plane_indexes", lambda session: {})
    monkeypatch.setattr("app.jobs.eol_check.runtime_support", lambda session: None)


def test_no_rapid7_data_is_red_not_green(session, monkeypatch):
    _stub_estate(monkeypatch, None)
    out = ac.run(session)
    assert out["attention"] == "red"
    assert "nothing was compared" in out["attention_reasons"][0]


def test_one_stale_rapid7_feed_is_amber(session, monkeypatch):
    _stub_estate(monkeypatch, _Reports({}, feeds=("verdicts",)))
    out = ac.run(session)
    assert out["attention"] == "amber"
    assert any("console sweep" in r for r in out["attention_reasons"])


def test_a_collapsed_comparison_is_red(session, monkeypatch):
    for day in range(3):
        session.add(JobRun(job=ac.JOB_NAME, trigger="t", status="ok",
                           started_at=datetime(2026, 10, 20 + day), finished_at=datetime(2026, 10, 20 + day),
                           summary={"kev_cves_compared": 130 + day}))
    session.commit()
    _stub_estate(monkeypatch, _Reports({}))
    out = ac.run(session)
    assert out["attention"] == "red"
    assert any("against 132" in r for r in out["attention_reasons"])


# ------------------------------------------------------------ 5. the accuracy API

def test_a_failed_latest_check_is_not_hidden(session):
    from app.routes.freshness import accuracy_check

    now = datetime(2026, 10, 28, 8)
    session.add(JobRun(job=ac.JOB_NAME, trigger="t", status="ok", started_at=now - timedelta(days=1),
                       finished_at=now - timedelta(days=1), summary={"attention": "green"}))
    session.add(JobRun(job=ac.JOB_NAME, trigger="t", status="error", error="boom",
                       started_at=now, finished_at=now))
    session.commit()
    out = accuracy_check(session)
    assert out["ran"] and out["attention"] == "green"
    assert out["last_attempt"]["error"] == "boom"


def test_rapid7_products_come_from_the_per_cve_index():
    reports = ScannerReports({("h1", "CVE-1"): {"nodejs"}, ("h2", "CVE-1"): {"microsoft-visual_studio"},
                              ("h1", "CVE-2"): {"other"}}, None)
    view = SimpleNamespace(cve_id="cve-1")
    assert reports.products_for(view) == {"nodejs", "microsoft-visual_studio"}
    assert reports.products_by_host(view) == {"h1": {"nodejs"}, "h2": {"microsoft-visual_studio"}}
