"""Two accuracy-check review items that are explained, not disagreements.

  1. A Java distribution's Rapid7 check is the CVE's product only where the
     CVE is Java's: Azul's JavaFX builds carry WebKit, and Rapid7's "azul-zulu"
     report of Safari's CVE-2024-44308 was neither compared nor counted.
  2. Where the board is ahead of Rapid7 on hosts below their own
     distribution's fix, that is explained, not a disagreement: Node2Shell's
     libbrotli builds below Red Hat's and Canonical's fixes turned the check
     amber every day.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.core.confidence import AssetIndex, AssetView, CveView
from app.core.scanner_reports import ScannerReports
from app.jobs import accuracy_check as ac
from app.jobs.reconcile import _same_product

SAFARI = CveView(cve_id="CVE-2024-44308", vendor="apple", product="safari",
                 fixed_versions=["18.1.1"], cvss_score=8.8)
JRE = CveView(cve_id="CVE-2026-1", vendor="oracle", product="jre", fixed_versions=[], cvss_score=7.5)
MYSQL = CveView(cve_id="CVE-2026-2", vendor="oracle", product="mysql", fixed_versions=[], cvss_score=7.5)


# ------------------------------------------------------------ 1. Java distributions

@pytest.mark.parametrize("cve,check,same", [
    (SAFARI, "azul-zulu", False),     # WebKit in a JavaFX build: another product
    (SAFARI, "eclipseadoptium", False),
    (SAFARI, "oracle", False),
    (JRE, "azul-zulu", True),         # a Java CVE in Azul's JRE: the same claim
    (JRE, "eclipseadoptium", True),
    (MYSQL, "oracle", True),          # Oracle's own product
    (SAFARI, "apple-osx-webkit", True),
])
def test_a_java_distribution_names_the_cves_product_only_for_java(cve, check, same):
    assert _same_product(cve, check) is same


def test_rapid7s_zulu_report_of_a_webkit_flaw_counts_as_elsewhere():
    reports = ScannerReports({("mac1", "CVE-2024-44308"): {"azul-zulu"}}, None)
    assert reports.elsewhere(SAFARI) == {"mac1": {"azul-zulu"}}


# ------------------------------------------------------------ 2. own distribution's fix

BROTLI = CveView(cve_id="CVE-2026-111497", vendor="Google", product="Brotli", fixed_versions=[],
                 cvss_score=9.8, affected_ranges=[
                     {"vendor": "Red Hat", "product": "Libbrotli", "platform": "el9",
                      "end_excluding": "1.0.9-10.el9_8.1"},
                     {"vendor": "Node.js", "product": "Node.js", "end_excluding": "24.22.1",
                      "start_including": "24.0.0"}])


def _host(name, product, version, vendor="Red Hat", os_release="Red Hat Enterprise Linux 9.7"):
    return AssetView(hostname=name, site="UK", plane="product", vendor=vendor, product=product,
                     version=version, last_scanned_at=None, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


class _Reports:
    def __init__(self, hosts):
        self.hosts = set(hosts)

    def hosts_reporting(self, view):
        return set(self.hosts)

    def elsewhere(self, view):
        return {}

    def products_for(self, view):
        return {"nodejs"}


def _finding(count):
    return SimpleNamespace(confidence="vulnerable", asset_count=count, plane="product", evidence={})


def test_hosts_below_their_own_distributions_fix_are_set_aside():
    rhel = [_host(f"rhel{i}", "libbrotli", "1.0.9-9.el9_7") for i in range(12)]
    index = AssetIndex(rhel)
    reports = _Reports({f"r{i}" for i in range(8)})
    estate = {a.hostname for a in rhel} | reports.hosts
    assert ac._compare(BROTLI, [_finding(20)], reports, estate, {"product": index}) == (20, 8, [], 12)
    assert not ac._disagrees(20 - 12, 8)


def test_an_upstream_version_match_stays_compared():
    node = [_host(f"n{i}", "Node.js", "24.17.0", vendor="Node.js", os_release="Windows 11")
            for i in range(12)]
    reports = _Reports({f"r{i}" for i in range(8)})
    estate = {a.hostname for a in node} | reports.hosts
    assert ac._compare(BROTLI, [_finding(20)], reports, estate,
                       {"product": AssetIndex(node)}) == (20, 8, [], 0)


def test_only_the_gap_is_set_aside():
    rhel = [_host(f"rhel{i}", "libbrotli", "1.0.9-9.el9_7") for i in range(12)]
    reports = _Reports({f"r{i}" for i in range(15)})
    estate = {a.hostname for a in rhel} | reports.hosts
    board, rapid7, _, aside = ac._compare(BROTLI, [_finding(40)], reports, estate,
                                          {"product": AssetIndex(rhel)})
    assert (board, rapid7, aside) == (40, 15, 12)
    assert ac._disagrees(board - aside, rapid7)   # 28 against 15 still wants a look


def test_a_patched_build_is_not_set_aside():
    rhel = [_host(f"rhel{i}", "libbrotli", "1.0.9-10.el9_8.1") for i in range(12)]
    reports = _Reports({f"r{i}" for i in range(8)})
    estate = {a.hostname for a in rhel} | reports.hosts
    assert ac._compare(BROTLI, [_finding(20)], reports, estate,
                       {"product": AssetIndex(rhel)})[3] == 0


# ------------------------------------------------------------ 3. KEV CVEs with no record

@pytest.fixture
def session(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.db import Base

    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def _kev(session, *ids):
    from datetime import date

    from app.models import KevEntry

    for cid in ids:
        session.add(KevEntry(cve_id=cid, source="cisa", date_added=date(2019, 4, 15)))
    session.flush()


def test_a_kev_cve_rapid7_reports_with_no_record_is_fetched_first(session, monkeypatch):
    from app.jobs.collect import _kev_records_to_refresh

    _kev(session, "CVE-2019-0232", "CVE-2013-2465")
    reports = ScannerReports({("h1", "CVE-2019-0232"): {"apache-tomcat"}}, None)
    monkeypatch.setattr("app.core.scanner_reports.load", lambda s: reports)
    # Not CVE-2013-2465: no record, but nothing on our hosts reports it.
    assert _kev_records_to_refresh(session) == ["CVE-2019-0232"]


def test_a_kev_cve_rapid7_reports_that_the_board_lacks_is_amber(session, monkeypatch):
    _kev(session, "CVE-2019-0232")
    host = _host("h1", "Tomcat", "9.0.10", vendor="Apache", os_release="Windows Server 2019")
    reports = ScannerReports({("h1", "CVE-2019-0232"): {"apache-tomcat"}}, None,
                             feeds={"verdicts": (None, {}), "sweep": (None, {})})
    monkeypatch.setattr("app.core.scanner_reports.load", lambda s: reports)
    monkeypatch.setattr(ac, "_plane_indexes", lambda s: {"corporate": AssetIndex([host])})
    monkeypatch.setattr("app.jobs.eol_check.runtime_support", lambda s: None)
    out = ac.run(session)
    assert out["attention"] == "amber"
    assert "1 KEV CVE(s) Rapid7 reports are not on the board" in out["attention_reasons"]
    assert out["kev_not_on_board_examples"] == [
        {"cve_id": "CVE-2019-0232", "rapid7_hosts": 1, "has_record": False}]
