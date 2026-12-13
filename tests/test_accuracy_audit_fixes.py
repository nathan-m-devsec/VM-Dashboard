"""The accuracy audit's findings, one test per cause.

1. An OS name matched its own applications: Notepad, Media Player, Android Studio.
2. A range's starting version was ignored: Tomcat 9.0.43 "below 9.0.104" for a
   flaw starting at 9.0.76; SQL Server GDR builds measured against the CU fix.
3. "Every version" of a Microsoft product read every Office install vulnerable.
4. CVEs filed under another vendor's product, and its fixes shown for the flaw.
5. KEV CVEs first stored from Red Hat or VulnCheck never got NVD's record.
6. Display: a stripped title, a distribution's errata shown as the vendor's,
   ColdFusion's "fix" of 2021.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.base import CollectorError
from app.collectors.nvd import EstateIndex, NvdCollector, NvdKevRecords
from app.core import links
from app.core.confidence import AssetView, CveView, _asset_verdict
from app.core.matching import products_match, strip_leading_product
from app.db import Base
from app.jobs.resolve import kev_label
from tests.test_sibling_products import configurations, cpe_match

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def host(product, version, vendor="Microsoft", os_release="Microsoft Windows 11 Enterprise"):
    return AssetView(hostname="h1", site="UK", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


# ------------------------------------------------------------ 1. names

@pytest.mark.parametrize("cve_product,installed,same", [
    ("windows 10", "Windows Notepad", False),         # PrintDemon on 222 Notepad rows
    ("windows me", "Windows Media Player", False),    # a Windows 95 flaw on 677 hosts
    ("android", "Android Studio", False),             # 176 kernel/modem findings
    ("windows", "Windows App", False),                # the Remote Desktop client
    ("windows server 2016", "Windows Server 2016 Datacenter Edition", True),
    ("android studio", "Android Studio Giraffe", True),   # an app named for its OS stays itself
    ("log4j", "Log4j Core", True),
    ("tomcat", "Apache Tomcat", True),
])
def test_an_os_name_is_not_its_applications(cve_product, installed, same):
    assert products_match(cve_product, installed) is same


# ------------------------------------------------------------ 2. where a range starts

TOMCAT = CveView(cve_id="CVE-2025-31650", vendor="apache", product="tomcat",
                 fixed_versions=["9.0.104", "10.1.40", "11.0.6"], cvss_score=7.5, affected_ranges=[
                     {"vendor": "apache", "product": "tomcat", "start_including": "9.0.76", "end_excluding": "9.0.104"},
                     {"vendor": "apache", "product": "tomcat", "start_including": "10.1.10", "end_excluding": "10.1.40"},
                     {"vendor": "apache", "product": "tomcat", "start_including": "11.0.1", "end_excluding": "11.0.6"}])


@pytest.mark.parametrize("version,affected", [
    ("9.0.43", False), ("9.0.75", False), ("9.0.76", True), ("9.0.103", True), ("9.0.104", False),
    ("10.1.5", False), ("10.1.20", True),
])
def test_a_range_starting_above_the_install_does_not_reach_it(version, affected):
    assert _asset_verdict(host("Tomcat", version, vendor="Apache"), TOMCAT) is affected


SQL = CveView(cve_id="CVE-2026-21262", vendor="microsoft", product="sql server 2016",
              fixed_versions=["13.0.6480.4", "13.0.7075.5"], cvss_score=8.8, affected_ranges=[
                  {"vendor": "microsoft", "product": "sql server 2019", "start_including": "15.0.2000.5", "end_excluding": "15.0.2160.4"},
                  {"vendor": "microsoft", "product": "sql server 2019", "start_including": "15.0.4003.23", "end_excluding": "15.0.4460.4"}])


@pytest.mark.parametrize("version,affected", [
    ("15.0.2100.1", True),      # GDR, below its fix
    ("15.0.2190.2", False),     # GDR, past its fix - was "below the CU fix"
    ("15.0.4400.1", True),      # CU, below its fix
    ("15.0.4460.4", False),
])
def test_gdr_and_cu_builds_meet_their_own_track(version, affected):
    assert _asset_verdict(host("SQL Server 2019", version), SQL) is affected


# ------------------------------------------------------------ 3. every version of a product

def test_every_version_of_office_decides_nothing():
    cve = CveView(cve_id="CVE-2024-21413", vendor="microsoft", product="office 2016",
                  fixed_versions=[], cvss_score=9.8, affected_ranges=[
                      {"vendor": "microsoft", "product": "office 2016"},
                      {"vendor": "microsoft", "product": "office 2019"}])
    assert _asset_verdict(host("Microsoft Office Professional Plus 2016", "16.0.4266.1001"), cve) is None


def test_every_version_elsewhere_decides_nothing_too():
    # Was True for any vendor but Microsoft; chrome:- then read every Chrome
    # build vulnerable to BEAST. Rapid7's check settles it.
    cve = CveView(cve_id="CVE-2020-1", vendor="acme", product="widget", fixed_versions=[],
                  cvss_score=5.0, affected_ranges=[{"vendor": "acme", "product": "widget"}])
    assert _asset_verdict(host("Widget", "1.2.3", vendor="Acme"), cve) is None


# ------------------------------------------------------------ 4. filing and naming

def test_vmware_tools_is_found_under_its_own_name():
    estate = EstateIndex.from_pairs([("VMware", "VMware Tools")])
    _v, product, _ranges, fixed, _ = NvdCollector(estate=estate)._affected(configurations(
        cpe_match("cpe:2.3:a:vmware:aria_operations:*:*:*:*:*:*:*:*", end_excluding="8.18.5"),
        cpe_match("cpe:2.3:a:vmware:tools:*:*:*:*:*:*:*:*", start="12.0.0", end_excluding="12.5.4")))
    assert product == "vmware tools" and fixed == ["12.5.4"]


class Kev:
    def __init__(self, vendor, product):
        self.vendor, self.product = vendor, product


@pytest.mark.parametrize("vendor,product,kev,label", [
    ("apple", "macos", Kev("OpenSSH", "SSHD"), "OpenSSH SSHD"),
    ("apple", "xcode", Kev("Git", "Git"), "Git"),
    ("Red Hat", "Enterprise Linux", Kev("Google", "Skia"), "Google Skia"),
    ("microsoft", "windows 10 1607", Kev("Microsoft", "Win32k"), None),   # same vendor, coarser
    ("apache", "tomcat", Kev("Apache", "Tomcat"), None),
    ("oracle", "graalvm", None, None),
])
def test_kev_names_the_flaw_where_the_filing_contradicts_it(vendor, product, kev, label):
    assert kev_label(vendor, product, kev) == label


def test_the_row_says_per_kev():
    from app.models import Cve, Finding
    from app.routes.threats import _row

    f = Finding(cve_id="CVE-2024-6387", plane="corporate", confidence="vulnerable", asset_count=1,
                first_seen=NOW, evidence={"kev_product": "OpenSSH SSHD"})
    cve = Cve(cve_id="CVE-2024-6387", vendor="apple", product="macos",
              description="A signal handler race condition was found in OpenSSH's server (sshd).")
    assert _row(f, cve, True, [])["product"] == "OpenSSH SSHD (per KEV)"


# ------------------------------------------------------------ 5. NVD's record for KEV CVEs

def test_a_failed_record_is_skipped_and_all_failing_is_an_error(monkeypatch):
    collector = NvdKevRecords(cve_ids=["CVE-1", "CVE-2"])
    monkeypatch.setattr(collector, "_pace", lambda: None)
    calls = []

    def get(url, params=None, headers=None, **_):
        calls.append(params["cveId"])
        if params["cveId"] == "CVE-1":
            raise CollectorError("HTTP 503")
        return {"vulnerabilities": []}
    monkeypatch.setattr(collector, "get", get)
    assert collector.fetch() == [] and calls == ["CVE-1", "CVE-2"]

    monkeypatch.setattr(collector, "get", lambda *a, **k: (_ for _ in ()).throw(CollectorError("x")))
    with pytest.raises(CollectorError):
        collector.fetch()


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_only_kev_cves_on_the_board_not_from_nvd_are_refreshed(session):
    from app.jobs.collect import _kev_records_to_refresh
    from app.models import Cve, Finding, KevEntry

    for cve_id, origin, on_board in (("CVE-2026-3909", "redhat", True), ("CVE-2026-99999", "vulncheck", True),
                                     ("CVE-2026-1", "nvd", True), ("CVE-2026-2", "msrc", True),
                                     ("CVE-2026-3", "vulncheck", False)):
        session.add(Cve(cve_id=cve_id, origin=origin))
        session.add(KevEntry(cve_id=cve_id, source="cisa", date_added=date(2026, 3, 13)))
        if on_board:
            session.add(Finding(cve_id=cve_id, plane="corporate", confidence="vulnerable", asset_count=1))
    session.flush()
    assert _kev_records_to_refresh(session) == ["CVE-2026-3909", "CVE-2026-99999"]


# ------------------------------------------------------------ 6. display

def test_a_title_is_stripped_only_of_a_whole_name():
    assert strip_leading_product("Apache Log4j2 2.0-beta9 through 2.15.0", "Apache Log4j") \
        == "Apache Log4j2 2.0-beta9 through 2.15.0"
    assert strip_leading_product("Apache Tomcat: A flaw in the connector", "Apache Tomcat") \
        == "A flaw in the connector"


def test_a_distributions_errata_is_named_as_such():
    out = links.for_cve("CVE-2026-109618", advisory_id="RHSA-2026:87414",
                        advisory_url="https://access.redhat.com/errata/RHSA-2026:87414", vendor="php")
    assert [o["label"] for o in out][:2] == ["NVD", "Red Hat advisory"]
    assert links.best("CVE-2026-109618", advisory_id="RHSA-2026:87414",
                      advisory_url="https://access.redhat.com/errata/RHSA-2026:87414",
                      vendor="php").startswith("https://nvd.nist.gov/")
    own = links.for_cve("CVE-2026-1", advisory_url="https://access.redhat.com/errata/RHSA-2026:1",
                        vendor="Red Hat")
    assert own[0]["label"] == "Vendor advisory"


def test_an_edition_year_is_not_shown_as_a_fix():
    from app.routes.threats import _bare_year

    assert _bare_year("2021") and not _bare_year("2021.0.12") and not _bare_year("10.0.14393.9339")


# ------------------------------------------------------------ counting machines, and Rapid7's unlisted hosts

def test_a_machine_under_two_spellings_is_one_host():
    from app.core.confidence import hosts, undecided_hosts

    rows = [host("Java 8", "8.0.401"), host("Java 8", "8.0.401")]
    rows[1] = AssetView(**{**rows[1].__dict__, "hostname": "H1.acme.test"})
    assert hosts(rows) == 1
    assert len(undecided_hosts([(rows[0], None), (rows[1], None)])) == 1


def test_rapid7s_hosts_without_a_product_row_are_counted_beside_the_rest():
    """Office's CVE-2026-64907: Rapid7 reports three hosts, one with an Office
    row; the other two were never counted."""
    from app.core.confidence import AssetIndex, Confidence, CoverageIndex, resolve, why_text
    from app.core.scanner_reports import ScannerReports
    from app.jobs.resolve import _asset_count

    def at(name, product, version):
        return AssetView(hostname=name, site="UK", plane="corporate", vendor="Microsoft",
                         product=product, version=version, last_scanned_at=NOW, agent_present=True,
                         credentialed_scan=True, os_release="Microsoft Windows 11 Enterprise")

    cve = CveView(cve_id="CVE-2026-64907", vendor="microsoft", product="office 2019", fixed_versions=[],
                  cvss_score=7.8, affected_ranges=[{"vendor": "microsoft", "product": "office 2019"}])
    estate = AssetIndex([at("bot-05", "Microsoft Office 2019", "16.0.10417.20228"),
                         at("bot-01", "Microsoft Edge", "141.0"), at("acme0780", "Microsoft Edge", "141.0"),
                         at("other", "Microsoft Edge", "141.0")])
    reports = ScannerReports({(h, cve.cve_id): {"microsoft-office"} for h in ("bot-05", "bot-01", "acme0780")}, NOW)
    state, ev = resolve(cve, estate, CoverageIndex([]), reports=reports)
    assert state is Confidence.VULNERABLE
    assert (ev["rapid7_reported_hosts"], ev["rapid7_hosts_without_inventory_row"]) == (1, 2)
    assert _asset_count(state, ev) == 3
    assert "lists no row" in why_text(state, cve, ev)

    # The inventory's only Office row clean, Rapid7 still reporting two others:
    estate = AssetIndex([at("bot-01", "Microsoft Edge", "141.0"), at("acme0780", "Microsoft Edge", "141.0"),
                         at("clean", "Microsoft Office 2019", "16.0.10417.20228")])
    reports = ScannerReports({(h, cve.cve_id): {"microsoft-office"} for h in ("bot-01", "acme0780")}, NOW)
    state, ev = resolve(cve, estate, CoverageIndex([]), reports=reports)
    assert state is Confidence.VULNERABLE and _asset_count(state, ev) == 2
    assert "lists no" in why_text(state, cve, ev)
