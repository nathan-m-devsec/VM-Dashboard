"""Check missing products, collector coverage and pagination."""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.collectors.base import RawItem
from app.collectors.msrc import _estate_name, _sql_server_ranges
from app.core import scanner_reports
from app.core.confidence import AssetView, _by_product, _same_build
from app.core.matching import display_name, product_line
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.jobs.collect import _upsert_cve_from_extra, restore_kev_filings
from app.models import Asset, Cve, Finding, KevEntry

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'n.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        yield s


def asset(s, host, plane, vendor, product, version):
    s.add(Asset(hostname=host, site="UK", plane=plane, vendor=vendor, product=product,
                version=version, source_system="test", last_scanned_at=NOW,
                agent_present=True, credentialed_scan=True, os_release="Microsoft Windows Server 2019"))


def finding(s, cve_id, plane):
    return s.execute(select(Finding).where(Finding.cve_id == cve_id,
                                           Finding.plane == plane)).scalar_one_or_none()


def resolve_with(s, monkeypatch, reported):
    reports = ScannerReports(reported, NOW)
    monkeypatch.setattr(scanner_reports, "load", lambda session: reports)
    from app.jobs import resolve
    resolve.run(s)


# ------------------------------------------------------------ 1. every plane Rapid7 reports

def test_a_cve_with_no_product_is_judged_where_rapid7_reports_it(session, monkeypatch):
    session.add(Cve(cve_id="CVE-2026-96956", vendor="GitHub Advisory", product=None, origin="github"))
    session.add(KevEntry(cve_id="CVE-2026-96956", source="vulncheck", date_added=date(2026, 10, 14)))
    asset(session, "sql-corp", "corporate", "Microsoft", "SQL Server 2019", "15.0.2190.7")
    asset(session, "sql-prod", "product", "Microsoft", "SQL Server 2019", "15.0.2190.7")
    asset(session, "quiet", "product", "Microsoft", "SQL Server 2019", "15.0.2200.2")
    session.commit()
    resolve_with(session, monkeypatch, {("sql-corp", "CVE-2026-96956"): {"microsoft-sql_server"},
                                        ("sql-prod", "CVE-2026-96956"): {"microsoft-sql_server"}})
    assert (finding(session, "CVE-2026-96956", "corporate").confidence,
            finding(session, "CVE-2026-96956", "corporate").asset_count) == ("vulnerable", 1)
    assert finding(session, "CVE-2026-96956", "product").asset_count == 1


def test_a_plane_rapid7_reports_nothing_on_gains_no_finding(session, monkeypatch):
    session.add(Cve(cve_id="CVE-2026-96956", vendor="GitHub Advisory", product=None, origin="github"))
    session.add(KevEntry(cve_id="CVE-2026-96956", source="vulncheck", date_added=date(2026, 10, 14)))
    asset(session, "sql-corp", "corporate", "Microsoft", "SQL Server 2019", "15.0.2190.7")
    asset(session, "sql-prod", "product", "Microsoft", "SQL Server 2019", "15.0.2190.7")
    session.commit()
    resolve_with(session, monkeypatch, {("sql-corp", "CVE-2026-96956"): {"microsoft-sql_server"}})
    assert finding(session, "CVE-2026-96956", "corporate").asset_count == 1
    assert finding(session, "CVE-2026-96956", "product") is None


# ------------------------------------------------------------ 2a. no product, no re-filing

def raw(origin, vendor, product, cve="CVE-2019-25776"):
    return RawItem(external_id=f"{origin}:{cve}", title="t", summary="d", url=None,
                   published_at=NOW, cve_id=cve,
                   extra={"vendor": vendor, "product": product, "origin": origin})


def test_a_record_naming_no_product_cannot_re_file_one_that_does(session):
    _upsert_cve_from_extra(session, raw("vulncheck", "Weaver Network Co., Ltd.", "E-cology"), "kev_epss")
    session.flush()
    _upsert_cve_from_extra(session, raw("github", "GitHub Advisory", ""), "vendor_advisory")
    session.flush()
    row = session.get(Cve, "CVE-2019-25776")
    assert (row.vendor, row.product, row.origin) == ("Weaver Network Co., Ltd.", "E-cology", "vulncheck")


def test_a_record_naming_a_product_still_files_one_that_had_none(session):
    _upsert_cve_from_extra(session, raw("github", "GitHub Advisory", "", "CVE-2026-1"), "vendor_advisory")
    session.flush()
    _upsert_cve_from_extra(session, raw("msrc", "Microsoft", "SQL Server 2019", "CVE-2026-1"),
                           "vendor_advisory")
    session.flush()
    row = session.get(Cve, "CVE-2026-1")
    assert (row.vendor, row.product, row.origin) == ("Microsoft", "SQL Server 2019", "msrc")


def test_the_kev_rows_github_re_filed_are_given_back_their_vendor(session):
    session.add(Cve(cve_id="CVE-2019-25776", vendor="GitHub Advisory", product="E-cology", origin="github"))
    session.add(KevEntry(cve_id="CVE-2019-25776", vendor="Weaver Network Co., Ltd.",
                         product="E-cology", source="vulncheck"))
    session.add(Cve(cve_id="CVE-2026-42271", vendor="pip", product="litellm", origin="github"))
    session.add(KevEntry(cve_id="CVE-2026-42271", vendor="BerriAI", product="LiteLLM", source="cisa"))
    session.add(Cve(cve_id="CVE-2026-2", vendor="GitHub Advisory", product=None, origin="github"))
    session.add(KevEntry(cve_id="CVE-2026-2", vendor="Acme", product="Widget", source="cisa"))
    session.flush()
    assert restore_kev_filings(session) == 1
    row = session.get(Cve, "CVE-2019-25776")
    assert (row.vendor, row.product, row.origin) == ("Weaver Network Co., Ltd.", "E-cology", "vulncheck")
    assert session.get(Cve, "CVE-2026-42271").vendor == "pip"      # GitHub's own filing stays
    assert session.get(Cve, "CVE-2026-2").product is None           # no product to give back
    session.flush()                                                  # collect commits after it
    assert restore_kev_filings(session) == 0


# ------------------------------------------------------------ 2b. MSRC's SQL Server

def msrc_vuln(builds: dict[str, list[str]]):
    names, remediations = {}, []
    for i, (name, fixes) in enumerate(builds.items()):
        names[str(i)] = name
        remediations += [{"FixedBuild": b, "ProductID": [str(i)]} for b in fixes]
    return {"Remediations": remediations}, names


def test_msrc_names_sql_server_as_the_inventory_does():
    assert _estate_name("Microsoft SQL Server 2019 for x64-based Systems (GDR)") == "SQL Server 2019"
    assert _estate_name("Windows Server 2019") == "Windows Server 2019"


def test_each_sql_fix_covers_its_line_and_every_line_back_to_the_fix_before():
    vuln, names = msrc_vuln({
        "Microsoft SQL Server 2017 for x64-based Systems (GDR)": ["14.0.2140.2"],
        "Microsoft SQL Server 2017 for x64-based Systems (CU 31)": ["14.0.3560.2"],
        "Microsoft SQL Server 2025 for x64-based Systems (GDR)": ["17.0.1105.2"],
        "Microsoft SQL Server 2025 for x64-based Systems (CU 3)": ["17.0.5015.4"],
    })
    ranges = {(r["product"], r["start_including"], r["end_excluding"])
              for r in _sql_server_ranges(vuln, names)}
    assert ranges == {
        ("sql server 2017", "14.0.0.0", "14.0.2140.2"),      # RTM 14.0.1000.169 is under it
        ("sql server 2017", "14.0.3000.0", "14.0.3560.2"),
        ("sql server 2025", "17.0.0.0", "17.0.1105.2"),
        ("sql server 2025", "17.0.2000.0", "17.0.5015.4"),   # CU hosts on 17.0.4065.4
    }


def test_sql_server_hosts_are_judged_on_their_own_servicing_line(session, monkeypatch):
    vuln, names = msrc_vuln({
        "Microsoft SQL Server 2019 for x64-based Systems (GDR)": ["15.0.2200.2"],
        "Microsoft SQL Server 2019 for x64-based Systems (CU 32)": ["15.0.4500.1"],
    })
    session.add(Cve(cve_id="CVE-2026-88084", vendor="Microsoft", product="SQL Server 2019",
                    fixed_versions=["15.0.2200.2", "15.0.4500.1"], origin="msrc",
                    affected_ranges=_sql_server_ranges(vuln, names)))
    session.add(KevEntry(cve_id="CVE-2026-88084", source="cisa", date_added=date(2026, 10, 14)))
    for host, build in (("rtm", "15.0.2000.5"), ("gdr-old", "15.0.2190.7"), ("gdr-new", "15.0.2200.2"),
                        ("cu-old", "15.0.4490.9"), ("cu-new", "15.0.4510.3")):
        asset(session, host, "corporate", "Microsoft", "SQL Server 2019", build)
    session.commit()
    resolve_with(session, monkeypatch, {})
    f = finding(session, "CVE-2026-88084", "corporate")
    assert (f.confidence, f.asset_count) == ("vulnerable", 3)   # rtm, gdr-old, cu-old


# ------------------------------------------------------------ 3. Rapid7, every page

class _Page:
    status_code = 200

    def __init__(self, resources, number, pages):
        self._body = {"resources": resources,
                      "page": {"number": number, "size": 2, "totalPages": pages}}

    def raise_for_status(self):
        pass

    def json(self):
        return self._body


class _PagedClient:
    def __init__(self, pages):
        self.pages, self.urls = pages, []

    def get(self, url):
        self.urls.append(url)
        number = int(url.rsplit("page=", 1)[1])
        return _Page(self.pages[number], number, len(self.pages))


def test_every_page_of_a_hosts_rapid7_list_is_read():
    from app.collectors.rapid7_vulns import asset_verdicts

    client = _PagedClient([
        [{"id": "msft-cve-2026-1001", "status": "vulnerable"},
         {"id": "ssl-static-key-ciphers", "status": "vulnerable"}],
        [{"id": "microsoft-sql_server-cve-2026-96956", "status": "vulnerable"},
         {"id": "msft-cve-2026-1001", "status": "invulnerable"}],
        [{"id": "msft-cve-2026-1003", "status": "invulnerable"}],
    ])
    verdicts = asset_verdicts(client, 7)
    assert set(verdicts) == {"CVE-2026-1001", "CVE-2026-96956", "CVE-2026-1003"}
    assert verdicts["CVE-2026-1001"][0] == "vulnerable"    # still wins across pages
    assert len(client.urls) == 3 and client.urls[0].endswith("page=0")


# ------------------------------------------------------------ 4a. a product line

def ranges(*products, vendor="microsoft"):
    return [{"vendor": vendor, "product": p} for p in products]


def test_a_cve_spanning_one_line_reads_as_the_line():
    assert product_line("microsoft", "windows 10 1607",
                        ranges("windows 10 1607", "windows 10 1809", "windows server 2022")) \
        == "Microsoft Windows"
    assert product_line("Microsoft", "SQL Server 2019", ranges("sql server 2019", "sql server 2022")) \
        == "Microsoft SQL Server"
    assert product_line("microsoft", "windows server 2016",
                        ranges("windows server 2016", "windows server 2019")) == "Microsoft Windows Server"


def test_another_product_beside_the_line_does_not_end_it():
    # CVE-2026-96951: thirteen Windows releases and Outlook Web.
    assert product_line("microsoft", "windows 10 1607",
                        ranges("windows 10 1607", "windows 11 24h2", "windows server 2019", "outlook web")) \
        == "Microsoft Windows"
    assert product_line("microsoft", "office 2019", ranges("office 2019", "office 2016", "excel")) \
        == "Microsoft Office"
    # The other product alone beside the filing is still no line.
    assert product_line("microsoft", "windows 10 1607", ranges("windows 10 1607", "outlook web")) is None


def test_products_that_are_not_one_line_keep_the_filed_name():
    assert product_line("microsoft", "excel", ranges("excel", "office")) is None
    assert product_line("microsoft", "windows server 2016", ranges("windows server 2016")) is None
    assert product_line("microsoft", "windows server 2016", []) is None
    # Another vendor's ranges are not this filing's line: Red Hat's kernel packages.
    assert product_line("linux", "linux kernel", ranges("Kernel Core", "Bpftool", vendor="Red Hat")) is None


def test_the_row_its_group_and_a_search_read_the_line(session, monkeypatch):
    from app.routes.threats import _cve_product_names, _row

    session.add(Cve(cve_id="CVE-2026-69883", vendor="microsoft", product="windows 10 1607", origin="nvd",
                    affected_ranges=ranges("windows 10 1607", "windows server 2019")))
    session.add(KevEntry(cve_id="CVE-2026-69883", source="cisa", date_added=date(2026, 10, 14)))
    asset(session, "srv-1", "corporate", "Microsoft", "Windows Server 2019", "10.0.17763.1")
    session.commit()
    resolve_with(session, monkeypatch, {("srv-1", "CVE-2026-69883"): {"msft"}})
    f = finding(session, "CVE-2026-69883", "corporate")
    assert f.evidence["product_line"] == "Microsoft Windows"
    assert _row(f, session.get(Cve, "CVE-2026-69883"), True, [])["product"] == "Microsoft Windows"
    assert _cve_product_names(session)["CVE-2026-69883"] == "Microsoft Windows"


# ------------------------------------------------------------ 4b. a package's own name

def test_a_distribution_package_keeps_the_name_it_ships_under():
    assert display_name("Linux", "openssl") == "Linux OpenSSL"
    assert display_name("Ubuntu", "openssh") == "Ubuntu OpenSSH"
    assert display_name("Linux", "sssd-client") == "Linux sssd-client"
    assert display_name("Linux", "openssl-libs") == "Linux OpenSSL-libs"
    # Not a package: CPE names still read as titles.
    assert display_name("redhat", "keycloak") == "Red Hat Keycloak"
    assert display_name("linux", "linux kernel") == "Linux Kernel"


# ------------------------------------------------------------ 4c. one source package

def host(name, product, version, vendor="Linux"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True, credentialed_scan=True)


def test_one_source_packages_binaries_are_one_product():
    sssd = "2.9.4-6.el9_4.1"
    rows = [host(h, p, sssd) for h in ("h1", "h2", "h3", "h4", "h5")
            for p in ("libsss_idmap", "libsss_nss_idmap", "sssd-client")]
    rows += [host(h, p, sssd) for h in ("h1", "h2", "h3", "h4")
             for p in ("libsss_certmap", "sssd-common", "sssd-kcm")]
    rows += [host("t1", "Tomcat", "9.0.80", vendor="Apache")]
    assert _by_product(rows)["affected_hosts_by_product"] == "Linux sssd 5, Apache Tomcat 1"


def test_packages_on_different_builds_stay_apart():
    a = {"h1": {"2.9.4-6.el9_4.1"}, "h2": {"2.9.4-6.el9_4.1"}}
    assert _same_build(a, {"h1": {"2.9.4-6.el9_4.1"}, "h2": {"2.9.4-6.el9_4.1"}})
    assert not _same_build(a, {"h1": {"2.9.4-6.el9_4.1"}, "h2": {"4.19.4-105.el9"}})
    assert not _same_build(a, {"h1": {"2.9.4-6.el9_4.1"}, "h9": {"2.9.4-6.el9_4.1"}})  # one host in common
    assert not _same_build({"h1": {"1.0"}, "h2": {"1.0"}}, {"h1": {"1.0"}, "h2": {"1.0"}})  # no release
    rows = [host(h, "libfoo", "1.0") for h in ("h1", "h2")] + [host(h, "libbar", "1.0") for h in ("h1", "h2")]
    assert _by_product(rows)["affected_hosts_by_product"] == "Linux libbar 2, Linux libfoo 2"


def test_siblings_with_no_shared_word_read_as_the_shortest_name():
    xml = "2.9.13-6.el9_4"
    rows = [host(h, p, xml) for h in ("h1", "h2") for p in ("libxml2", "python3-libxml2")]
    rows += [host("t1", "Tomcat", "9.0.80", vendor="Apache")]
    assert _by_product(rows)["affected_hosts_by_product"] == "Linux libxml2 2, Apache Tomcat 1"


def test_the_kernel_is_never_merged_with_what_its_source_builds():
    # python3-perf ships from the kernel's source at the kernel's build, but a
    # kernel CVE is decided apart from it (_KERNEL_USERSPACE): CVE-2026-33814's
    # line read "python3-perf 4" with the kernel folded into it.
    k = "5.14.0-427.13.1.el9_4"
    rows = [host(h, p, k) for h in ("h1", "h2", "h3") for p in ("kernel", "kernel-core")]
    rows += [host(h, "python3-perf", k) for h in ("h1", "h2", "h3", "h4")]
    assert _by_product(rows)["affected_hosts_by_product"] == "Linux python3-perf 4, Linux Kernel 3"


def test_other_vendors_never_merge_on_a_shared_build():
    rows = [host(h, p, "14.29.30139-1", vendor="Microsoft") for h in ("h1", "h2")
            for p in ("Visual C++ 2019 x64", "Visual C++ 2019 x86")]
    assert _by_product(rows)["affected_hosts_by_product"].count("Microsoft") == 2
