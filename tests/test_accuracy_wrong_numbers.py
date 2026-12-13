"""The board accuracy audit's wrong-number findings, one test
per cause.

1. Counting: a machine listed twice read "at least".
2. Ranges: an edition year ruled out the edition's own builds; Log4Shell's
   exact 2.0 entries were ignored; Amazon Linux's two kernel lines.
3. Platforms: Office for Mac and Edge for Android held Windows hosts.
4. Products: Chromium siblings for an Edge-only flaw; Chrome's own deb read
   as Ubuntu's; python3 matched python3-brotli; Python and LibreOffice
   installers matched nothing; Oracle's openjdk/java_se names.
5. Text: the filed product named for another product's hosts, its fixes
   shown, and "present" for an operating system entry.
6. Self-healing: re-reading records Rapid7 contradicts, and a product's
   history once it starts matching.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.nvd import EstateIndex, NvdCollector, NvdProductHistory, java_se_entry
from app.core.confidence import (AssetIndex, AssetView, Confidence, CveView, _action_for_state,
                                 _asset_verdict, _fixes_applied, _judge, _matched_product,
                                 _own_stream, _why_state, is_distro_build, python_interpreter)
from app.core.matching import display_name, products_match, python_msi_version, vendor_key
from app.db import Base
from tests.test_sibling_products import configurations, cpe_match

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def host(product, version, vendor="Microsoft", os_release="Microsoft Windows 11 Enterprise",
         name="h1"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


# ------------------------------------------------------------ 1. counting machines

class Cache:
    def __init__(self, vulns):
        self.vulns = vulns

    def load(self, key):
        if key == "oor":
            return NOW, []
        return NOW, {"vulns": self.vulns} if key == "rapid7_fresh_eu" else None


class Scope:
    OUT_OF_REGION_KEY = "oor"


def test_a_machine_listed_twice_is_one_machine_and_no_floor():
    from app.core.brief_facts import _sweep_findings

    found, _ = _sweep_findings(Cache([
        {"vid": "v1", "device_count": 2, "devices": [{"host": "ACME1.acme.test"}, {"host": "acme1"}]},
        {"vid": "v2", "device_count": 5, "devices": [{"host": "a"}, {"host": "b"}]},
    ]), Scope)
    assert (found["v1"]["floor"], len(found["v1"]["hosts"])) == (1, 1)   # complete, not "at least"
    assert (found["v2"]["floor"], len(found["v2"]["hosts"])) == (5, 2)   # 3 the sweep did not list


# ------------------------------------------------------------ 2. ranges

SQL_2019_1068 = CveView(
    cve_id="CVE-2019-1068", vendor="microsoft", product="sql server", fixed_versions=[], cvss_score=8.8,
    affected_ranges=[
        {"vendor": "microsoft", "product": "sql server", "version": "2014"},
        {"vendor": "microsoft", "product": "sql server 2016", "start_including": "13.0.5026.0",
         "end_excluding": "13.0.5101.9"},
        {"vendor": "microsoft", "product": "sql server 2017", "start_including": "14.0.1000.169",
         "end_excluding": "14.0.2014.14"}])


@pytest.mark.parametrize("version,affected", [("14.0.1000.169", True), ("14.0.2014.14", False)])
def test_an_edition_named_by_product_is_decided_by_its_builds(version, affected):
    assert _asset_verdict(host("SQL Server 2017", version), SQL_2019_1068) is affected


LOG4SHELL = CveView(
    cve_id="CVE-2021-44228", vendor="apache", product="log4j", fixed_versions=["2.12.2", "2.15.0"],
    cvss_score=10.0, affected_ranges=[
        {"vendor": "apache", "product": "log4j", "start_including": "2.0.1", "end_excluding": "2.12.2"},
        {"vendor": "apache", "product": "log4j", "start_including": "2.13.0", "end_excluding": "2.15.0"},
        {"vendor": "apache", "product": "log4j", "version": "2.0"},
        {"vendor": "apache", "product": "log4j", "version": "*"}])


@pytest.mark.parametrize("version,affected", [("2.0-beta9", True), ("2.14.1", True), ("2.17.1", False)])
def test_exact_releases_beside_bounded_ranges_count(version, affected):
    assert _asset_verdict(host("Log4j", version, vendor="Apache"), LOG4SHELL) is affected


WIRESHARK_13499 = CveView(
    cve_id="CVE-2025-13499", vendor="wireshark", product="wireshark", fixed_versions=["4.4.11"],
    cvss_score=7.5, affected_ranges=[
        {"vendor": "wireshark", "product": "wireshark", "start_including": "4.4.0", "end_excluding": "4.4.11"},
        {"vendor": "wireshark", "product": "wireshark", "version": "4.6.0",
         "base_version": "4.6.0", "update_level": 0}])


@pytest.mark.parametrize("version,affected", [("4.4.5", True), ("4.6.0", True), ("4.6.6", False)])
def test_an_exact_release_only_adds_an_affected_build(version, affected):
    assert _asset_verdict(host("Wireshark", version, vendor="Wireshark Foundation"), WIRESHARK_13499) is affected


BEAST = CveView(
    cve_id="CVE-2011-3389", vendor="google", product="chrome", fixed_versions=[], cvss_score=4.3,
    affected_ranges=[{"vendor": "google", "product": "chrome", "version": None},
                     {"vendor": "mozilla", "product": "firefox", "version": None}])


def test_every_version_of_any_vendor_decides_nothing():
    assert _asset_verdict(host("Chrome", "141.0.7390.123", vendor="Google"), BEAST) is None


def test_every_version_beside_a_range_cannot_clear_the_product():
    cve = CveView(cve_id="CVE-X", vendor="zoom", product="zoom", fixed_versions=[], cvss_score=6.5,
                  affected_ranges=[{"vendor": "zoom", "product": "zoom", "version": "*"},
                                   {"vendor": "zoom", "product": "zoom", "version": "5.1.0"}])
    assert _asset_verdict(host("Zoom", "6.4.1", vendor="Zoom"), cve) is None
    assert _asset_verdict(host("Zoom", "5.1.0", vendor="Zoom"), cve) is True


@pytest.mark.parametrize("mobile", ["firefox focus", "firefox for ios", "firefox for android", "edge ios"])
def test_a_phone_edition_is_not_the_desktop_browser(mobile):
    assert not products_match("Firefox", mobile) and not products_match("Edge", mobile)


def test_an_esr_is_still_firefox():
    assert products_match("Firefox", "firefox esr")


def test_amazon_linux_kernels_meet_their_own_line():
    fixes = ["6.1.170-195.000.amzn2023", "6.12.40-63.114.amzn2023", "4.14.300-1.amzn2"]
    assert _own_stream("6.1.163-186.299.amzn2023", fixes) == ["6.1.170-195.000.amzn2023"]
    assert _own_stream("6.12.30-1.amzn2023", fixes) == ["6.12.40-63.114.amzn2023"]
    # One line in the stream: unchanged.
    assert _own_stream("4.14.290-1.amzn2", fixes) == ["4.14.300-1.amzn2"]


# ------------------------------------------------------------ 3. platforms

OFFICE_MAC = CveView(cve_id="CVE-2021-36941", vendor="microsoft", product="office 2019", fixed_versions=[],
                     cvss_score=5.5, affected_ranges=[
                         {"vendor": "microsoft", "product": "office 2019", "target_sw": "macos"}])


def test_an_advisory_only_for_another_os_clears_the_host():
    assert _asset_verdict(host("Microsoft Office Professional Plus 2019", "16.0.10417.20228"),
                          OFFICE_MAC) is False


def test_a_host_on_that_os_or_of_unknown_os_takes_the_normal_path():
    mac = host("Microsoft Office 2019", "16.17", os_release="Apple Mac OS X 10.15")
    unknown = host("Microsoft Office 2019", "16.0.10417.20228", os_release=None)
    assert _asset_verdict(mac, OFFICE_MAC) is not False
    assert _asset_verdict(unknown, OFFICE_MAC) is not False


def test_one_range_without_a_platform_keeps_the_advisory_on_windows():
    cve = CveView(cve_id="CVE-1", vendor="microsoft", product="office 2019", fixed_versions=[],
                  cvss_score=5.5, affected_ranges=[
                      {"vendor": "microsoft", "product": "office 2019", "target_sw": "macos"},
                      {"vendor": "microsoft", "product": "office 2019"}])
    assert _asset_verdict(host("Microsoft Office 2019", "16.0.10417.20228"), cve) is not False


# ------------------------------------------------------------ 4. products

def test_an_edge_only_flaw_does_not_reach_chrome():
    chrome = host("Google Chrome", "141.0.7390.55", vendor="Google", name="c1")
    edge = host("Microsoft Edge", "141.0.3537.57", name="e1")
    index = AssetIndex([chrome, edge])
    assert index.by_product("microsoft", "edge") == [edge]
    assert set(index.by_product("google", "chrome")) == {chrome, edge}   # the engine reaches the family


@pytest.mark.parametrize("product,version,distro", [
    ("google-chrome-stable", "156.0.8078.47-1", False),             # Google's own repository
    ("chromium-browser", "1:85.0.4183.83-0ubuntu0.20.04.2", True),  # Ubuntu's build
    ("openssl", "3.0.2-0ubuntu1.10", True),
])
def test_a_browsers_own_deb_is_not_a_distribution_build(product, version, distro):
    asset = host(product, version, vendor="Ubuntu", os_release="Ubuntu Linux 22.04")
    assert is_distro_build(asset) is distro


def test_a_package_named_for_another_plus_suffix_is_another_package():
    python3 = host("python3", "3.12.3-0ubuntu2", vendor="Ubuntu", os_release="Ubuntu Linux 24.04", name="u1")
    kernel = host("kernel-core", "5.14.0-503.el9", vendor="Red Hat", os_release="Red Hat Enterprise Linux 9.5",
                  name="r1")
    index = AssetIndex([python3, kernel])
    assert index.by_product("Ubuntu", "python3-brotli") == []
    assert index.by_product("Red Hat", "kernel") == [kernel]


def test_pythons_windows_interpreter_row_is_cpython():
    row = host("Python 3.14.3 Core Interpreter (64-bit)", "3.14.3150.0", vendor="Python Software Foundation")
    assert python_msi_version(row.vendor, row.product) == "3.14.3"
    mapped = python_interpreter(row)
    assert (mapped.vendor, mapped.product, mapped.version) == ("Python", "Python", "3.14.3")
    other = host("Python 3.14.3 Standard Library (64-bit)", "3.14.3150.0", vendor="Python Software Foundation")
    assert python_interpreter(other) is other
    assert "python" in EstateIndex.from_pairs([(row.vendor, row.product)]).vendors


def test_python_is_judged_by_its_real_version():
    cve = CveView(cve_id="CVE-2026-0864", vendor="python", product="python", fixed_versions=["3.14.7"],
                  cvss_score=7.5, affected_ranges=[
                      {"vendor": "python", "product": "python", "start_including": "3.14.0",
                       "end_excluding": "3.14.7"}])
    rows = AssetIndex([host("Python 3.14.3 Core Interpreter (64-bit)", "3.14.3150.0",
                            vendor="Python Software Foundation")])
    matched = rows.for_cve(cve)
    assert [a.version for a in matched] == ["3.14.3"] and _asset_verdict(matched[0], cve) is True


def test_libreoffice_installers_vendor_is_libreoffice():
    assert vendor_key("The Document Foundation") == "libreoffice"
    estate = EstateIndex.from_pairs([("The Document Foundation", "LibreOffice")])
    assert estate.match("libreoffice", "libreoffice") == "product"


@pytest.mark.parametrize("base,update,expected", [
    ("8u321", None, ("1.8.0.321", "1.8.0", 321, True)),      # java_se, 2022
    ("8", 301, ("1.8.0.301", "1.8.0", 301, True)),           # openjdk:8:update301, 2021
    ("7u331", None, ("1.7.0.331", "1.7.0", 331, True)),
    ("1.8.0", None, ("1.8.0", "1.8.0", None, False)),
    ("11.0.14", None, ("11.0.14", "11.0.14", None, False)),  # already the inventory's spelling
    ("18", None, ("18", "18", None, False)),
])
def test_oracles_older_java_names_on_the_jre_scheme(base, update, expected):
    assert java_se_entry(base, update) == expected


def test_java_se_and_openjdk_cpes_reach_the_jre():
    estate = EstateIndex.from_pairs([("Oracle", "JRE")])
    _v, product, ranges, _fixed, relevance = NvdCollector(estate=estate)._affected(configurations(
        cpe_match("cpe:2.3:a:oracle:graalvm:21.3.1:*:*:*:enterprise:*:*:*"),
        cpe_match("cpe:2.3:a:oracle:java_se:8u321:*:*:*:*:*:*:*"),
        cpe_match("cpe:2.3:a:oracle:openjdk:8:update301:*:*:*:*:*:*"),
        cpe_match("cpe:2.3:a:oracle:java_se:17.0.2:*:*:*:*:*:*:*")))
    assert (product, relevance) == ("jre", "product")
    assert {r["version"] for r in ranges if r["product"] == "jre"} == {"1.8.0.321", "1.8.0.301", "17.0.2"}
    assert all(r["update_qualified"] for r in ranges if r["version"].startswith("1.8.0"))


# ------------------------------------------------------------ 5. text

def test_the_why_text_names_the_product_the_hosts_run():
    cve = CveView(cve_id="CVE-2024-6387", vendor="apple", product="macos", fixed_versions=["14.0"],
                  cvss_score=8.1, affected_ranges=[])
    ssh = [host("OpenSSH", "8.7p1", vendor="OpenBSD", name=f"r{i}") for i in range(4)]
    extra = matched = _matched_product(ssh[:1], ssh, cve)
    name = display_name("OpenBSD", "OpenSSH") or "OpenSSH"
    assert matched == {"affected_product": name, "affected_product_hosts": 4}
    text = _why_state(Confidence.VULNERABLE, cve, {"version_resolved_below_fixed": 1,
                                                   "product_family_matches": 68, **extra})
    assert f"1 of 4 {name} hosts" in text and "macOS" not in text
    # The filed product itself among the affected: unchanged.
    assert _matched_product([host("macOS", "13.0", vendor="Apple")], ssh, cve) == {}


def test_the_why_text_names_the_product_every_affected_host_runs():
    """CVE-2026-98432 (Linux kernel TCP) filed under an Amazon
    "Bpftool6.12" build read "26 Amazon Bpftool6.12 hosts" because its hosts
    run two package names. The one all of them run is the one to name."""
    cve = CveView(cve_id="CVE-2026-98432", vendor="amazon", product="bpftool6.12",
                  fixed_versions=["6.12.1"], cvss_score=None, affected_ranges=[])
    kernel = [host("kernel", "6.12.0", vendor="Linux", name=f"k{i}") for i in range(3)]
    perf = [host("python3-perf", "6.12.0", vendor="Linux", name="k0")]
    name = display_name("Linux", "kernel") or "kernel"
    assert _matched_product(kernel + perf, kernel + perf, cve) == {
        "affected_product": name, "affected_product_hosts": 3}
    # A product only some affected hosts run is never the headline.
    other = [host("python3-perf", "6.12.0", vendor="Linux", name="p9")]
    assert _matched_product(kernel + other, kernel + other, cve) == {}


def test_a_product_of_the_same_name_from_another_vendor_is_still_named():
    """The same flaw filed under Amazon's "Kernel6.12" advisory. Its "Kernel" matched the hosts' by product alone,
    so nothing was renamed and Red Hat kernels read as Amazon Kernel6.12 ones."""
    cve = CveView(cve_id="CVE-2026-98432", vendor="Amazon", product="Kernel6.12",
                  fixed_versions=["6.12.1"], cvss_score=9.8, affected_ranges=[])
    kernel = [host("Kernel", "6.12.0", vendor="Linux", name=f"k{i}") for i in range(3)]
    assert _matched_product(kernel, kernel, cve) == {
        "affected_product": display_name("Linux", "Kernel"), "affected_product_hosts": 3}
    # The filed vendor's own build is the filed product: nothing to rename.
    amazon = [host("Kernel6.12", "6.12.0", vendor="Amazon", name="a1")]
    assert _matched_product(kernel + amazon, kernel + amazon, cve) == {}
    # Never to another product the same hosts also run.
    perf = [host("python3-perf", "6.12.0", vendor="Linux", name=f"k{i}") for i in range(3)]
    assert _matched_product(kernel + perf, kernel + perf, cve)["affected_product"] == \
        display_name("Linux", "Kernel")


def test_a_rename_never_drops_hosts_from_the_count():
    """"17 of 35 Red Hat OpenSSL hosts" must not become "17 of 17": the other
    18 run OpenSSL under other names, and the renamed one would leave them out."""
    cve = CveView(cve_id="CVE-2024-5535", vendor="Red Hat", product="OpenSSL",
                  fixed_versions=["3.0.7"], cvss_score=9.1, affected_ranges=[])
    hit = [host("OpenSSL", "3.0.1", vendor="OpenSSL Project", name=f"o{i}") for i in range(2)]
    patched = [host("openssl", "3.0.9", vendor="Ubuntu", name=f"u{i}") for i in range(3)]
    assert _matched_product(hit, hit + patched, cve) == {}
    assert _matched_product(hit, hit, cve)["affected_product_hosts"] == 2


def test_an_upstream_vendors_filing_keeps_its_own_name():
    """Mozilla's Firefox is not a distribution's build: "Mozilla Firefox" stays."""
    cve = CveView(cve_id="CVE-2026-1", vendor="Mozilla", product="Firefox",
                  fixed_versions=["150.0"], cvss_score=8.8, affected_ranges=[])
    fx = [host("firefox", "140.0", vendor="Linux", name=f"f{i}") for i in range(3)]
    assert _matched_product(fx, fx, cve) == {}


def test_the_filed_products_fix_is_not_shown_for_another_product():
    cve = CveView(cve_id="CVE-2022-21496", vendor="oracle", product="graalvm", fixed_versions=["21.3.1"],
                  cvss_score=5.3, affected_ranges=[
                      {"vendor": "oracle", "product": "jre", "version": "1.8.0.321", "update_qualified": True},
                      {"vendor": "oracle", "product": "jre", "version": "11.0.14"}])
    fixed, _source = _fixes_applied([host("JRE", "1.8.0.65", vendor="Oracle")], cve)
    assert "after 1.8.0.321" in fixed and "21.3.1" not in fixed and "11.0.14" not in fixed


def test_an_operating_system_entry_alone_is_not_the_product_present():
    cve = CveView(cve_id="CVE-2025-31277", vendor="apple", product="safari", fixed_versions=[],
                  cvss_score=8.8, affected_ranges=[])
    rhel = [host("Enterprise Linux", "9.6", vendor="Red Hat", os_release="Red Hat Enterprise Linux 9.6",
                 name=f"r{i}") for i in range(3)]
    state, ev = _judge(cve, rhel, [], rhel, None)
    assert state is Confidence.PRESENT_VERSION_UNKNOWN and "9.6" in ev["os_entry_only"]
    assert "lists no" in _why_state(state, cve, ev)
    assert _action_for_state(state, cve, ev).startswith("Nothing to patch")


# ------------------------------------------------------------ 6. self-healing records

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_records_rapid7_contradicts_are_re_read(session):
    from app.jobs.collect import _records_rapid7_contradicts
    from app.models import Cve, Finding

    rapid7_only = {"decided_by": "rapid7", "inventory_lists_product": "no"}
    for cve_id, origin, evidence in (("CVE-2021-35550", "nvd", rapid7_only),
                                     ("CVE-2026-2", "msrc", rapid7_only),
                                     ("CVE-2026-3", "nvd", {"decided_by": "rapid7",
                                                            "inventory_lists_product": "yes"}),
                                     ("CVE-2026-4", "nvd", {})):
        session.add(Cve(cve_id=cve_id, origin=origin))
        session.add(Finding(cve_id=cve_id, plane="corporate", confidence="vulnerable", asset_count=1,
                            evidence=evidence))
    session.flush()
    assert _records_rapid7_contradicts(session) == ["CVE-2021-35550"]


def test_a_products_history_is_asked_for_once(session):
    from app.jobs.collect import _histories_due
    from app.models import Cve

    estate = EstateIndex.from_pairs([("Python Software Foundation", "Python 3.14.3 Core Interpreter (64-bit)")])
    assert _histories_due(session, estate) == ["cpe:2.3:a:python:python"]
    assert _histories_due(session, EstateIndex.from_pairs([("Oracle", "JRE")])) == []
    session.add(Cve(cve_id="CVE-2026-0864", vendor="python", product="python", origin="nvd"))
    session.flush()
    assert _histories_due(session, estate) == []


def test_the_history_pull_pages_through_each_product(monkeypatch):
    estate = EstateIndex.from_pairs([("Python Software Foundation", "Python 3.14.3 Core Interpreter (64-bit)")])
    collector = NvdProductHistory(estate=estate, match_strings=["cpe:2.3:a:python:python"])
    monkeypatch.setattr(collector, "_pace", lambda: None)
    calls = []

    def record(n):
        return {"cve": {"id": f"CVE-2026-{n}", "configurations": configurations(
            cpe_match("cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", "3.14.0", "3.14.7"))}}

    def get(url, params=None, headers=None, **_):
        calls.append(params["startIndex"])
        pages = {0: [record(1), record(2)], 2: [record(3)]}
        return {"totalResults": 3, "vulnerabilities": pages[params["startIndex"]]}
    monkeypatch.setattr(collector, "get", get)
    items = collector.fetch()
    assert calls == [0, 2] and [i.cve_id for i in items] == ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]
