"""Known answers, end to end.

Every wrong number an accuracy audit has found, rebuilt as one small estate and run
through the real resolve job and the accuracy check. The unit tests pin each
rule; this pins what the BOARD says when the rules meet real-shaped data, so a
change anywhere in matching, versions, filing or the resolver that brings one
of these back fails here first.

PHP gets the most cases on purpose: wrong reporting there was the one the
user called awful. Each host is a shape the estate holds today.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core import scanner_reports
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.models import Asset, Cve, Finding, JobRun, KevEntry

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
SURY74 = "1:7.4.33-5+ubuntu22.04.1+deb.sury.org+1"

PHP_RANGES = [  # PHP2Shell as NVD and Ubuntu publish it
    {"vendor": "php", "product": "php", "start_including": "7.3.0", "end_excluding": "8.2.35"},
    {"vendor": "php", "product": "php", "start_including": "8.3.0", "end_excluding": "8.3.36"},
    {"vendor": "php", "product": "php", "start_including": "8.4.0", "end_excluding": "8.4.27"},
    {"vendor": "php", "product": "php", "start_including": "8.5.0", "end_excluding": "8.5.12"},
    {"vendor": "Ubuntu", "product": "php8.3-cli", "platform": "ubuntu:24.04",
     "end_excluding": "8.3.6-0ubuntu0.24.04.13"},
    {"vendor": "Ubuntu", "product": "libapache2-mod-php7.4", "platform": "ubuntu:22.04",
     "end_excluding": "8.1.2-1ubuntu2.28"},
]
NEWER_ONLY = [  # a PHP CVE upstream assessed for 8.2 and up only
    {"vendor": "php", "product": "php", "start_including": "8.2.0", "end_excluding": "8.2.34"},
    {"vendor": "php", "product": "php", "start_including": "8.3.0", "end_excluding": "8.3.35"},
]

CVES = {
    "CVE-2026-109618": ("php", "php", ["8.2.35", "8.3.36", "8.4.27", "8.5.12"], PHP_RANGES),
    "CVE-2025-1218": ("php", "php", ["8.2.34", "8.3.35"], NEWER_ONLY),
    # PrintDemon: "every version" of Windows 10 - the rows it reached were Notepad.
    "CVE-2020-1048": ("microsoft", "windows 10", [], [{"vendor": "microsoft", "product": "windows 10"}]),
    "CVE-2025-31650": ("apache", "tomcat", ["9.0.104"], [
        {"vendor": "apache", "product": "tomcat", "start_including": "9.0.76", "end_excluding": "9.0.104"}]),
    "CVE-2024-21413": ("microsoft", "office 2016", [], [{"vendor": "microsoft", "product": "office 2016"}]),
    "CVE-2024-50302": ("google", "android", [], [{"vendor": "google", "product": "android"}]),
    "CVE-2026-69414": ("microsoft", "malware protection engine", ["1.1.26080.3"], [
        {"vendor": "microsoft", "product": "malware protection engine", "end_excluding": "1.1.26080.3"}]),
}

#        host           plane        os                    vendor       product                    version
ESTATE = [
    ("lap-ubuntu",   "corporate", "Ubuntu Linux 24.04",  "Ubuntu",    "php8.3-cli",              "8.3.6-0ubuntu0.24.04.12"),
    ("lap-patched",  "corporate", "Ubuntu Linux 24.04",  "Ubuntu",    "php8.3-cli",              "8.3.6-0ubuntu0.24.04.13"),
    ("lap-sury82",   "corporate", "Ubuntu Linux 24.04",  "Ubuntu",    "php8.2",                  "8.2.25-1+ubuntu22.04.1+deb.sury.org+1"),
    ("mac-php",      "corporate", "Mac OS X 15",         "PHP",       "PHP",                     "8.5.5"),
    ("srv-sury74",   "product",   "Ubuntu Linux 22.04",  "Ubuntu",    "libapache2-mod-php7.4",   SURY74),
    ("srv-sury74",   "product",   "Ubuntu Linux 22.04",  "Ubuntu",    "php7.4",                  SURY74),
    ("srv-sury74",   "product",   "Ubuntu Linux 22.04",  "Ubuntu",    "php-composer-pcre",       "3.1.1-1"),
    ("win-01",       "corporate", "Microsoft Windows 11", "Microsoft", "Windows Notepad",        "11.2508.28.0"),
    ("win-01",       "corporate", "Microsoft Windows 11", "Microsoft", "Microsoft Edge",         "141.0.3537.71"),
    ("dev-01",       "corporate", "Microsoft Windows 11", "Google",    "Android Studio",         "2024.1.1"),
    ("tc-old",       "product",   "Ubuntu Linux 22.04",  "Apache",    "Tomcat",                  "9.0.43"),
    ("tc-new",       "product",   "Ubuntu Linux 22.04",  "Apache",    "Tomcat",                  "9.0.80"),
    ("off-2016",     "corporate", "Microsoft Windows 11", "Microsoft", "Microsoft Office Professional Plus 2016", "16.0.4266.1001"),
]


@pytest.fixture
def board(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'k.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    for cve_id, (vendor, product, fixed, ranges) in CVES.items():
        s.add(Cve(cve_id=cve_id, vendor=vendor, product=product, fixed_versions=fixed,
                  affected_ranges=ranges, origin="nvd", cvss_score=8.0))
        s.add(KevEntry(cve_id=cve_id, source="cisa", date_added=date(2026, 10, 1)))
    for host, plane, os_release, vendor, product, version in ESTATE:
        s.add(Asset(hostname=host, site="UK", plane=plane, vendor=vendor, product=product,
                    version=version, source_system="test", last_scanned_at=NOW,
                    agent_present=True, credentialed_scan=True, os_release=os_release))
    # The end-of-life dates the eol-check stores (endoflife.date's PHP cycles).
    s.add(JobRun(job="eol-check", trigger="test", status="ok", started_at=NOW - timedelta(hours=1),
                 finished_at=NOW - timedelta(hours=1),
                 summary={"runtime_cycles": {"php": {"7.4": "2022-11-28", "8.2": "2026-12-31",
                                                     "8.3": "2027-12-31", "8.5": "2029-12-31"}}}))
    s.commit()
    # Rapid7: ShieldBreak on win-01, whose inventory lists no Defender engine;
    # PHP2Shell on the sury 7.4 server (Rapid7 names its PHP checks "php-cve-...").
    reports = ScannerReports({("win-01", "CVE-2026-69414"): {"windows-defender"},
                              ("srv-sury74", "CVE-2026-109618"): {"php"}}, NOW)
    monkeypatch.setattr(scanner_reports, "load", lambda session: reports)
    from app.jobs import resolve
    resolve.run(s)
    yield s
    s.close()


def finding(s, cve_id, plane):
    return s.execute(select(Finding).where(Finding.cve_id == cve_id, Finding.plane == plane)).scalar_one_or_none()


# ------------------------------------------------------------ PHP

def test_php2shell_counts_every_affected_php_build_and_only_those(board):
    corp = finding(board, "CVE-2026-109618", "corporate")
    # Ubuntu's own build below Ubuntu's fix; sury's 8.2.25 below 8.2.35; PHP's
    # own 8.5.5 below 8.5.12. Not the laptop on Ubuntu's fixed build.
    assert (corp.confidence, corp.asset_count) == ("vulnerable", 3)
    prod = finding(board, "CVE-2026-109618", "product")
    # The sury 7.4 web server: NVD says 7.3.0 up; Ubuntu's fix is not its fix.
    assert prod is not None, "the product plane was never looked at (vendor 'PHP' matched no host)"
    assert (prod.confidence, prod.asset_count) == ("vulnerable", 1)
    assert prod.evidence.get("hosts_on_unsupported_release") == 1


def test_an_end_of_life_branch_upstream_never_assessed_is_never_cleared(board):
    prod = finding(board, "CVE-2025-1218", "product")
    assert prod.confidence == "present_version_unknown"          # not "confirmed absent"
    assert prod.evidence.get("hosts_on_unsupported_release") == 1
    assert finding(board, "CVE-2025-1218", "corporate").confidence == "vulnerable"   # sury 8.2.25


# ------------------------------------------------------------ the rest of the week

def test_an_os_cve_does_not_land_on_its_apps(board):
    f = finding(board, "CVE-2020-1048", "corporate")
    assert f is None or f.confidence != "vulnerable"            # Notepad is not Windows
    f = finding(board, "CVE-2024-50302", "corporate")
    assert f is None or f.confidence != "vulnerable"            # Android Studio is not Android


def test_a_range_that_starts_above_an_install_does_not_reach_it(board):
    f = finding(board, "CVE-2025-31650", "product")
    assert (f.confidence, f.asset_count) == ("vulnerable", 1)     # 9.0.80, not 9.0.43


def test_every_version_of_office_is_left_to_rapid7(board):
    f = finding(board, "CVE-2024-21413", "corporate")
    assert f.confidence != "vulnerable"


def test_rapid7_decides_what_the_inventory_cannot_see(board):
    f = finding(board, "CVE-2026-69414", "corporate")
    assert (f.confidence, f.asset_count, f.evidence.get("inventory_lists_product")) == ("vulnerable", 1, "no")


# ------------------------------------------------------------ the check that watches all this

def test_the_accuracy_check_walks_php_host_by_host(board):
    from app.jobs import accuracy_check

    out = accuracy_check.run(board)
    hosts = {h["host"]: h for h in out["php"]["hosts"]}
    # PHP itself only: not the php-composer library row.
    assert set(hosts) == {"lap-ubuntu", "lap-patched", "lap-sury82", "mac-php", "srv-sury74"}
    assert hosts["srv-sury74"]["end_of_life"] == ["PHP 7.4"]
    assert hosts["srv-sury74"]["verdicts"]["CVE-2026-109618"] == "affected"
    assert hosts["srv-sury74"]["verdicts"]["CVE-2025-1218"] == "unsupported release"
    assert hosts["lap-patched"]["verdicts"]["CVE-2026-109618"] == "not affected"
    assert "CVE-2026-109618" in hosts["srv-sury74"]["rapid7_reports"]
    assert out["php"]["contradictions"] == [] and out["attention"] in ("green", "amber")


def test_a_php_host_cleared_while_rapid7_reports_it_is_red(board, monkeypatch):
    from app.jobs import accuracy_check

    reports = ScannerReports({("lap-patched", "CVE-2026-109618"): {"php"}}, NOW)
    monkeypatch.setattr(scanner_reports, "load", lambda session: reports)
    out = accuracy_check.run(board)
    assert out["attention"] == "red"
    assert out["php"]["contradictions"] == [{"host": "lap-patched", "cve_id": "CVE-2026-109618",
                                             "board": "not affected", "rapid7": "reports it"}]


# ------------------------------------------------------------ PHP from a repository not seen yet

def test_remis_php_on_rhel_is_not_judged_by_red_hats_fix():
    from app.core.confidence import AssetView, CveView, _asset_verdict
    from app.core.eol import is_third_party_build, runtime_release

    remi = "8.2.25-1.el9.remi"
    assert is_third_party_build(remi) and runtime_release("php-cli", remi) == ("php", "8.2")
    cve = CveView(cve_id="CVE-2026-109618", vendor="php", product="php", cvss_score=9.2,
                  fixed_versions=["8.2.35"], affected_ranges=PHP_RANGES + [
                      {"vendor": "Red Hat", "product": "php-cli", "platform": "el9",
                       "end_excluding": "8.0.30-8.el9_8.1"}])
    host = AssetView(hostname="rh-01", site="UK", plane="product", vendor="Linux", product="php-cli",
                     version=remi, last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                     os_release="Red Hat Enterprise Linux 9.6")
    # Red Hat's el9 fix (8.0.30) would call 8.2.25 "patched"; PHP's own range says affected.
    assert _asset_verdict(host, cve) is True


# ------------------------------------------------------------ a narrower NVD than the vendor

def test_a_branch_below_every_range_is_unknown_not_clear():
    """NVD lists VMware Tools 12.5.x and 13.0.x for CVE-2025-41244; Broadcom's
    advisory covers 11.x and 12.x as well. 11.0.5 is undecided (Rapid7 settles
    it), never "not affected"; 12.5.4 is past the fix on a covered branch."""
    from app.core.confidence import AssetView, CveView, _asset_verdict

    cve = CveView(cve_id="CVE-2025-41244", vendor="vmware", product="vmware tools", cvss_score=7.8,
                  fixed_versions=["12.5.4", "13.0.5.0"], affected_ranges=[
                      {"vendor": "vmware", "product": "vmware tools", "start_including": "12.5.0", "end_excluding": "12.5.4"},
                      {"vendor": "vmware", "product": "vmware tools", "start_including": "13.0.0.0", "end_excluding": "13.0.5.0"}])

    def tools(version):
        return AssetView(hostname="vm-01", site="UK", plane="corporate", vendor="VMware", product="VMware Tools",
                         version=version, last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                         os_release="Microsoft Windows Server 2019")
    assert _asset_verdict(tools("12.5.2"), cve) is True
    assert _asset_verdict(tools("12.5.4"), cve) is False
    assert _asset_verdict(tools("11.0.5"), cve) is None
    assert _asset_verdict(tools("12.3.5"), cve) is None


def test_vulnerable_kev_cves_go_first_for_nvds_record(tmp_path):
    from app.collectors.nvd import NvdKevRecords
    from app.jobs.collect import _kev_records_to_refresh

    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for i in range(NvdKevRecords.BATCH + 30):
            cid = f"CVE-2026-{10000 + i}"
            s.add(Cve(cve_id=cid, origin="vulncheck"))
            s.add(KevEntry(cve_id=cid, source="vulncheck"))
            s.add(Finding(cve_id=cid, plane="corporate", asset_count=1,
                          confidence="vulnerable" if i >= NvdKevRecords.BATCH + 25 else "present_version_unknown"))
        s.flush()
        batch = _kev_records_to_refresh(s)
        hot = [f"CVE-2026-{10000 + i}" for i in range(NvdKevRecords.BATCH + 25, NvdKevRecords.BATCH + 30)]
        assert len(batch) == NvdKevRecords.BATCH and set(hot) <= set(batch)
