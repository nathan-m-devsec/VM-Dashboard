"""Labels, the sweep's host cap, and the AI's floors.

- Findings Rapid7 alone decides were labelled from sources that describe
  something else: SQL Server CVEs under "GitHub Advisory", Blast-RADIUS under
  "Brocade SANnav". Rapid7's check title names the product it tested.
- CPE escapes stayed in 84 CVEs' names: "notepad\\+\\+", "proset\\/wireless".
- The sweep kept 200 host names per check; storing them all costs 1.0-1.5x the
  cache, so it keeps 1,000 and every message says so.
- The AI was told every count was a floor; now only the capped ones.
"""
from __future__ import annotations

import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.confidence import AssetIndex, AssetView, CoverageIndex, CveView, resolve, why_text
from app.core.matching import cpe_unescape, split_cpe
from app.core.scanner_reports import SWEEP_HOST_CAP, ScannerReports, rapid7_label
from app.db import Base

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------ Rapid7's names

@pytest.mark.parametrize("title,label", [
    ("Microsoft SQL Server: CVE-2026-88088: Microsoft SQL Server Elevation of Privilege",
     "Microsoft SQL Server"),
    ("Microsoft Windows Defender: CVE-2026-69414: Microsoft Defender Elevation of Privilege",
     "Microsoft Windows Defender"),
    ("Rocky Linux: CVE-2024-3596: krb5 (Multiple Advisories)", "krb5 (Rocky Linux)"),
    ("Red Hat: CVE-2026-34079: flatpak: Flatpak: Arbitrary file deletion", "flatpak (Red Hat)"),
    ("VMware VMware Tools: CVE-2022-22943: VMware Tools for Windows", "VMware Tools"),
    ("Microsoft CVE-2023-21568: Microsoft SQL Server Integration Services Remote Code "
     "Execution Vulnerability", "Microsoft SQL Server Integration Services"),
    ("MFSA2026-82 Firefox: Security Vulnerabilities fixed in Firefox 155", "Firefox"),
    ("MFSA2026-82 Firefox: Security Vulnerabilities fixed in Firefox 155 (CVE-2026-84135)", "Firefox"),
    ("Java CPU October 2021 Oracle Java SE vulnerability (CVE-2021-35559)", "Oracle Java SE"),
    ("Java CPU January 2016 Java SE, Java SE Embedded, JRockit Security Vulnerabilities "
     "(CVE-2016-0402)", "Oracle Java SE"),
    ("Oracle Security Alert: Java vulnerability (CVE-2026-70907)", "Oracle Java SE"),
    ("Apple Safari security update for CVE-2026-20652", "Apple Safari"),
    ("TLS/SSL Server is enabling the BEAST attack", "TLS/SSL server settings"),
    ("Azul Zulu: CVE-2026-60165: Vulnerability with Enterprise Components", "Azul Zulu"),
])
def test_rapid7_titles_name_the_product(title, label):
    assert rapid7_label(title) == label


CVE = CveView(cve_id="CVE-2024-3596", vendor="broadcom", product="brocade sannav",
              fixed_versions=[], affected_ranges=[], cvss_score=9.0)


def host(name):
    return AssetView(hostname=name, site="UK", plane="product", vendor="Linux",
                     product="Linux", version=None, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release="Rocky Linux 9.6")


def test_a_rapid7_decided_finding_carries_rapid7s_product():
    reports = ScannerReports({("rk-01", CVE.cve_id): {"rocky_linux"}}, NOW,
                             titles={CVE.cve_id: [("rocky_linux",
                                                   "Rocky Linux: CVE-2024-3596: krb5 (Multiple Advisories)")]})
    state, ev = resolve(CVE, AssetIndex([host("rk-01")]), CoverageIndex([]), reports=reports)
    assert ev["rapid7_product"] == "krb5 (Rocky Linux)"
    assert "does not list krb5 (Rocky Linux)" in why_text(state, CVE, ev)


def test_rows_and_the_queue_show_the_rapid7_label():
    from app.jobs.score import _label
    from app.models import Cve, Finding
    from app.routes.threats import _row

    finding = Finding(cve_id=CVE.cve_id, plane="product", confidence="vulnerable", asset_count=1,
                      first_seen=NOW, evidence={"inventory_lists_product": "no",
                                                "rapid7_product": "krb5 (Rocky Linux)"})
    cve = Cve(cve_id=CVE.cve_id, vendor="broadcom", product="brocade sannav",
              description="RADIUS Protocol under RFC 2865 is susceptible to forgery attacks.")
    assert _row(finding, cve, False, [])["product"] == "krb5 (Rocky Linux) (per Rapid7)"
    assert _label(cve, finding).startswith("krb5 (Rocky Linux) (per Rapid7)")
    # A finding the inventory decided keeps its filed name.
    finding.evidence = {"rapid7_product": "x"}
    assert "Brocade" in _row(finding, cve, False, [])["product"]


# ------------------------------------------------------------ CPE escapes

def test_cpe_escapes_are_removed_and_escaped_colons_respected():
    assert split_cpe(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.8.9:*:*:*:*:*:*:*") \
        == ("notepad-plus-plus", "notepad++", "8.8.9")
    assert split_cpe(r"cpe:2.3:a:intel:proset\/wireless_wifi:*:*:*:*:*:*:*:*")[1] == "proset/wireless wifi"
    assert split_cpe(r"cpe:2.3:a:x:a\:b:1.0:*:*:*:*:*:*:*") == ("x", "a:b", "1.0")
    assert cpe_unescape(r"notepad\+\+") == "notepad++"


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_stored_names_are_unescaped_once(session):
    from app.jobs.collect import unescape_stored_names
    from app.models import Cve

    session.add_all([
        Cve(cve_id="CVE-2025-15556", vendor="notepad-plus-plus", product="notepad\\+\\+",
            affected_ranges=[{"vendor": "notepad-plus-plus", "product": "notepad\\+\\+",
                              "end_excluding": "8.8.9"}]),
        Cve(cve_id="CVE-2026-1", vendor="microsoft", product="edge", affected_ranges=[]),
    ])
    session.flush()
    assert unescape_stored_names(session) == 1
    row = session.get(Cve, "CVE-2025-15556")
    assert row.product == "notepad++" and row.affected_ranges[0]["product"] == "notepad++"
    assert unescape_stored_names(session) == 0


# ------------------------------------------------------------ the cap

def test_the_board_and_the_sweep_agree_on_the_cap():
    sys.path.insert(0, str(ROOT / "vm"))
    try:
        import rapid7_console
    finally:
        sys.path.remove(str(ROOT / "vm"))
    assert rapid7_console._DEVICE_CAP == SWEEP_HOST_CAP == 1000


def test_nothing_still_says_two_hundred():
    stale = re.compile(r"(up to|at most|keeps|stores|names)\s+200\b|200 (hosts|names|devices) per")
    hits = [f"{p.relative_to(ROOT)}:{n}" for p in list((ROOT / "app").rglob("*.py"))
            + list((ROOT / "app").rglob("*.html")) + list((ROOT / "app").rglob("*.js"))
            for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
            if stale.search(line)]
    assert not hits, hits
