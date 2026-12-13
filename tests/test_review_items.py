"""The accuracy check's first review items.

1. The KEV banner showed a CVE on both planes as two rows that read as a
   duplicate (CVE-2026-96951: 122+ and 71+).
2. HTTP/2 Rapid Reset (CVE-2023-44487): 213 Tomcat hosts against Rapid7's 1 -
   because Rapid7 does not check Tomcat for it. The board was right by
   version; the comparison, the label and the stated fix were not.
3. CVE-2026-99999 (PwnEscape): 15 hosts counted on python3-perf alone, a
   userspace tool built from the kernel's source, not the kernel.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, recommended_action, resolve, why_text)
from app.core.scanner_reports import ScannerReports

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
ROOT = Path(__file__).resolve().parent.parent


def host(name, vendor, product, version, os_release="Ubuntu Linux 22.04", plane="product"):
    return AssetView(hostname=name, site="UK", plane=plane, vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


# ------------------------------------------------------------ 1. one row per CVE

def test_the_kev_banner_shows_one_row_per_cve():
    js = (ROOT / "app" / "static" / "look.js").read_text(encoding="utf-8")
    assert "function nxOneRowPerCve(rows)" in js
    # The same one-row-per-CVE list feeds the table and the CVE drawer.
    assert "const shown = nxOneRowPerCve(rows);" in js
    assert "nxTable(body, shown, NX_KEV_COLS" in js
    assert "r.split" in js          # the per-plane split under the total


# ------------------------------------------------------------ 2. Rapid Reset

RAPID_RESET = CveView(cve_id="CVE-2023-44487", vendor="apache", product="tomcat", fixed_versions=[],
                      cvss_score=7.5, affected_ranges=[
                          {"vendor": "apache", "product": "tomcat", "start_including": "8.5.0", "end_excluding": "8.5.94"},
                          {"vendor": "apache", "product": "tomcat", "start_including": "9.0.0", "end_excluding": "9.0.81"},
                          {"vendor": "microsoft", "product": ".net", "start_including": "6.0.0", "end_excluding": "6.0.23"}])


def test_rapid_reset_names_its_fixes_products_and_condition():
    estate = AssetIndex([host("tc-1", "Apache", "Tomcat", "9.0.43"), host("tc-2", "Apache", "Tomcat", "8.5.8"),
                         host("net-1", "Microsoft", ".NET", "6.0.10", os_release="Microsoft Windows 11")])
    state, ev = resolve(RAPID_RESET, estate, CoverageIndex([]))
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 3
    assert "8.5.94" in ev["fixed_versions"] and "9.0.81" in ev["fixed_versions"]   # not "not published"
    assert ev["affected_hosts_by_product"] == "Apache Tomcat 2, Microsoft .NET 1"
    assert "By product: Apache Tomcat 2" in why_text(state, RAPID_RESET, ev)
    assert "HTTP/2" in recommended_action(state, RAPID_RESET, ev)


def test_a_distribution_check_is_no_measure_of_an_application():
    from app.jobs.accuracy_check import _rapid7_checks_this_product

    ubuntu_only = ScannerReports({("u-1", "CVE-2023-44487"): {"ubuntu"}}, NOW)
    assert not _rapid7_checks_this_product(ubuntu_only, RAPID_RESET)          # Tomcat, Ubuntu's check
    with_tomcat = ScannerReports({("u-1", "CVE-2023-44487"): {"ubuntu"},
                                  ("tc-1", "CVE-2023-44487"): {"apache-tomcat"}}, NOW)
    assert _rapid7_checks_this_product(with_tomcat, RAPID_RESET)
    kernel = CveView(cve_id="CVE-2026-99999", vendor="Red Hat", product="Kernel", fixed_versions=[],
                     cvss_score=7.8, affected_ranges=[])
    rocky = ScannerReports({("r-1", "CVE-2026-99999"): {"rocky_linux"}}, NOW)
    assert _rapid7_checks_this_product(rocky, kernel)                         # a distro package, a distro check


# ------------------------------------------------------------ 3. the kernel, not its tools

KERNEL = CveView(cve_id="CVE-2026-99999", vendor="Red Hat", product="Kernel", cvss_score=7.8,
                 fixed_versions=["5.14.0-687.58.1.el9_8"], affected_ranges=[
                     {"vendor": "Red Hat", "product": name, "platform": "el9",
                      "end_excluding": "5.14.0-687.58.1.el9_8"}
                     for name in ("Kernel", "Kernel Core", "Python3 Perf", "Bpftool", "Kernel Tools")])


@pytest.mark.parametrize("product,expected", [
    ("kernel-core", True),            # the kernel itself, below the fix
    ("Kernel", True),
    ("python3-perf", None),           # built from the kernel's source; not the kernel
    ("bpftool", None),
    ("kernel-tools", None),
])
def test_a_kernel_cve_is_decided_by_the_kernel(product, expected):
    rhel = host("rh-1", "Linux", product, "5.14.0-687.51.1.el9_8", os_release="Red Hat Enterprise Linux 9.8")
    assert _asset_verdict(rhel, KERNEL) is expected


def test_perf_still_decides_a_perf_cve():
    perf = CveView(cve_id="CVE-2026-1", vendor="Red Hat", product="Python3 Perf", cvss_score=5.0,
                   fixed_versions=[], affected_ranges=[{"vendor": "Red Hat", "product": "Python3 Perf",
                                                        "platform": "el9", "end_excluding": "5.14.0-687.58.1.el9_8"}])
    rhel = host("rh-1", "Linux", "python3-perf", "5.14.0-687.51.1.el9_8", os_release="Red Hat Enterprise Linux 9.8")
    assert _asset_verdict(rhel, perf) is True
