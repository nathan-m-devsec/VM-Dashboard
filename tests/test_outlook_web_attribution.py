"""CVE-2026-96951: a Windows Shell flaw filed under "Microsoft Outlook Web".

NVD's record lists cpe:2.3:a:microsoft:outlook_web:- first, ahead of thirteen
Windows SKUs that each carry their own fixed build. The inventory has no
Outlook on the web, but it does have "Outlook", the desktop client (16.x), and
the prefix rule in products_match took "outlook" to be "outlook web" at a 0.7
length ratio. So the collector filed the CVE under Outlook Web, the resolver
matched 35 Outlook hosts, NVD's versionless entry ("every version") made them
vulnerable, and the drawer said they were below 10.0.14393.9612 - MSRC's
Windows Server 2016 build, left on the row when NVD re-filed it.

Two fixes, one test group each: a hosted or mobile edition is not the
installed product, and a re-filed CVE does not keep another product's fix.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.collectors.nvd import EstateIndex, NvdCollector
from app.core.confidence import (AssetIndex, AssetView, CoverageIndex, CveView,
                                 _asset_verdict, evidence_for, resolve)
from app.core.matching import products_match
from app.models import Confidence
from tests.test_sibling_products import configurations, cpe_match

ESTATE = [
    ("Microsoft", "Outlook"),
    ("Microsoft", "Windows"),
    ("Microsoft", "Windows Server 2016 Datacenter Edition"),
    ("Microsoft", "Windows Server 2022"),
]


def advisory():
    """The CVE-2026-96951 record, cut down to the SKUs this file needs."""
    collector = NvdCollector(estate=EstateIndex.from_pairs(ESTATE))
    return collector._affected(configurations(
        cpe_match("cpe:2.3:a:microsoft:outlook_web:-:*:*:*:*:*:*:*"),
        cpe_match("cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*",
                  end_excluding="10.0.14393.9612"),
        cpe_match("cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:x64:*",
                  end_excluding="10.0.26200.9711"),
        cpe_match("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*",
                  end_excluding="10.0.14393.9612"),
        cpe_match("cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*",
                  end_excluding="10.0.20348.5761"),
    ))


def view():
    vendor, product, ranges, fixed, _rel = advisory()
    return CveView(cve_id="CVE-2026-96951", vendor=vendor, product=product,
                   fixed_versions=fixed, affected_ranges=ranges, cvss_score=8.8)


def asset(product, version, host="h1"):
    return AssetView(
        hostname=host, site="Internal - Demo Directory Clients", plane="corporate",
        vendor="Microsoft", product=product, version=version,
        last_scanned_at=datetime(2026, 10, 23), agent_present=True,
        credentialed_scan=True,
    )


# --------------------------------------------- a delivery is another product


@pytest.mark.parametrize("advisory_name, installed", [
    ("outlook web", "Outlook"),
    ("outlook online", "Outlook"),
    ("firefox mobile", "Firefox"),
    ("photoshop mobile", "Photoshop"),
])
def test_a_hosted_or_mobile_edition_is_not_the_installed_product(advisory_name, installed):
    assert products_match(advisory_name, installed) is False
    assert products_match(installed, advisory_name) is False


@pytest.mark.parametrize("advisory_name, installed", [
    ("outlook", "Outlook"),
    ("log4j", "Log4j Core"),
    ("tomcat", "Apache Tomcat"),
    ("enterprise linux server", "Enterprise Linux"),
    ("globalprotect", "GlobalProtect App"),
    ("windows 10 1607", "Windows"),
    ("windows server 2016", "Windows Server 2016 Datacenter Edition"),
])
def test_the_names_the_prefix_rule_exists_for_still_match(advisory_name, installed):
    assert products_match(advisory_name, installed) is True


# ------------------------------------------------- filed under Windows now


def test_the_cve_is_filed_under_windows_with_its_own_fix():
    vendor, product, ranges, fixed, relevance = advisory()
    assert (vendor, product, relevance) == ("microsoft", "windows 10 1607", "product")
    assert fixed == ["10.0.14393.9612"]
    assert "outlook web" not in {r["product"] for r in ranges}, (
        "no host runs Outlook on the web, so its entry must not be kept")


def test_outlook_hosts_are_not_matched_at_all():
    cve = view()
    outlook = asset("Outlook", "16.114", host="mac1")
    server = asset("Windows Server 2016 Datacenter Edition", "1607", host="srv1")
    matched = {a.hostname for a in AssetIndex([outlook, server]).for_cve(cve)}
    assert matched == {"srv1"}


def test_each_windows_sku_is_judged_by_its_own_build():
    """Were a build recorded, a SKU is held to its own fix, never the 1607
    one the CVE is filed under."""
    cve = view()
    fixed, _ranges = evidence_for(asset("Windows Server 2022", "10.0.20348.5000"), cve)
    assert fixed == ["10.0.20348.5761"]
    assert _asset_verdict(asset("Windows Server 2022", "10.0.20348.5000"), cve) is True
    assert _asset_verdict(asset("Windows Server 2022", "10.0.20348.5761"), cve) is False


def test_a_windows_channel_stays_undecided_rather_than_compared():
    """The inventory records "1607" and "25H2", not builds. Undecided, so
    Rapid7's own check settles the host (scanner_reports)."""
    cve = view()
    assert _asset_verdict(asset("Windows Server 2016 Datacenter Edition", "1607"), cve) is None
    state, evidence = resolve(
        cve, AssetIndex([asset("Outlook", "16.114", host="mac1"),
                         asset("Windows", "25H2", host="lap1")]),
        CoverageIndex([("Microsoft", "*", True, "Rapid7")]))
    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    assert evidence["product_family_matches"] == 1, "the Outlook host must not count"
