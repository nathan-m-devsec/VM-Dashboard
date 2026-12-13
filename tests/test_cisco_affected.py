"""Cisco's own list of affected releases decides.

CVE-2026-76462 stayed "version unknown" on 444 hosts running Secure Client
5.1.12.146, and the AI quoted "the build string was not captured", while the
CSAF file the collector already downloaded listed 5.1.12.146 among its 58
affected releases. Only the severity was read from it.

Pinned here: listed releases are affected; a newer unlisted one is not; one
older than every listed release stays undecided (Cisco lists only what it
supports); each CVE in a bundle keeps its own list; relationship product ids
resolve; and the why says whose list decided. Plus the wording for a version
that is known but has nothing to compare with, and the AI's module rule.
"""
from __future__ import annotations

from app.collectors.psirt_rss import FEEDS, RssCollector
from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 recommended_action, resolve, why_text)

PRODUCT = "Cisco Secure Client - AnyConnect VPN"


def csaf():
    def leaf(pid, version, series):
        return {"name": series, "branches": [
            {"name": version, "product": {"product_id": pid, "name": version}}]}
    return {
        "product_tree": {
            "branches": [{"name": "Cisco", "branches": [
                {"name": "Cisco Secure Client", "branches": [
                    leaf("P1", "4.9.00086", "4.9"), leaf("P2", "5.1.12.146", "5.1"),
                    leaf("P3", "5.1.13.117", "5.1")]},
                {"name": "Cisco Webex Meetings", "branches": [leaf("W1", "45.1", "45")]},
            ]}],
            "relationships": [{"full_product_name": {"product_id": "R1"},
                               "product_reference": "POSTURE",
                               "relates_to_product_reference": "P3"}],
        },
        "vulnerabilities": [
            {"cve": "CVE-2026-76462", "product_status": {"known_affected": ["P1", "P2", "R1"]}},
            {"cve": "CVE-2026-76463", "product_status": {"known_affected": ["P3", "W1"]}},
        ],
    }


def collector():
    return RssCollector(**next(f for f in FEEDS if f["name"] == "Cisco Security Advisories"))


def test_each_cve_gets_its_own_affected_releases_on_the_inventory_name():
    ranges = collector()._cisco_affected(csaf())
    first = ranges["CVE-2026-76462"]
    assert {r["product"] for r in first} == {PRODUCT}
    assert [r["version"] for r in first] == ["4.9.00086", "5.1.12.146", "5.1.13.117"]  # R1 resolved
    assert all(r["listed_from"] == "4.9.00086" for r in first)
    second = {(r["product"], r["version"]) for r in ranges["CVE-2026-76463"]}
    assert (PRODUCT, "5.1.13.117") in second
    assert ("Webex", "45.1") in second


def host(version, name="ACMEUK-LAP-DEMO-1"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor="Cisco", product=PRODUCT,
                     version=version, last_scanned_at=None, agent_present=True,
                     credentialed_scan=True, os_release="Microsoft Windows 11 25H2")


def cve():
    return CveView(cve_id="CVE-2026-76462", vendor="Cisco", product=PRODUCT, fixed_versions=[],
                   affected_ranges=collector()._cisco_affected(csaf())["CVE-2026-76462"])


def test_listed_is_affected_newer_is_not_older_is_unknown():
    for version, expected in (("5.1.12.146", Confidence.VULNERABLE),
                              ("5.1.20.1", Confidence.CONFIRMED_ABSENT),
                              ("4.8.03052", Confidence.PRESENT_VERSION_UNKNOWN)):
        assert resolve(cve(), AssetIndex([host(version)]), CoverageIndex([]))[0] is expected, version


def test_the_why_says_the_vendor_listed_it():
    state, ev = resolve(cve(), AssetIndex([host("5.1.12.146")]), CoverageIndex([]))
    assert ev["fix_source"] == "listed"
    why = why_text(state, cve(), ev)
    assert "an affected release (Cisco's advisory lists 5.1.12.146 as affected)" in why
    assert "fixed release (not published)" not in why
    assert "affected release (Cisco's advisory lists 5.1.12.146" in recommended_action(state, cve(), ev)


def test_an_nvd_list_is_named_as_nvds_not_the_vendors():
    java = CveView(cve_id="CVE-2026-1", vendor="oracle", product="jre", fixed_versions=[],
                   affected_ranges=[{"vendor": "oracle", "product": "jre", "version": "1.8.0.491"}])
    jre = AssetView(hostname="h", site="UK", plane="corporate", vendor="Oracle", product="JRE",
                    version="1.8.0.491", last_scanned_at=None, agent_present=True,
                    credentialed_scan=True, os_release="Microsoft Windows 11 25H2")
    state, ev = resolve(java, AssetIndex([jre]), CoverageIndex([]))
    assert state is Confidence.VULNERABLE
    assert "NVD lists 1.8.0.491 as affected" in why_text(state, java, ev)


def test_known_versions_with_nothing_to_compare_are_not_called_uncaptured():
    bare = CveView(cve_id="CVE-2026-76462", vendor="Cisco", product=PRODUCT, fixed_versions=[],
                   affected_ranges=[])
    state, ev = resolve(bare, AssetIndex([host("5.1.12.146")]), CoverageIndex([]))
    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    why = why_text(state, bare, ev)
    assert "their versions are known" in why and "not captured" not in why
    assert "vendor's advisory for its fixed release" in recommended_action(state, bare, ev)


def test_the_ai_is_told_to_check_the_named_module():
    from app.core.ask_ai import SYSTEM

    assert "specific module, component" in SYSTEM and "search_software for that module" in SYSTEM
