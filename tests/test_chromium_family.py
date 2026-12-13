"""Shared Chromium CVEs and the browsers NVD does not name.

NVD records a shared Chromium CVE against google/chrome alone. Rapid7 raises
the same CVE id separately for Microsoft Edge, so 733 Edge hosts were carrying
Chromium exposures the board never showed - 31,150 verdicts on CVEs already
tracked.

The risk in fixing it is the opposite one: "edge" and "chrome" appear in a lot
of estate product names that are not browsers at all.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetIndex, AssetView, CveView, _asset_verdict
from app.core.matching import is_chromium_family
from app.core.versions import chromium_family_verdict, chromium_major


def asset(vendor, product, version, hostname="h1"):
    return AssetView(
        hostname=hostname, site="UK", plane="corporate", vendor=vendor,
        product=product, version=version, last_scanned_at=datetime(2026, 9, 1),
        agent_present=True, credentialed_scan=True,
    )


CHROME_CVE = CveView(
    cve_id="CVE-2026-78985", vendor="google", product="chrome",
    fixed_versions=["152.0.7977.65"],
)


# --------------------------------------------------------- who is in the family


@pytest.mark.parametrize("product", [
    "Chrome", "Chromium", "google-chrome-stable",
    "Edge", "Microsoft Edge", "microsoft-edge-stable",
    "Brave", "Brave Browser", "Opera",
])
def test_real_browsers_are_in_the_family(product):
    assert is_chromium_family(product) is True


@pytest.mark.parametrize("product", [
    "Microsoft.MicrosoftEdgeDevToolsClient",     # 589 hosts of devtools
    "MICROSOFT.MICROSOFTEDGEDEVTOOLSCLIENT",
    "Microsoft.MicrosoftEdge",                   # legacy EdgeHTML, not Chromium
    "BIG-IP Edge Client",                        # an F5 VPN client
    "BIG-IP Edge Client Components (All Users)",
    "EdgeUpdater",
    "Chrome Web Store Payments",                 # 159 hosts
    "LastPass for Chrome",
    "Widevine Content Decryption Module for Chrome",
    "Chrome Remote Desktop Host",
    "chrome-gnome-shell",
    "node-chrome-trace-event",
    "Google Chrome for Testing",
    "Opera Mail 1.0",
    "WebEx Browser Extension for Chrome",
])
def test_lookalikes_are_not_browsers(product):
    """A substring match on "edge" or "chrome" would sweep all of these in."""
    assert is_chromium_family(product) is False


def test_vivaldi_is_deliberately_excluded():
    """Vivaldi numbers itself 8.1.x rather than tracking the Chromium major, so
    a major comparison would read 8 as ancient and mark it vulnerable to
    everything."""
    assert is_chromium_family("Vivaldi") is False


def test_nothing_matches_an_empty_product():
    assert is_chromium_family(None) is False
    assert is_chromium_family("") is False


# ------------------------------------------------------- the major comparison


@pytest.mark.parametrize("version,expected", [
    ("152.0.4191.62", 152),
    ("151.0.4129.107", 151),
    ("152.1.94.117", 152),          # Brave's own numbering, same major
    ("152.0.4191.53-1", 152),       # the Ubuntu package suffix
    (None, None),
])
def test_chromium_major(version, expected):
    assert chromium_major(version) == expected


@pytest.mark.parametrize("version,expected", [
    ("151.0.4129.107", True),    # older major - affected
    ("122.0.2365.106", True),    # far older
    ("153.0.5000.1", False),     # newer major - not affected
    ("152.0.4191.62", None),     # same major - not knowable from a major
])
def test_the_verdict_answers_on_the_major_alone(version, expected):
    assert chromium_family_verdict(version, ["152.0.7977.65"]) is expected


def test_the_same_major_is_undecidable_not_a_guess():
    """Whether Edge 152.0.4191.62 predates the fix in Chrome 152.0.7977.65 is
    not knowable from a major. Answering either way would invent evidence."""
    assert chromium_family_verdict("152.0.4191.62", ["152.0.7977.65"]) is None


def test_no_published_major_means_no_verdict():
    assert chromium_family_verdict("152.0.4191.62", None) is None
    assert chromium_family_verdict("152.0.4191.62", []) is None


def test_an_unreadable_installed_version_means_no_verdict():
    assert chromium_family_verdict(None, ["152.0.7977.65"]) is None


def test_an_affected_range_supplies_the_major_when_no_fix_is_published():
    ranges = [{"vendor": "google", "product": "chrome", "version": None,
               "end_excluding": "152.0.7977.65", "end_including": None,
               "start_including": None, "start_excluding": None}]
    assert chromium_family_verdict("151.0.4129.107", None, ranges) is True


# ------------------------------------------------------------- end to end


def test_a_chromium_advisory_reaches_edge_and_brave():
    index = AssetIndex([
        asset("Google", "Chrome", "153.0.8010.12", "chrome-1"),
        asset("Microsoft", "Edge", "151.0.4129.107", "edge-1"),
        asset("Brave Software Inc", "Brave", "151.1.93.132", "brave-1"),
    ])
    reached = {a.hostname for a in index.by_product("google", "chrome")}
    assert reached == {"chrome-1", "edge-1", "brave-1"}


def test_the_advisory_crosses_vendors():
    """Chrome sits under "google" and Edge under "microsoft"; the engine is
    what is being judged, not the badge on it."""
    index = AssetIndex([asset("Microsoft", "Edge", "151.0.4129.107", "edge-1")])
    assert [a.hostname for a in index.by_product("google", "chrome")] == ["edge-1"]


def test_an_out_of_date_edge_is_reported_affected():
    edge = asset("Microsoft", "Edge", "151.0.4129.107")
    assert _asset_verdict(edge, CHROME_CVE) is True


def test_a_current_edge_is_undecidable_rather_than_clear():
    edge = asset("Microsoft", "Edge", "152.0.4191.62")
    assert _asset_verdict(edge, CHROME_CVE) is None


def test_devtools_and_vpn_clients_are_never_reached():
    index = AssetIndex([
        asset("Microsoft", "Microsoft.MicrosoftEdgeDevToolsClient", "1000.25128.1000.0", "dt"),
        asset("F5, Inc.", "BIG-IP Edge Client", "72.25.1009.1418", "vpn"),
        asset("Unknown", "Vivaldi", "8.1.4087.75", "viv"),
    ])
    assert index.by_product("google", "chrome") == []


def test_chrome_itself_still_uses_the_full_build_number():
    """The sibling path must only apply where the direct comparison failed;
    Chrome against a Chrome advisory keeps its precise build comparison."""
    from app.core.confidence import _is_chromium_sibling
    chrome = asset("Google", "Chrome", "152.0.7977.64")
    assert _is_chromium_sibling(chrome, CHROME_CVE) is False


def test_a_non_chromium_advisory_does_not_reach_browsers():
    index = AssetIndex([asset("Microsoft", "Edge", "151.0.4129.107", "edge-1")])
    assert index.by_product("apache", "tomcat") == []
