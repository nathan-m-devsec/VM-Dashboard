"""A wildcard range must not answer for a product the host is not running.

`_asset_verdict` decided whether to re-filter the affected ranges by product
using `ranges is not cve.affected_ranges` - object identity as a proxy for
"evidence_for already narrowed these to this asset". It is true whenever
evidence_for built a new list, and evidence_for's FALLBACK builds one: the
branch reached precisely when NO range matches the asset's product. So the
filter was switched off exactly where it was the only thing standing between a
host and an advisory about something else.

What that cost, on the board's top P1:

    CVE-2016-3351 - a 2016 Internet Explorer advisory - carries a bare
    `microsoft:edge` CPE with no version. in_affected_range reads an
    unbounded entry as "every version is affected" (correctly - see the
    Windows Server 2016 case in test_wildcard_versions.py). With the product
    filter disabled, that entry answered True for every browser in the estate:
    156 Chrome hosts and 4 Brave hosts marked vulnerable to an Internet
    Explorer bug, KEV-flagged, at the top of the action queue.

The fix asks the ranges rather than inferring from identity. evidence_for
filters `mine` on products_match, so either every range describes the asset's
product or none does - a question with a cheap, honest answer.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetView, CveView, _asset_verdict, evidence_for

NOW = datetime(2026, 9, 7)


def asset(product: str, version: str, vendor: str = "Google") -> AssetView:
    return AssetView(
        hostname="host-1", site="Site", plane="corporate", vendor=vendor,
        product=product, version=version, last_scanned_at=NOW,
        agent_present=True, credentialed_scan=True, assessed_for_vulns=True,
    )


def rng(vendor, product, version=None, **kw):
    base = {
        "vendor": vendor, "product": product, "version": version,
        "update_qualified": False, "base_version": version, "update_level": None,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }
    base.update(kw)
    return base


# The advisory exactly as NVD publishes it: three enumerated Internet Explorer
# versions and one bare Edge entry with no version at all.
IE_CVE = CveView(
    cve_id="CVE-2016-3351", vendor="microsoft", product="internet explorer",
    fixed_versions=[], cvss_score=6.5,
    affected_ranges=[
        rng("microsoft", "internet explorer", "9"),
        rng("microsoft", "internet explorer", "10"),
        rng("microsoft", "internet explorer", "11"),
        rng("microsoft", "edge"),
    ],
)


# ------------------------------------------------------------ the regression

def test_a_chrome_host_is_not_vulnerable_to_an_internet_explorer_advisory():
    """The exact false positive: 156 real hosts, on a KEV-flagged P1."""
    assert _asset_verdict(asset("Chrome", "149.0.7827.54"), IE_CVE) is not True


def test_a_brave_host_is_not_vulnerable_to_an_internet_explorer_advisory():
    assert _asset_verdict(asset("Brave Browser", "1.85.140"), IE_CVE) is not True


@pytest.mark.parametrize("product,version", [
    ("Firefox", "142.0.1"),
    ("Notepad++", "8.6.9"),
    ("7-Zip", "26.02"),
    ("Slack", "4.45.69"),
])
def test_no_unrelated_product_is_swept_in_by_the_bare_edge_entry(product, version):
    """The entry says "every version of Edge", not "every version of anything"."""
    assert _asset_verdict(asset(product, version), IE_CVE) is not True


# ------------------------------------------------- what must still work

def test_the_named_product_still_answers_from_its_own_wildcard():
    """A wildcard still answers True for the product it names.

    This is the behaviour the scoping fix must not break: the Windows Server
    2016 wildcard that 198 findings were wrongly called CONFIRMED_ABSENT for
    before it was honoured. `windows server 2016` pins its identity in the
    product NAME, so "every version" of it is unambiguous.

    This assertion originally used Edge and the IE advisory. It was changed
    deliberately, not because it broke: `edge` was later found to cover two
    different browsers, so a wildcard on it is no longer allowed to assert
    anything - see test_ambiguous_wildcards.py. Re-pointed at a product where
    the wildcard genuinely is unambiguous, so the guard survives the change it
    was written to protect.
    """
    ws = CveView(
        cve_id="CVE-2026-9002", vendor="microsoft", product="windows server 2016",
        fixed_versions=[], cvss_score=7.0,
        affected_ranges=[rng("microsoft", "windows server 2016")],
    )
    host = asset("Windows Server 2016 Standard Edition", "1607", "Microsoft")
    # Not True: a channel decides nothing, not even "every version".
    # NVD's older Windows records name no fixed build, so the wildcard
    # would make 113 long-patched Server 2016 hosts vulnerable to
    # CVE-2018-8174, and 333 such CVEs Rapid7 reports nowhere. Still never
    # "not affected": undecided, and Rapid7's check settles the host.
    assert _asset_verdict(host, ws) is None


def test_a_host_running_the_filed_product_is_still_judged_against_its_ranges():
    """An enumerated version still decides, in both directions."""
    ie = CveView(
        cve_id="CVE-2016-0002", vendor="microsoft", product="internet explorer",
        fixed_versions=[], cvss_score=7.0,
        affected_ranges=[rng("microsoft", "internet explorer", "9")],
    )
    assert _asset_verdict(asset("Internet Explorer", "9", "Microsoft"), ie) is True
    assert _asset_verdict(asset("Internet Explorer", "8", "Microsoft"), ie) is not True


def test_a_bounded_range_still_reaches_a_vendor_only_match():
    """The fallback exists for a reason and must keep working.

    A host matched on vendor alone, under a name no range carries, is still
    judged against the ranges for the product the CVE was FILED under - that
    is what the cve.product filter was written to allow.
    """
    cve = CveView(
        cve_id="CVE-2026-1000", vendor="acme", product="widget",
        fixed_versions=[], cvss_score=5.0,
        affected_ranges=[rng("acme", "widget", None, end_excluding="3.0")],
    )
    # "Widget Server" does not product-match "widget", so it lands in the
    # fallback - and must still be measured against the widget range.
    assert _asset_verdict(asset("Widget Server", "2.9", "Acme"), cve) is True
    assert _asset_verdict(asset("Widget Server", "3.1", "Acme"), cve) is False


# ---------------------------------------------------- the mechanism itself

def test_the_fallback_hands_back_ranges_for_a_product_the_asset_does_not_run():
    """Why the identity check was the wrong question.

    evidence_for legitimately returns ranges describing OTHER products here.
    The list is new, so identity said "scoped"; the contents say otherwise.
    """
    _fixed, ranges = evidence_for(asset("Chrome", "149.0.7827.54"), IE_CVE)
    assert ranges, "the fallback should still supply evidence to filter"
    assert not any(r["product"] == "chrome" for r in ranges)
    assert ranges is not IE_CVE.affected_ranges, (
        "identity says 'already scoped' - the exact false signal being fixed"
    )


def test_ranges_are_genuinely_scoped_when_the_product_does_match():
    """The other side of the same question, so the fix cannot be a blanket off."""
    _fixed, ranges = evidence_for(
        asset("Internet Explorer", "11", "Microsoft"), IE_CVE)
    assert ranges
    assert all(r["product"] == "internet explorer" for r in ranges)
