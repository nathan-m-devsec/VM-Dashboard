"""Two ways an advisory can be about something the host is not running.

Both were reaching real hosts on the board, and both are cases of the same
mistake: reading a field's ABSENCE, or a name's AMBIGUITY, as an assertion.

1. TARGET PLATFORM. CPE 2.3 field 10 names what the software runs ON:

       cpe:2.3:a:microsoft:edge:-:*:*:*:*:android:*:*

   That is Microsoft Edge FOR ANDROID. `split_cpe` reads fields 3, 4 and 5, so
   the collector discarded it, and CVE-2026-62828 - an Android-only input
   validation bug - was marked vulnerable on 604 corporate and 146
   product-plane Windows desktops. The estate contains no Android host at all.

2. AMBIGUOUS NAME. `microsoft:edge` is two browsers: EdgeHTML Edge (v20-44,
   a Windows component until 2021) and Chromium Edge (v79+). A bare `edge:*`
   says "every version" of whichever, and nothing in the record says which.

   Not guessable, and both obvious discriminators were tried and rejected:
   2020-05-21 shipped CVE-2020-1037 "(HTML-based)" and CVE-2020-1195
   "(Chromium-based)" on the SAME day, and four of the ten wildcard Edge
   advisories carry no engine tag in their text at all.

The rule both land on: no information must not become an assertion, in either
direction. And neither is a general retreat from wildcards - 126,045 verdicts
rest on `product:*` answering True and are right to.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetView, CveView, _asset_verdict, evidence_for
from app.core.matching import cpe_target_sw, target_sw_ok
from app.core.versions import in_affected_range

NOW = datetime(2026, 9, 7)

WINDOWS = "Microsoft Windows Server 2016 Standard Edition 1607"
UBUNTU = "Ubuntu Linux 22.04"


def asset(product, version, os_release=WINDOWS, vendor="Microsoft") -> AssetView:
    return AssetView(
        hostname="h", site="S", plane="corporate", vendor=vendor, product=product,
        version=version, last_scanned_at=NOW, agent_present=True,
        credentialed_scan=True, assessed_for_vulns=True, os_release=os_release,
    )


def rng(product, version=None, vendor="microsoft", **kw):
    base = {
        "vendor": vendor, "product": product, "version": version,
        "update_qualified": False, "base_version": version, "update_level": None,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None, "target_sw": None,
    }
    base.update(kw)
    return base


# ------------------------------------------------------ 1. target platform

def test_the_target_platform_is_read_out_of_the_cpe():
    assert cpe_target_sw("cpe:2.3:a:microsoft:edge:-:*:*:*:*:android:*:*") == "android"
    assert cpe_target_sw("cpe:2.3:a:microsoft:edge:-:*:*:*:*:*:*:*") is None
    assert cpe_target_sw("cpe:2.3:a:microsoft:edge:-") is None


@pytest.mark.parametrize("os_release,target,expected", [
    (WINDOWS, "android", False),
    (WINDOWS, "windows", True),
    (UBUNTU, "linux", True),
    (UBUNTU, "windows", False),
    ("Apple Mac OS X 26.6.2", "macos", True),
    (WINDOWS, None, True),          # targets anything
    (WINDOWS, "wordpress", True),   # not an OS - not ours to judge
    (None, "android", False),       # cannot place the host: no evidence
])
def test_a_host_is_only_judged_against_a_platform_it_runs(os_release, target, expected):
    assert target_sw_ok(os_release, target) is expected


def test_an_android_advisory_does_not_reach_a_windows_desktop():
    """CVE-2026-62828, in the shape it reached 750 hosts."""
    cve = CveView(
        cve_id="CVE-2026-62828", vendor="microsoft", product="edge",
        fixed_versions=[], cvss_score=6.5,
        affected_ranges=[rng("edge", target_sw="android")],
    )
    assert _asset_verdict(asset("Edge", "152.0.4191.66"), cve) is not True


def test_a_platform_scoped_range_is_not_picked_up_by_the_fallback():
    """The fallback hands back "every range with no platform" - and an
    Android-targeted range is platform-scoped in exactly that sense."""
    cve = CveView(
        cve_id="CVE-2026-62828", vendor="microsoft", product="edge",
        fixed_versions=[], cvss_score=6.5,
        affected_ranges=[rng("edge", target_sw="android")],
    )
    # A product no range names, so evidence_for takes the fallback branch.
    _fixed, ranges = evidence_for(asset("Something Else", "1.0"), cve)
    assert not ranges


def test_a_matching_platform_still_applies():
    cve = CveView(
        cve_id="CVE-2026-9100", vendor="microsoft", product="widget",
        fixed_versions=[], cvss_score=6.5,
        affected_ranges=[rng("widget", target_sw="windows", end_excluding="3.0")],
    )
    assert _asset_verdict(asset("Widget", "2.0"), cve) is True


# ------------------------------------------------------- 2. ambiguous name

def test_a_bare_edge_wildcard_asserts_nothing():
    assert in_affected_range("152.0.4191.66", [rng("edge")], None) is None


def test_it_is_undecidable_rather_than_a_negative():
    """The other failure mode. Undecidable is not "not affected"."""
    assert in_affected_range("152.0.4191.66", [rng("edge")], None) is not False


def test_an_unambiguous_wildcard_still_answers_affected():
    """126,045 verdicts depend on this, and they are right to: the product NAME
    pins the identity, so "every version" of it means one thing."""
    for product in ("windows server 2016", "windows", "windows notepad", "office 2016"):
        assert in_affected_range("1607", [rng(product)], None) is True, product


def test_a_bounded_edge_range_still_decides():
    """Only the BARE wildcard is ambiguous. An advisory that names a version is
    telling us which browser it means."""
    bounded = [rng("edge", end_excluding="153.0.0.0")]
    assert in_affected_range("152.0.4191.66", bounded, None) is True
    assert in_affected_range("154.0.1.1", bounded, None) is False


def test_an_enumerated_edge_version_still_decides():
    assert in_affected_range("152.0.4191.66", [rng("edge", "152.0.4191.66")], None) is True


def test_the_ambiguous_wildcard_does_not_suppress_a_sibling_range():
    """A wildcard we cannot read must not erase evidence we can."""
    ranges = [rng("edge"), rng("edge", end_excluding="153.0.0.0")]
    assert in_affected_range("152.0.4191.66", ranges, None) is True
