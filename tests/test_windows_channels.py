"""Check how Windows release channels affect CVE matching."""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetView, CveView, _asset_verdict
from app.core.matching import is_windows_channel

NO_BOUNDS = {"start_including": None, "start_excluding": None,
             "end_including": None, "end_excluding": None}


def host(version="1607", product="Windows Server 2016 Standard Edition"):
    return AssetView(
        hostname="srv1", site="UK", plane="corporate", vendor="Microsoft",
        product=product, version=version, last_scanned_at=datetime(2026, 9, 1),
        agent_present=True, credentialed_scan=True,
    )


def cve(ranges, fixed=None):
    return CveView(cve_id="CVE-2026-21251", vendor="microsoft",
                   product="windows server 2016", fixed_versions=fixed,
                   affected_ranges=ranges)


def rng(version, **bounds):
    return {"vendor": "microsoft", "product": "windows server 2016",
            "version": version, "update_qualified": False,
            "base_version": version, "update_level": None,
            **NO_BOUNDS, **bounds}


@pytest.mark.parametrize("version", ["1507", "1607", "1809", "1909", "2004",
                                     "20H2", "21H2", "22H2", "24H2", "25H2"])
def test_release_channels_are_recognised(version):
    assert is_windows_channel(version) is True


@pytest.mark.parametrize("version", [
    "2016", "2019", "2023", "2025",     # Office and ColdFusion editions
    "10.0.14393.8868",                  # an actual Windows build
    "16.0.4266.1001", "2023.0.05", "152.0.7977.65", "", None,
])
def test_other_version_shapes_are_not_channels(version):
    """Numeric channels are YYMM and only ran to 2004 before the switch to
    20H2, so Office's 2016 and ColdFusion's 2023 must stay out - swallowing
    them here would break both."""
    assert is_windows_channel(version) is False


def test_a_build_bounded_advisory_is_undecidable_against_a_channel():
    """The channel says WHICH Windows this is, never which revision."""
    advisory = cve([rng(None, end_excluding="10.0.14393.8868")],
                   fixed=["10.0.14393.8868"])
    assert _asset_verdict(host(), advisory) is None


def test_an_advisory_affecting_every_version_no_longer_answers():
    """A channel decides nothing, not even "every version". NVD's older
    Windows records name no fixed build, so the wildcard would make 113 long-patched Server
    2016 hosts vulnerable to CVE-2018-8174, and 333 such CVEs Rapid7 reports nowhere.
    Still never "not affected": undecided, and Rapid7's check settles the host."""
    assert _asset_verdict(host(), cve([rng(None)])) is None


def test_a_channel_is_never_reported_absent():
    """The bug: 1607 read as a bigger number than 10.0.14393.8868."""
    for ranges in ([rng(None, end_excluding="10.0.14393.8868")],
                   [rng("20h2"), rng("1909")],
                   []):
        assert _asset_verdict(host(), cve(ranges)) is not False


@pytest.mark.parametrize("version", ["1607", "21H2", "24H2"])
def test_every_channel_shape_behaves_the_same(version):
    advisory = cve([rng(None, end_excluding="10.0.14393.8868")])
    assert _asset_verdict(host(version), advisory) is None


def test_products_with_real_version_numbers_are_untouched():
    chrome_cve = CveView(cve_id="C", vendor="google", product="chrome",
                         fixed_versions=["152.0.7977.65"])
    chrome = AssetView(
        hostname="h", site="UK", plane="corporate", vendor="Google",
        product="Chrome", version="152.0.7977.64",
        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
        credentialed_scan=True,
    )
    assert _asset_verdict(chrome, chrome_cve) is True
