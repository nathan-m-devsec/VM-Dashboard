"""Microsoft names Office by release year in the CPE version field.

    cpe:2.3:a:microsoft:office:2016:*        <- NVD: the year IS the version
    "Office 2016" at 16.0.4266.1001          <- estate: year in the name

Comparing 16.0.4266.1001 against "2016" is not a version comparison at all. It
answered "not affected" for every Office host, leaving 225 findings reading
CONFIRMED_ABSENT and 277 disagreements with the scanner against 0 agreements.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetView, CveView, _asset_verdict
from app.core.matching import edition_year


def office(product, version="16.0.4266.1001"):
    return AssetView(
        hostname="h1", site="UK", plane="corporate", vendor="Microsoft",
        product=product, version=version, last_scanned_at=datetime(2026, 9, 1),
        agent_present=True, credentialed_scan=True,
    )


def cve_for(*years):
    return CveView(
        cve_id="CVE-2021-24108", vendor="microsoft", product="office",
        fixed_versions=None,
        affected_ranges=[{
            "vendor": "microsoft", "product": "office", "version": str(y),
            "update_qualified": False, "base_version": str(y), "update_level": None,
            "start_including": None, "start_excluding": None,
            "end_including": None, "end_excluding": None,
        } for y in years],
    )


@pytest.mark.parametrize("product,expected", [
    ("Office 2016", 2016),
    ("Office 2019", 2019),
    ("Microsoft Office Professional Plus 2010", 2010),
    ("Windows Server 2016", 2016),
    ("Office 365", None),      # a rolling edition names no year
    ("Office", None),
    ("Chrome", None),
    (None, None),
])
def test_edition_year(product, expected):
    assert edition_year(product) == expected


def test_a_named_edition_is_undecidable_not_vulnerable():
    """NVD publishes no build-level bound for Office, so whether this month's
    build carries the fix is not something the advisory says."""
    assert _asset_verdict(office("Office 2016"), cve_for(2010, 2013, 2016, 2019)) is None


def test_an_edition_the_advisory_never_names_is_a_real_negative():
    """Office 2016 is genuinely untouched by a CVE listing only 2010 and 2013.
    This is the precision the year comparison was throwing away."""
    assert _asset_verdict(office("Office 2016"), cve_for(2010, 2013)) is False


def test_a_rolling_edition_cannot_be_placed():
    """Office 365 carries no year, so it can be neither ruled in nor out."""
    assert _asset_verdict(office("Office 365", "16.0.19231.20098"),
                          cve_for(2010, 2013, 2016, 2019)) is None


def test_the_build_number_is_never_compared_against_a_year():
    """16.0.4266.1001 against "2016" must not be read as a version comparison
    in either direction."""
    assert _asset_verdict(office("Office 2016"), cve_for(2016)) is not True
    assert _asset_verdict(office("Office 2019", "16.0.10417.20176"),
                          cve_for(2019)) is not True


def test_ordinary_version_numbers_are_untouched():
    """A four-digit component that is a real version, not an edition year, must
    still compare normally - Chrome 2016.x would otherwise be read as an era."""
    chrome = CveView(
        cve_id="C", vendor="google", product="chrome",
        fixed_versions=["152.0.7977.65"],
    )
    asset = AssetView(
        hostname="h", site="UK", plane="corporate", vendor="Google",
        product="Chrome", version="152.0.7977.64",
        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
        credentialed_scan=True,
    )
    assert _asset_verdict(asset, chrome) is True


def test_a_cve_with_no_year_versions_does_not_take_this_path():
    from app.core.confidence import _NOT_AN_EDITION, _edition_verdict
    tomcat = CveView(cve_id="C", vendor="apache", product="tomcat",
                     fixed_versions=["9.0.31"], affected_ranges=[])
    assert _edition_verdict(office("Office 2016"), tomcat) is _NOT_AN_EDITION


# ------------------------------------- the version field is not always a year
#
# Windows ships semi-annual channels called 2004, 20h2 and 1909. "2004" is a
# four-digit number in the plausible range, so the edition rule read it as a
# release year and decided a Windows Server 2016 host was not affected - while
# the same advisory carried a wildcard entry saying every version was.


def windows_server_cve():
    return CveView(
        cve_id="CVE-2021-26877", vendor="microsoft", product="windows server 2016",
        fixed_versions=None,
        affected_ranges=[{
            "vendor": "microsoft", "product": "windows server 2016", "version": v,
            "update_qualified": False, "base_version": v, "update_level": None,
            "start_including": None, "start_excluding": None,
            "end_including": None, "end_excluding": None,
        } for v in [None, "20h2", "1909", "2004"]],
    )


def windows_host(product="Windows Server 2016 Standard Edition", version="1607"):
    return AssetView(
        hostname="srv1", site="UK", plane="corporate", vendor="Microsoft",
        product=product, version=version, last_scanned_at=datetime(2026, 9, 1),
        agent_present=True, credentialed_scan=True,
    )


def test_a_windows_channel_is_not_read_as_an_edition_year():
    """2004 is a channel, not the year 2004."""
    from app.core.confidence import _NOT_AN_EDITION, _edition_verdict
    assert _edition_verdict(windows_host(), windows_server_cve()) is _NOT_AN_EDITION


def test_the_wildcard_no_longer_decides_for_windows_server():
    """With the edition rule out of the way, the advisory's wildcard entry is
    reached; it said every version is affected, and that answered True.

    A channel decides nothing, not even "every version". NVD's older
    Windows records name no fixed build, so the wildcard would make 113 long-patched Server
    2016 hosts vulnerable to CVE-2018-8174, and 333 such CVEs Rapid7 reports nowhere.
    Still never "not affected": undecided, and Rapid7's check settles the host."""
    assert _asset_verdict(windows_host(), windows_server_cve()) is None


def test_the_rule_applies_only_when_the_advisory_holds_the_year():
    """CVE product "office" puts the edition in the version field; CVE product
    "windows server 2016" already names it, so its version field means
    something else."""
    from app.core.matching import edition_year
    assert edition_year("office") is None
    assert edition_year("windows server 2016") == 2016
