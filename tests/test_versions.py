"""Version comparison. Getting this wrong manufactures findings out of nothing."""
from __future__ import annotations

import pytest

from app.core.versions import (
    compare,
    in_affected_range,
    is_below_fixed,
    parse,
    same_release_line,
)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("22.1.3", (22, 1, 3)),
        ("9.4", (9, 4)),
        ("v1.28.4", (1, 28, 4)),
        # RPM release numbers are significant and must survive the dash.
        ("5.14.0-427.42.1", (5, 14, 0, 427, 42, 1)),
        ("5.14.0-427.42.1.el9_4", (5, 14, 0, 427, 42, 1)),
        ("2.4.58-1ubuntu1", (2, 4, 58)),
        ("1.2.3-rc1", (1, 2, 3)),
        ("", None),
        (None, None),
        ("no-digits-here", None),
    ],
)
def test_parse(raw, expected):
    assert parse(raw) == expected


def test_rpm_release_numbers_compare_correctly():
    """5.14.0-427.42.1 is newer than 5.14.0-427.13.1, not equal to it."""
    assert compare("5.14.0-427.13.1", "5.14.0-427.42.1") == -1
    assert compare("5.14.0-427.42.1", "5.14.0-427.13.1") == 1
    assert compare("5.14.0-427.13.1", "5.14.0-427.13.1") == 0


def test_compare_returns_none_rather_than_guessing():
    assert compare("not a version", "1.2.3") is None
    assert compare("1.2.3", None) is None


def test_same_release_line():
    assert same_release_line("5.14.0-427.13.1", "5.14.0-427.42.1") is True
    assert same_release_line("4.18.0-513.9.1", "5.14.0-427.42.1") is False


def test_below_fixed_within_a_branch():
    assert is_below_fixed("22.1.3", ["22.1.5"]) is True
    assert is_below_fixed("22.1.6", ["22.1.5"]) is False


def test_a_fix_only_speaks_for_its_own_branch():
    """A RHEL 9 kernel fix must not mark every RHEL 8 host vulnerable."""
    fixes = ["5.14.0-427.42.1", "4.18.0-553.5.1"]
    assert is_below_fixed("5.14.0-427.13.1", fixes) is True   # below the 9 fix
    assert is_below_fixed("4.18.0-553.9.1", fixes) is False   # above the 8 fix
    assert is_below_fixed("5.14.0-427.50.1", fixes) is False


def test_no_published_fix_is_undecidable():
    assert is_below_fixed("22.1.3", []) is None
    assert is_below_fixed("22.1.3", None) is None
    assert is_below_fixed(None, ["22.1.5"]) is None


def test_unparseable_installed_version_is_undecidable():
    assert is_below_fixed("unknown build", ["22.1.5"]) is None


# ---------------------------------------------------------------- affected ranges


def test_bounded_range():
    ranges = [{"product": "tomcat", "start_including": "9.0.0", "end_excluding": "9.0.86"}]
    assert in_affected_range("9.0.85", ranges) is True
    assert in_affected_range("9.0.86", ranges) is False
    assert in_affected_range("8.5.98", ranges) is False


def test_enumerated_versions():
    ranges = [
        {"product": "tomcat", "version": "9.0.71"},
        {"product": "tomcat", "version": "9.0.85"},
    ]
    assert in_affected_range("9.0.85", ranges) is True
    assert in_affected_range("10.1.19", ranges) is False


def test_no_published_range_is_undecidable_not_absent():
    assert in_affected_range("9.0.85", []) is None
    assert in_affected_range("9.0.85", None) is None
    # A wildcard version is not "no data" - it is the advisory saying every
    # version is affected, and it is answered as such. Reading it as silence
    # called 198 Windows Server findings CONFIRMED_ABSENT against an advisory
    # that had said "all of them". Still never absent, which is what this test
    # is guarding.
    assert in_affected_range("9.0.85", [{"product": "tomcat", "version": "*"}]) is True


def test_an_unparseable_bound_leaves_the_answer_unknown():
    """Half-readable data must not produce a confident negative."""
    ranges = [{"product": "tomcat", "end_excluding": "unreleased"}]
    assert in_affected_range("9.0.85", ranges) is None


def test_product_filter_ignores_other_products_in_the_same_advisory():
    ranges = [
        {"product": "http server", "end_excluding": "2.4.60"},
        {"product": "tomcat", "end_excluding": "9.0.86"},
    ]
    only_tomcat = lambda r: r["product"] == "tomcat"  # noqa: E731
    assert in_affected_range("9.0.85", ranges, only_tomcat) is True
    assert in_affected_range("9.0.90", ranges, only_tomcat) is False


def test_a_service_pack_label_is_not_a_version_number():
    """The bug this guards, found by audit against real Rapid7 data.

    Rapid7 reports SQL Server 2016 with version "SP3". Stripping leading
    letters turned that into version 3, which compares below the real fixed
    build 13.0.6441.1 and marked 14 hosts vulnerable on the strength of a
    string that was never a version.
    """
    assert parse("SP3") is None
    assert parse("RTM") is None
    assert is_below_fixed("SP3", ["13.0.6441.1"]) is None


def test_a_leading_v_is_still_stripped():
    """Common and unambiguous - v1.28.4 really is 1.28.4."""
    assert parse("v1.28.4") == (1, 28, 4)
    assert parse("V2.0") == (2, 0)


def test_a_bare_year_is_still_a_number():
    assert parse("2016") == (2016,)


def test_being_older_than_every_fix_is_not_evidence_of_being_vulnerable():
    """Found by audit: Struts 1.x vs fixes for 6.x and 7.x.

    Struts 1 is below both, but those CVEs do not affect it - it is a
    different, unsupported branch the advisory never covers. Inferring
    "vulnerable" from "older than every fix" manufactured a finding.
    """
    assert is_below_fixed("1.3.10", ["6.7.4", "7.0.3"]) is None


def test_a_fix_on_the_same_branch_still_decides():
    """The guard above must not cost us the cases that genuinely work."""
    assert is_below_fixed("9.0.43", ["9.0.121", "10.1.58", "11.0.25"]) is True
    assert is_below_fixed("5.15.100", ["5.15.209", "6.1.175"]) is True
    assert is_below_fixed("5.15.250", ["5.15.209", "6.1.175"]) is False
