"""RPM builds order after the stream tag, where `parse` cannot see.

`versions.parse` stops at the first non-numeric segment, and for an RPM release
that segment IS the distribution tag. RHEL happens to put everything that
orders builds before it - 427.42.1.el9_4 - so nothing was lost there. Amazon
does not: it writes a rebuild counter AFTER the tag.

    libxml2-2.10.4-1.amzn2023.0.12      installed
    libxml2-2.10.4-1.amzn2023.0.13      the ALAS fix

The fix was also stored truncated - "2.10.4-1" - on the reasoning that parse()
could not read past the tag anyway, so keeping the rest was dead weight. Both
halves had to change together: keeping the release without a comparator that
reads it changes nothing, and a comparator with nothing to compare against
changes nothing either.

Measured against the console before the fix: 69 host/CVE pairs, 15% of every
miss on the board, every one of them a host reading as PATCHED when Rapid7 said
it was vulnerable. The dangerous direction.

rpmvercmp, not dpkg: the algorithms are close but a digit run always beats a
letter run in rpm, and there is no epoch here because the NVR parser strips it.
"""
from __future__ import annotations

import pytest

from app.collectors import rpm
from app.core.versions import rpm_below_fixed, rpm_compare


# --------------------------------------------------------- the ordering itself

@pytest.mark.parametrize("left,right,expected", [
    ("1.0", "1.0", 0),
    ("1.0", "1.1", -1),
    ("1.1", "1.0", 1),
    ("1.0", "1.0.1", -1),
    ("001", "1", 0),          # leading zeros are not significant
    ("10", "9", 1),           # numeric, not lexical
    ("1a", "1", 1),           # a longer run wins
    ("1", "1a", -1),
    ("a", "1", -1),           # a digit run beats a letter run
    ("1", "a", 1),
    ("1.0~rc1", "1.0", -1),   # tilde sorts before everything
    ("1.0", "1.0~rc1", 1),
    ("1.0~rc1", "1.0~rc2", -1),
])
def test_rpmvercmp_ordering(left, right, expected):
    assert rpm_compare(left, right) == expected


@pytest.mark.parametrize("left,right,expected", [
    ("2.10.4-1.amzn2023.0.12", "2.10.4-1.amzn2023.0.13", -1),
    ("2.10.4-1.amzn2023.0.13", "2.10.4-1.amzn2023.0.12", 1),
    ("2.10.4-1.amzn2023.0.13", "2.10.4-1.amzn2023.0.13", 0),
    ("2.10.4-1.amzn2023.0.9", "2.10.4-1.amzn2023.0.10", -1),   # 9 < 10
])
def test_the_rebuild_counter_after_the_tag_orders_builds(left, right, expected):
    """The whole point. `parse` reads both of these as (2, 10, 4, 1)."""
    assert rpm_compare(left, right) == expected


@pytest.mark.parametrize("left,right,expected", [
    ("5.14.0-427.42.1.el9_4", "5.14.0-427.43.1.el9_4", -1),
    ("5.14.0-427.43.1.el9_4", "5.14.0-427.42.1.el9_4", 1),
    ("5.14.0-427.42.1.el9_4", "5.14.0-427.42.1.el9_4", 0),
    ("3.10.0-1160.119.1.el7", "3.10.0-1160.125.1.el7", -1),
])
def test_rhel_builds_still_order_correctly(left, right, expected):
    """RHEL worked before because its ordering digits precede the tag. It has
    to keep working now that the tag is inside the string being compared."""
    assert rpm_compare(left, right) == expected


# ------------------------------------------------------------- the verdict

def test_a_build_below_the_fix_is_vulnerable():
    assert rpm_below_fixed("2.10.4-1.amzn2023.0.12",
                           ["2.10.4-1.amzn2023.0.13"]) is True


def test_the_fixed_build_itself_is_not_vulnerable():
    assert rpm_below_fixed("2.10.4-1.amzn2023.0.13",
                           ["2.10.4-1.amzn2023.0.13"]) is False


def test_a_build_above_the_fix_is_not_vulnerable():
    assert rpm_below_fixed("2.10.4-1.amzn2023.0.20",
                           ["2.10.4-1.amzn2023.0.13"]) is False


def test_any_fix_it_is_below_makes_it_vulnerable():
    """An advisory ships one build per package; a host below any of them has
    something to patch."""
    assert rpm_below_fixed("1.0-1.amzn2023.0.1",
                           ["9.9-9.amzn2023.0.9", "1.0-1.amzn2023.0.2"]) is True


@pytest.mark.parametrize("installed,fixes", [
    (None, ["1.0-1.amzn2023.0.2"]),
    ("1.0-1.amzn2023.0.1", []),
    ("1.0-1.amzn2023.0.1", None),
])
def test_nothing_comparable_is_undecidable_never_a_guess(installed, fixes):
    assert rpm_below_fixed(installed, fixes) is None


# ------------------------------------------------- what the collector stores

def test_the_range_keeps_the_full_release():
    ranges = rpm.ranges("Amazon", ["libxml2-2.10.4-1.amzn2023.0.13.x86_64"])
    assert [r["end_excluding"] for r in ranges] == ["2.10.4-1.amzn2023.0.13"]
    assert [r["platform"] for r in ranges] == ["amzn2023"]


def test_the_stream_tag_is_still_carried_separately():
    """`platform` is what stops an el7 build being measured against an el9 fix.
    Keeping the tag in the version string too must not disturb that."""
    ranges = rpm.ranges("Red Hat", [
        "kernel-0:5.14.0-427.42.1.el9_4.x86_64",
        "kernel-0:3.10.0-1160.119.1.el7.x86_64",
    ])
    assert {r["platform"] for r in ranges} == {"el9", "el7"}


def test_two_rebuilds_of_one_build_are_two_distinct_ranges():
    """Truncation collapsed these into one, which is how the information was
    lost before it ever reached a comparison."""
    ranges = rpm.ranges("Amazon", [
        "libxml2-2.10.4-1.amzn2023.0.12.x86_64",
        "libxml2-2.10.4-1.amzn2023.0.13.x86_64",
    ])
    assert len({r["end_excluding"] for r in ranges}) == 2


# --------------------------------------------------- the epoch
# The inventory reports a package's epoch ("2:1.43.1-4.el9_8"); the advisories'
# fixed builds leave it out ("1.43.3-2.el9_8"). Compared as one string the epoch
# was just the first number, so every package carrying one read PATCHED whatever
# its build - buildah, libpcap, bind, rhc - on hosts Rapid7 reported vulnerable.

@pytest.mark.parametrize("installed, fix, vulnerable", [
    ("2:1.43.1-4.el9_8", "1.43.3-2.el9_8", True),          # buildah, behind the fix
    ("14:1.10.0-4.el9", "1.10.0-4.el9_8.1", True),          # libpcap
    ("1:0.2.7-11.el9_8", "0.2.7-13.el9_8", True),           # rhc
    ("14:1.10.1-1.amzn2023.0.2", "1.10.7-1.amzn2023.0.1", True),
    ("32:9.16.23-40.el9_8.1", "9.16.23-31", False),          # bind, ahead of the fix
    ("2:1.43.4-1.el9_8", "1.43.3-2.el9_8", False),
])
def test_an_epoch_the_fix_does_not_state_does_not_decide(installed, fix, vulnerable):
    assert rpm_below_fixed(installed, [fix]) is vulnerable


def test_epochs_on_both_sides_still_decide_first():
    assert rpm_below_fixed("1:2.0-1.el9", ["2:1.0-1.el9"]) is True
    assert rpm_below_fixed("3:1.0-1.el9", ["2:9.0-1.el9"]) is False
