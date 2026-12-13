"""An advisory naming a release LINE has not ruled out builds inside it.

`cpe:2.3:a:microsoft:internet_explorer:11` names Internet Explorer 11 - the
product - and carries no build. The estate records the same browser as
11.1882.26100.0, because what Rapid7 reports for IE is the Windows servicing
build. Two numbering schemes, and the arithmetic between them is true and
useless: 11.1882.26100.0 > 11.

Both spellings reduce to a release line, so the comparison happens there:
the advisory's is `(11,)` and the build's is `(11, 1882, 26100)`. The lookup
missed, and a miss was read as "not in the affected set" - so 133 hosts running
an affected IE 11 were listed as NOT AFFECTED on CVE-2016-3351, a KEV-flagged
P1 sitting at the top of the action queue.

The rule this pins: a named line that is a STRICT PREFIX of the installed
line makes the verdict undecidable, never a clean negative. The advisory said
nothing about that build, and saying CONFIRMED_ABSENT would be claiming it did
- the same principle already applied to Oracle's update levels.

Undecidable rather than affected, deliberately. A bare release line does not
assert that every build inside it is unpatched; whether a cumulative update
carries the fix is exactly what a CPE version does not record. Answering True
would trade a false negative for a false positive.
"""
from __future__ import annotations

import pytest

from app.core.versions import in_affected_range


def rng(product, version, base=None, level=None, **kw):
    out = {
        "vendor": "microsoft", "product": product, "version": version,
        "update_qualified": False, "base_version": base if base is not None else version,
        "update_level": level, "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }
    out.update(kw)
    return out


# CVE-2016-3351 as NVD publishes it. The 11 entry carries update_level 0, which
# is what routes it to the release-line lookup rather than the exact list -
# the detail that made this so hard to see.
IE = [
    rng("internet explorer", "9", level=None),
    rng("internet explorer", "10", level=None),
    rng("internet explorer", "11", level=0),
]


# ------------------------------------------------------------ the regression

@pytest.mark.parametrize("installed", [
    "11.1882.26100.0",   # 417 hosts
    "11.4350.14393.0",   # 327
    "11.1790.17763.0",   # 285
    "11.32860.26100.0",  # 166
    "11.1.20348.0",      # 84
])
def test_an_ie_11_build_is_not_reported_as_a_clean_negative(installed):
    assert in_affected_range(installed, IE, None) is None


def test_it_is_undecidable_rather_than_affected():
    """The advisory did not say every IE 11 build is unpatched, so nor do we."""
    assert in_affected_range("11.1882.26100.0", IE, None) is not True


# ------------------------------------------------- what must stay a negative

@pytest.mark.parametrize("installed", [
    "8.0.7601.17514",    # IE 8 - a line the advisory never names
    "7.0.6000.16386",
    "12.0.1.1",
])
def test_a_build_on_an_unnamed_line_is_still_a_real_negative(installed):
    """Undecidable must not become the answer to everything - that would empty
    CONFIRMED_ABSENT, which is the state this board fought to earn."""
    assert in_affected_range(installed, IE, None) is False


def test_an_exactly_named_version_still_answers_affected():
    assert in_affected_range("9", IE, None) is True
    assert in_affected_range("10", IE, None) is True


# ------------------------------------------------- the prefix rule is strict

def test_the_line_must_match_on_component_boundaries():
    """(1, 1) is not a prefix of (11, 1882, 26100), however the digits read."""
    ranges = [rng("thing", "1.1", level=0)]
    assert in_affected_range("11.1882.26100.0", ranges, None) is False


def test_a_longer_named_line_is_not_a_prefix_of_a_shorter_build():
    ranges = [rng("thing", "11.1.2.3", level=0)]
    assert in_affected_range("11.5", ranges, None) is False


def test_an_enumerated_line_still_decides_by_update_level():
    """Adobe enumerates every affected update on a line, so silence there is a
    genuine negative. That behaviour predates this rule and must survive it."""
    ranges = [
        rng("coldfusion", "2023.0.4", base="2023.0", level=4),
        rng("coldfusion", "2023.0.5", base="2023.0", level=5),
    ]
    assert in_affected_range("2023.0.5", ranges, None) is True
    assert in_affected_range("2023.0.9", ranges, None) is False


# ------------------------------------------------------------ a known edge

def test_a_version_equal_to_the_bare_line_is_a_documented_hole():
    """An installed version of literally "11" still answers False.

    `release_and_update` needs two components to split, so a bare "11" cannot
    reach the release-line lookup at all, and the "11" range is not in the
    exact list either - update_level routed it away. Pinned as the current
    behaviour rather than quietly left: it predates this fix and no host in the
    estate is affected by it (every IE row carries a full servicing build).
    """
    assert in_affected_range("11", IE, None) is False
