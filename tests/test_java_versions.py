"""Oracle pins the Java update level outside the CPE version field.

    cpe:2.3:a:oracle:jre:1.8.0:update491:*:*:-:*:*:*
                         ^^^^^ version   ^^^^^^^^^ update

Reading only the version left every Java build comparing as a bare "1.8.0", so
an installed 1.8.0.431 equalled nothing and Java CVEs resolved to
CONFIRMED_ABSENT across the estate - 2,391 disagreements against Rapid7 with
only 21 agreements.
"""
from __future__ import annotations

import pytest

from app.collectors.nvd import version_with_update
from app.core.versions import differs_only_by_update, in_affected_range


def exact(version, update_qualified):
    return [{
        "vendor": "oracle", "product": "jre", "version": version,
        "update_qualified": update_qualified,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }]


# --------------------------------------------------------------- ingest


@pytest.mark.parametrize("update,base,expected", [
    ("update491", "1.8.0", "1.8.0.491"),
    ("update31", "11.0", "11.0.31"),
    ("u5", "11.0.31", "11.0.31.5"),
])
def test_the_update_level_is_folded_into_the_version(update, base, expected):
    cpe = f"cpe:2.3:a:oracle:jre:{base}:{update}:*:*:-:*:*:*"
    version, qualified = version_with_update(cpe, base)
    assert version == expected
    assert qualified is True


@pytest.mark.parametrize("update", ["*", "-", "sp3", "beta", "rc1", ""])
def test_a_non_numeric_update_is_left_alone(update):
    """"SP3" was once parsed as version 3 and made 14 SQL Server hosts look
    vulnerable. Only a numeric update level is folded in."""
    cpe = f"cpe:2.3:a:vendor:prod:1.0:{update}:*:*:*:*:*:*"
    version, qualified = version_with_update(cpe, "1.0")
    assert version == "1.0"
    assert qualified is False


def test_a_cpe_without_an_update_field_is_unchanged():
    version, qualified = version_with_update("cpe:2.3:a:v:p:1.0", "1.0")
    assert (version, qualified) == ("1.0", False)


def test_no_version_means_nothing_to_fold():
    assert version_with_update("cpe:2.3:a:o:jre:*:update491:*:*:*:*:*:*", None) == (None, False)


# ------------------------------------------------------------- the line


@pytest.mark.parametrize("a,b,expected", [
    ("1.8.0.431", "1.8.0.491", True),
    ("11.0.31.5", "11.0.31.9", True),
    ("1.8.0.431", "1.8.0.431", False),   # identical, not a different build
    ("1.8.0.431", "11.0.31.5", False),   # different line entirely
    ("1.8.0", "1.8.0.491", False),       # different depth
    ("8", "9", False),                   # single component has no line
])
def test_differs_only_by_update(a, b, expected):
    assert differs_only_by_update(a, b) is expected


# -------------------------------------------------------- the verdict


def test_a_lower_update_on_the_same_line_is_affected():
    """Oracle names the LAST affected update, so a lower one is affected.

    This once answered "undecidable", which was the honest reading before the
    convention was confirmed against CVE-2021-2341 (1.7.0.301, 1.8.0.291,
    11.0.11, 16.0.1 - one per line, each fixed in the next quarterly update).
    Undecidable was safe but useless: it made every patched and every
    unpatched Java host look the same."""
    assert in_affected_range("1.8.0.431", exact("1.8.0.491", True)) is True


def test_the_named_update_itself_is_affected():
    assert in_affected_range("1.8.0.491", exact("1.8.0.491", True)) is True


def test_a_different_release_line_is_still_a_real_negative():
    """Undecidability must not leak across version lines, or every Java finding
    becomes unknown and the state stops meaning anything."""
    assert in_affected_range("11.0.31.5", exact("1.8.0.491", True)) is False


def test_an_exhaustively_enumerated_product_is_unaffected_by_this_rule():
    """Chrome enumerates exact affected builds and carries no update field, so
    a build that is not listed is genuinely not affected."""
    chrome = [{
        "vendor": "google", "product": "chrome", "version": "152.0.7977.65",
        "update_qualified": False,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }]
    assert in_affected_range("152.0.7977.66", chrome) is False


def test_bounded_ranges_are_untouched_by_the_rule():
    bounded = [{
        "vendor": "apache", "product": "log4j", "version": None,
        "update_qualified": False,
        "start_including": "2.0.1", "start_excluding": None,
        "end_including": None, "end_excluding": "2.15.0",
    }]
    assert in_affected_range("2.13.2", bounded) is True
    assert in_affected_range("2.17.1", bounded) is False


def test_the_flag_does_not_change_an_oracle_verdict():
    """The convention belongs to the vendor, not to whether the CPE happened to
    carry an update field. A stored range without the flag must not read
    differently from one with it."""
    assert in_affected_range("1.8.0.431", exact("1.8.0.491", False)) is True
    assert in_affected_range("1.8.0.501", exact("1.8.0.491", False)) is False


# ------------------------------------------ release line and update level
#
# Adobe writes an installed ColdFusion 2023 update 5 as "2023.0.05" while the
# CPE composes to "2023.5". Same build, two spellings, and comparing the
# strings left 118 ColdFusion findings reading CONFIRMED_ABSENT.

from app.core.versions import release_and_update  # noqa: E402


def line(base, level, composed):
    return {
        "vendor": "adobe", "product": "coldfusion", "version": composed,
        "update_qualified": True, "base_version": base, "update_level": level,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }


COLDFUSION = [line("2023", n, f"2023.{n}") for n in range(0, 19)]
ORACLE_JRE = [line("1.8.0", 491, "1.8.0.491")]


@pytest.mark.parametrize("version,expected", [
    ("2023.0.05", ((2023,), 5)),      # trailing zero in the line is not a level
    ("2023.5", ((2023,), 5)),         # the composed spelling agrees
    ("1.8.0.431", ((1, 8), 431)),
    ("11.0.31.5", ((11, 0, 31), 5)),
    ("2023", None),                   # one component names no update
    (None, None),
])
def test_release_and_update(version, expected):
    assert release_and_update(version) == expected


def test_the_two_spellings_of_the_same_build_agree():
    assert release_and_update("2023.0.05") == release_and_update("2023.5")


def test_a_listed_coldfusion_update_is_affected():
    assert in_affected_range("2023.0.05", COLDFUSION) is True


def test_an_unlisted_update_on_a_fully_enumerated_line_is_a_real_negative():
    """Adobe names every affected update, so silence about update 25 means it
    is not affected - not that we cannot tell."""
    assert in_affected_range("2023.0.25", COLDFUSION) is False


def test_an_unlisted_update_where_only_one_is_named_stays_undecidable():
    """Oracle names only the last affected update, so a lower one is not ruled
    out. The number of updates the advisory lists is what separates the two."""
    assert in_affected_range("1.8.0.431", ORACLE_JRE) is None


def test_the_named_update_is_affected_either_way():
    assert in_affected_range("1.8.0.491", ORACLE_JRE) is True
    assert in_affected_range("2023.0.00", COLDFUSION) is True


def test_a_different_release_line_is_untouched():
    """ColdFusion 2025 must not be judged by the 2023 line's enumeration."""
    assert in_affected_range("2025.0.03", COLDFUSION) is False


def test_products_without_update_levels_are_unaffected():
    """Chrome carries no update field, so this path must not touch it."""
    chrome = [{
        "vendor": "google", "product": "chrome", "version": "152.0.7977.65",
        "update_qualified": False, "base_version": None, "update_level": None,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }]
    assert in_affected_range("152.0.7977.66", chrome) is False
    assert in_affected_range("152.0.7977.65", chrome) is True
