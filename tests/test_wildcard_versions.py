"""A CPE with a wildcard version says EVERY version of the product is affected.

    cpe:2.3:a:microsoft:windows_server_2016:*:*   -> all of them

Discarding that entry read the advisory as no information, then decided an
installed 1607 was not in {20h2, 1909, 2004} and called 198 Windows Server
findings CONFIRMED_ABSENT - on an advisory that had said "all of them".
"""
from __future__ import annotations

import pytest

from app.core.versions import in_affected_range

NO_BOUNDS = {"start_including": None, "start_excluding": None,
             "end_including": None, "end_excluding": None}


def rng(version, product="windows server 2016", **bounds):
    return {"vendor": "microsoft", "product": product, "version": version,
            "update_qualified": False, "base_version": version,
            "update_level": None, **NO_BOUNDS, **bounds}


MIXED = [rng(None), rng("20h2"), rng("1909"), rng("2004")]


@pytest.mark.parametrize("installed", ["1607", "1809", "21H2", "24H2"])
def test_a_wildcard_entry_affects_every_build(installed):
    assert in_affected_range(installed, MIXED) is True


def test_a_channel_name_that_is_not_a_version_still_gets_a_verdict():
    """Windows ships channel names - 1607, 21H2, 24H2 - that no version parser
    can read. Bailing on an unreadable build threw away the one entry that
    never needed reading."""
    assert in_affected_range("21H2", [rng(None)]) is True


def test_a_wildcard_alone_is_enough():
    assert in_affected_range("1607", [rng(None)]) is True


@pytest.mark.parametrize("version", ["*", "-", None, ""])
def test_every_spelling_of_a_wildcard_counts(version):
    assert in_affected_range("1607", [rng(version)]) is True


def test_a_bounded_wildcard_is_not_a_blanket():
    """versionEndExcluding means the advisory DID scope it; the bound decides."""
    bounded = [rng(None, end_excluding="10.0.19041")]
    assert in_affected_range("10.0.19000", bounded) is True
    assert in_affected_range("10.0.20000", bounded) is False


def test_the_product_filter_still_applies():
    """A wildcard for a product we are not asking about must not leak."""
    assert in_affected_range(
        "1607", [rng(None)], lambda r: r["product"] == "something else") is None


def test_exact_matching_is_untouched_where_no_wildcard_exists():
    chrome = [{"vendor": "google", "product": "chrome",
               "version": "152.0.7977.65", "update_qualified": False,
               "base_version": None, "update_level": None, **NO_BOUNDS}]
    assert in_affected_range("152.0.7977.66", chrome) is False
    assert in_affected_range("152.0.7977.65", chrome) is True


def test_an_unreadable_build_without_a_wildcard_stays_undecidable():
    """The wildcard is what makes it answerable; without one we still cannot
    compare a channel name against a version."""
    assert in_affected_range("21H2", [rng("20h2")]) is None
