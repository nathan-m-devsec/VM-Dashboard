"""Grading CONFIRMED_ABSENT from the inside.

Nothing external can contradict a wrong CONFIRMED_ABSENT: Rapid7 reports what
it FOUND, so silence from the console is not a negative verdict. Every false
negative this project has caught was caught because Rapid7 said VULNERABLE.
This grades the negatives on whether the comparison behind them meant anything.

The load-bearing property is that it produces a REVIEW QUEUE and not a verdict.
A grade of "below or between" is a question for a human, and several of the
real ones turned out to be correct on inspection.
"""
from __future__ import annotations

import pytest

from app.jobs.audit_absent import (
    AHEAD, BELOW_OR_BETWEEN, CONTRADICTED, HOSTS_GONE, NEEDS_REVIEW,
    NO_HOSTS_ON_PLANE, NOTHING_PUBLISHED, SHARED_LINE, classify,
    published_majors,
)


def rng(**kw):
    base = {"vendor": None, "product": None, "version": None,
            "start_including": None, "start_excluding": None,
            "end_including": None, "end_excluding": None}
    base.update(kw)
    return base


# ------------------------------------------------------------ the zero-match road


def test_no_hosts_carry_the_product_so_absent_is_sound():
    assert classify(True, set(), None, None) == NO_HOSTS_ON_PLANE


def test_a_verdict_the_estate_now_contradicts_is_flagged():
    """The resolver said no host carries this product on this plane. If that
    stopped being true, the board is calling something absent that is here."""
    assert classify(True, {"2023.0.22"}, None, None) == CONTRADICTED
    assert CONTRADICTED in NEEDS_REVIEW


def test_hosts_that_vanished_after_the_resolve_are_not_silently_kept():
    assert classify(False, set(), ["1.2.3"], None) == HOSTS_GONE


# --------------------------------------------------------- comparing like with like


def test_a_comparison_on_a_shared_release_line_is_the_strong_case():
    assert classify(False, {"2023.0.22"}, ["2023.0.30"], None) == SHARED_LINE


def test_being_past_every_line_the_advisory_names_is_a_real_clear():
    """Firefox 155 against an advisory bounded at 148. Not a mismatch."""
    ranges = [rng(end_excluding="148.0.2"), rng(end_excluding="140.10.1")]
    assert classify(False, {"155.0"}, None, ranges) == AHEAD


def test_safari_renumbering_is_not_treated_as_a_failure():
    """Apple jumped Safari to 26.x; an advisory naming 18 is genuinely older."""
    assert classify(False, {"26.5.2"}, ["18.3.1"], None) == AHEAD


# ------------------------------------------------------------- the review queue


def test_installed_below_every_published_line_needs_a_human():
    assert classify(False, {"5.6.2"}, ["8.19.20", "9.4.5"], None) == BELOW_OR_BETWEEN
    assert BELOW_OR_BETWEEN in NEEDS_REVIEW


def test_installed_between_two_published_lines_needs_a_human():
    """Firefox 138 against advisories covering the 115 and 140 ESR lines."""
    assert classify(False, {"138.0.4"}, ["115.35.2", "140.10.1"], None) == BELOW_OR_BETWEEN


def test_the_acrobat_shape_is_a_known_blind_spot():
    """This audit would NOT have caught Acrobat, and it is worth being exact
    about why.

    Before the sibling-bucket fix, Adobe's continuous-track range was discarded
    at ingest and only the classic one was stored, so an installed 25.001.20428
    was compared against a fix of 20.005.30763, came out numerically newer, and
    read CONFIRMED_ABSENT. From the inside that is indistinguishable from
    Firefox 155 against an advisory bounded at 148 - both are "past every line
    the advisory names", and only one of them is safe.

    The distinguishing evidence - that the advisory ALSO carried a range for
    acrobat_reader_dc - had been destroyed before storage. No amount of
    grading the stored data can recover it. That class of bug has to be caught
    at ingest, which is where it was fixed; see the sibling-bucket merge in
    collectors/nvd.py and tests/test_sibling_products.py.
    """
    assert classify(False, {"25.001.20428"}, ["20.005.30763"], None) == AHEAD


def test_ahead_is_only_as_good_as_a_single_version_line():
    """The assumption under AHEAD is that a product numbers itself linearly, so
    a higher build includes every earlier fix. That holds for Firefox and
    Safari. It does not hold for a vendor running parallel tracks, where 25.001
    and 20.005 are concurrent rather than sequential."""
    assert classify(False, {"155.0"}, ["148.0.2"], None) == AHEAD
    assert classify(False, {"25.001.20428"}, ["20.005.30763"], None) == AHEAD


def test_a_verdict_reached_with_nothing_published_is_flagged():
    """With nothing to compare against, the resolver should have returned
    PRESENT_VERSION_UNKNOWN. Reaching CONFIRMED_ABSENT means it did not."""
    assert classify(False, {"1.2.3"}, None, None) == NOTHING_PUBLISHED
    assert classify(False, {"1.2.3"}, [], []) == NOTHING_PUBLISHED


def test_an_unparseable_installed_version_is_not_graded_as_compared():
    assert classify(False, {"not-a-version"}, ["8.1.0"], None) == NOTHING_PUBLISHED


# ------------------------------------------------------- reading the published set


def test_majors_come_from_fixed_versions_and_from_ranges():
    got = published_majors(["8.19.20"], [rng(start_including="9.4.0",
                                             end_excluding="9.5.1")])
    assert got == {8, 9}


def test_a_bare_advisory_publishes_no_lines():
    assert published_majors(None, None) == set()
    assert published_majors([], [rng()]) == set()


def test_unreadable_versions_are_skipped_rather_than_guessed():
    assert published_majors(["latest", "*", "-"], None) == set()


@pytest.mark.parametrize("value,expected", [
    ("2023.0.22", {2023}),
    ("15.0.2000.5", {15}),
    ("6.1.1-3ubuntu5+esm13", {6}),
])
def test_distro_and_year_style_versions_still_yield_a_line(value, expected):
    assert published_majors([value], None) == expected


# --------------------------------------------------------------- the grading holds


def test_every_grade_is_either_reviewed_or_deliberately_not():
    """A grade that is in neither set would silently vanish from the report."""
    all_grades = {AHEAD, BELOW_OR_BETWEEN, CONTRADICTED, HOSTS_GONE,
                  NO_HOSTS_ON_PLANE, NOTHING_PUBLISHED, SHARED_LINE}
    assert NEEDS_REVIEW <= all_grades
    assert all_grades - NEEDS_REVIEW  # some are genuinely fine


def test_the_review_grades_are_the_ones_that_can_hide_a_wrong_answer():
    assert NEEDS_REVIEW == {CONTRADICTED, BELOW_OR_BETWEEN, NOTHING_PUBLISHED}
