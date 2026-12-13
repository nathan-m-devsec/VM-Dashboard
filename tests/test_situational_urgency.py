"""A threat with no CVE has to be able to reach the queue.

The board is CVE-shaped almost everywhere, and deliberately: KEV, EPSS and the
asset-match gate are the three routes to ACTIONED and all three need a CVE id or
a resolved product. A zero-day has neither - that is what makes it a zero-day.

So `situational` filed all 209 of its items at a flat 0.2. A CISA emergency
directive about something under active exploitation ranked level with a
diversity report, never entered the action queue, and lost the caught tile's one
AWARENESS slot to a higher-scoring supply-chain row. The lane could not drop
anything, which was the point of it - but it could not raise anything either,
which nobody had noticed.

The signal it keys on is EXPLOITATION, not severity. "Critical" is a rating and
every feed is full of them; "actively exploited" is an observation about the
world.
"""
from __future__ import annotations

import pytest

from app.core.lanes import EXPLOITED_NOW, GateContext, apply_gate, exploited_now
from app.models import Disposition


def ctx(title: str, summary: str = "") -> GateContext:
    return GateContext(title=title, summary=summary, watchlist={}, watchlist_tiers={})


def verdict(title: str, summary: str = ""):
    return apply_gate("situational", ctx(title, summary))


# ------------------------------------------------------- what must be raised

@pytest.mark.parametrize("title", [
    "CISA orders agencies to patch actively exploited Cisco flaw",
    "Emergency Directive 26-02: Mitigate Ivanti vulnerabilities",
    "New Chrome zero-day exploited in targeted attacks",
    "Fortinet devices under active exploitation, no patch available",
    "Known exploited vulnerability added for SharePoint",
    "0-day in MOVEit being actively targeted",
])
def test_something_being_exploited_now_reaches_the_queue(title):
    result = verdict(title)
    assert result.disposition == Disposition.ACTIONED, title
    # 0.85 with no estate vendor named, 0.95 with one - see the ranking tests
    # at the foot of this file. This asserted a flat 0.9 when the score did not
    # yet depend on whether the item had anything to do with us.
    assert result.score >= 0.85


def test_the_phrase_can_be_in_the_summary_not_only_the_title():
    """Vendor press puts the headline first and the detail second."""
    result = verdict("Advisory AA26-123A",
                     "The vendor confirms exploitation in the wild since March.")
    assert result.disposition == Disposition.ACTIONED


def test_the_reason_names_the_phrase_it_matched():
    """A raised row has to say why, or it is indistinguishable from a guess."""
    result = verdict("Chrome zero-day exploited in the wild")
    assert "zero-day" in result.reason or "exploited in the wild" in result.reason


# ------------------------------------------------- what must NOT be raised

@pytest.mark.parametrize("title", [
    "Threat report: UK legal sector",
    "Decrypting diversity: diversity and inclusion in cyber security",
    "ACD - The Sixth Year",
    "The near-term impact of AI on the cyber threat",
])
def test_ordinary_awareness_material_is_still_only_filed(title):
    assert verdict(title).disposition == Disposition.FILED


def test_severity_alone_is_not_exploitation():
    """The distinction the whole gate rests on. Every feed is full of criticals;
    "critical" says how bad it would be, not that it is happening."""
    assert verdict("Critical RCE rated 9.8 in some appliance").disposition \
        == Disposition.FILED
    assert verdict("Important: high severity flaw patched").disposition \
        == Disposition.FILED


# ------------------------------------------------------- the lane contract

def test_the_lane_still_cannot_drop_anything():
    """This is the lane that lost the breach story. Raising some items must not
    have given it a way to lose others."""
    for title in ("nothing relevant at all", "Critical RCE rated 9.8",
                  "CISA: actively exploited flaw"):
        assert verdict(title).disposition != Disposition.DROPPED


def test_a_raised_item_outranks_a_filed_one():
    """Score decides the caught tile's awareness slot and the queue's order."""
    assert verdict("actively exploited flaw").score > verdict("annual report").score


# --------------------------------------------------------------- the phrases

def test_the_phrase_list_is_explicit_and_lowercase():
    """Matched with a plain substring test, so a capitalised entry would never
    fire."""
    assert all(p == p.lower() and p.strip() == p for p in EXPLOITED_NOW)


def test_matching_is_case_insensitive():
    assert exploited_now("ACTIVELY EXPLOITED in the wild") is not None
    assert exploited_now("Actively Exploited") is not None


def test_no_phrase_matches_empty_or_missing_text():
    assert exploited_now("") is None
    assert exploited_now(None) is None


# ------------------------------------------- the estate changes rank, not verdict

ESTATE = {"Cisco", "Citrix", "CrowdStrike, Inc.", "Microsoft", "Linux"}


def sit(title, summary="", estate=ESTATE):
    return apply_gate("situational", GateContext(
        title=title, summary=summary, estate_vendors=estate,
        watchlist={}, watchlist_tiers={}))


def test_an_exploited_item_naming_something_we_run_outranks_one_that_does_not():
    """The lane could not tell these apart: it read only the words in the
    advisory, so "actively exploited, and you run it" and "actively exploited,
    somewhere else" scored the same and the page ordered them arbitrarily."""
    ours = sit("CISA: Cisco flaw under active exploitation")
    theirs = sit("CISA: SonicWall flaw under active exploitation")
    assert ours.disposition == theirs.disposition == Disposition.ACTIONED
    assert ours.score > theirs.score


def test_an_item_naming_nothing_of_ours_is_still_raised():
    """Somebody is being attacked with it. The estate changes the RANK, never
    the verdict - this lane raises on exploitation and drops nothing."""
    result = sit("SonicWall zero-day exploited in the wild")
    assert result.disposition == Disposition.ACTIONED


def test_naming_something_we_run_is_not_enough_to_be_raised():
    """A name is not an attack. It lifts the item above the material naming
    nothing of ours, and no further."""
    result = sit("Cisco announces quarterly results")
    assert result.disposition == Disposition.FILED
    assert result.score > sit("A report on diversity in cyber security").score


def test_the_reason_says_which_estate_vendor_it_named():
    assert "estate runs Cisco" in sit("Cisco flaw actively exploited").reason
    assert "estate runs Cisco" in sit("Cisco security advisory").reason


def test_the_lane_still_drops_nothing_whatever_the_estate_says():
    for title in ("Cisco flaw actively exploited", "Cisco quarterly results",
                  "an unrelated report about nothing"):
        assert sit(title).disposition != Disposition.DROPPED


def test_ranking_order_across_all_four_cases():
    exploited_ours = sit("Cisco flaw actively exploited").score
    exploited_theirs = sit("SonicWall flaw actively exploited").score
    named_ours = sit("Cisco releases a product update").score
    neither = sit("Annual diversity report").score
    assert exploited_ours > exploited_theirs > named_ours > neither
