"""The news gate could not see the estate.

`relevance_score` scored `asset_match_count`, which only fires when a COLLECTOR
supplied a vendor and product. News feeds never do. So a headline reading
"Critical Cisco Nexus 9000 Flaw" scored nothing for Cisco while 427 hosts here
run it, and general_news - the only lane allowed to drop - dropped it. 94 items
were kept by no lane at all.

`estate_vendors` was already on GateContext and already populated on every run.
Nothing read it.

Two decisions worth recording, because both were measured rather than assumed:

VENDORS, NOT PRODUCTS. Matching the 4,911 estate product names on >=3 hosts was
tried and rejected: the estate contains real products called "Network",
"patch", "Install" and "Pages", which match ordinary prose, plus "Windows" and
"Chrome" which match half the security press.

AN ESTATE MATCH ALONE DOES NOT CLEAR THE BAR. It scores 0.30 against a 0.35
threshold, so it needs one more signal. Letting it clear on its own would admit
22 more items, 13 of them AI-industry news like "OpenAI confirms ChatGPT
outage" - the estate runs those vendors, which does not make an outage a threat.
"""
from __future__ import annotations

import pytest

from app.core.lanes import (ESTATE_STOP_NAMES, GateContext, HIGH_SIGNAL,
                            RELEVANCE_THRESHOLD, apply_gate, estate_hit,
                            estate_names, exploited_now, relevance_score)
from app.models import Disposition

ESTATE = {"Cisco", "Citrix", "CrowdStrike, Inc.", "Dropbox", "Red Hat",
          "Microsoft", "Linux", "Git", "PostgreSQL Global Development Group"}


def ctx(title, summary="", **kw):
    kw.setdefault("estate_vendors", ESTATE)
    kw.setdefault("watchlist", {})
    kw.setdefault("watchlist_tiers", {})
    return GateContext(title=title, summary=summary, **kw)


# ------------------------------------------------------------ which names

def test_short_names_are_not_matchable():
    """"Git" is a real product on real hosts and a word in ordinary sentences."""
    assert "Git" not in estate_names(ESTATE)


def test_names_everything_here_carries_are_excluded():
    """An article saying "Microsoft" tells us nothing - everything is Microsoft."""
    assert "Microsoft" not in estate_names(ESTATE)
    assert "Linux" not in estate_names(ESTATE)
    for name in ESTATE_STOP_NAMES:
        assert name == name.lower()


def test_a_corporate_suffix_is_trimmed():
    """A headline says CrowdStrike, never "CrowdStrike, Inc."."""
    assert "CrowdStrike" in estate_names(ESTATE)


@pytest.mark.parametrize("text,expected", [
    ("critical cisco nexus 9000 flaw lets attackers run code", "Cisco"),
    ("critical citrix netscaler auth bypass now leveraged in attacks", "Citrix"),
    ("dropbox accounts breached through lenovo email verification flaw", "Dropbox"),
    ("a story about nothing in particular", None),
    ("microsoft teams fails to launch on arm pcs", None),
])
def test_estate_hit(text, expected):
    assert estate_hit(text, ESTATE) == expected


def test_the_vendor_named_first_wins_not_the_first_alphabetically():
    """A Linux kernel TCP flaw that "affects Ubuntu, Red Hat" must not be tagged
    "estate runs Anthropic" just because the summary says Anthropic's model wrote
    the exploit and "Anthropic" sorts before "Red Hat"."""
    text = ("Linux Kernel TCP Flaw With 9.8 CVSS Score Affects Ubuntu, Red Hat and "
            "Other Distributions\nA flaw in the Linux kernel's TCP code ... "
            "Anthropic said on October 27 that its AI model wrote an exploit")
    assert estate_hit(text, ["Anthropic", "Red Hat, Inc.", "Linux"]) == "Red Hat"


# --------------------------------------------------------- what it scores

def test_naming_an_estate_vendor_is_worth_something():
    score, hits = relevance_score(ctx("Critical Cisco Nexus 9000 Flaw"))
    assert any("estate runs Cisco" in h for h in hits)
    assert score >= 0.30


def test_an_estate_match_alone_does_not_clear_the_threshold():
    """Measured: letting it clear on its own admits 13 AI-industry stories."""
    score, _ = relevance_score(ctx("Cisco announces quarterly results"))
    assert score < RELEVANCE_THRESHOLD


def test_an_estate_match_plus_one_real_signal_is_kept():
    result = apply_gate("general_news", ctx(
        "Critical Cisco Nexus 9000 Flaw Lets Unauthenticated Remote Attackers Run Code",
        cve_id="CVE-2026-20212"))
    assert result.disposition != Disposition.DROPPED


def test_the_regression_in_the_shape_it_happened():
    """Dropped by every lane before this; actioned now."""
    result = apply_gate("general_news", ctx(
        "Critical Citrix NetScaler auth bypass now leveraged in attacks",
        cve_id="CVE-2026-19490"))
    assert result.disposition == Disposition.ACTIONED
    assert "estate runs Citrix" in result.reason


# ------------------------------------------- one exploitation vocabulary

@pytest.mark.parametrize("phrase", [
    "actively exploited", "exploited in the wild", "zero-day",
    "emergency directive", "leveraged in attacks", "exploited to take over",
])
def test_the_two_lanes_share_one_vocabulary(phrase):
    """HIGH_SIGNAL held four phrases and EXPLOITED_NOW twelve - two lists
    meaning the same thing, drifting apart. Neither had the two that mattered."""
    assert phrase in HIGH_SIGNAL


def test_every_situational_phrase_is_also_high_signal_for_news():
    from app.core.lanes import EXPLOITED_NOW
    assert set(EXPLOITED_NOW) <= set(HIGH_SIGNAL)


def test_exploitation_language_is_scored_higher_than_severity():
    exploited, _ = relevance_score(ctx("Flaw leveraged in attacks against Cisco"))
    severe, _ = relevance_score(ctx("Critical severity 9.8 flaw in Cisco gear"))
    assert exploited > severe
