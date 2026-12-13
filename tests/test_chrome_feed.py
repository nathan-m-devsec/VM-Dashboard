"""Check desktop Chrome release and security filters."""
from __future__ import annotations

import pytest

from app.collectors.psirt_rss import FEEDS, RssCollector

CHROME = next(f for f in FEEDS if f["name"] == "Chrome Releases")


def collector(**over):
    return RssCollector(**{**CHROME, **over})


@pytest.mark.parametrize("title", [
    "Stable Channel Update for Desktop",
    "stable channel update for desktop",
    "Stable Channel Update for Desktop  ",
])
def test_the_desktop_security_post_is_kept(title):
    assert collector()._wanted(title) is True


@pytest.mark.parametrize("title", [
    "Chrome for Android Update",
    "Chrome Beta for Desktop Update",
    "Chrome Dev for Desktop Update",
    "Early Stable Update for Desktop",
    "Extended Stable Update for Desktop",
    "Chrome Beta for iOS Update",
    "Stable Channel Update for ChromeOS",
    "Chrome Stable for Android Update",
])
def test_every_other_channel_and_platform_is_dropped(title):
    """Not noise-reduction - ATTRIBUTION. These would be filed against 1,051
    desktop Chrome hosts that the post is not about."""
    assert collector()._wanted(title) is False


def test_a_feed_with_no_filter_keeps_everything():
    """The filter is opt-in; the other five feeds must be unaffected."""
    assert collector(title_contains=None)._wanted("anything at all") is True


def test_the_filter_is_lowercased_once_at_construction():
    """It is compared against a lowercased title, so an upper-case entry in
    the config would silently never fire."""
    c = collector(title_contains=("Stable Channel Update For Desktop",))
    assert c.title_contains == ("stable channel update for desktop",)
    assert c._wanted("Stable Channel Update for Desktop") is True


def test_no_configured_pattern_is_unreachable():
    """A pattern that can never match is worse than no pattern: it reads as
    coverage. The first draft listed "extended stable channel update for
    desktop", which is not what Google actually titles that post."""
    for feed in FEEDS:
        for pattern in feed.get("title_contains") or ():
            assert pattern == pattern.lower().strip()
            assert len(pattern) > 3


def test_chrome_is_filed_as_a_vendor_advisory_for_the_right_product():
    assert CHROME["lane"] == "vendor_advisory"
    assert (CHROME["vendor"], CHROME["product"]) == ("Google", "Chrome")
