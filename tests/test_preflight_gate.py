"""The gate that refuses to collect against a partial view of the estate.

The check is right and must stay: a Rapid7 User-level account that has lost a
site grant returns HTTP 200 with fewer assets and no error, so a silent partial
sweep would under-report the estate while the board said it had looked.

What must not happen is bad arithmetic. Demanding EXACTLY the expected asset
count means the first decommissioned laptop (600 -> 590) stops collection with
a message telling the operator to widen a site grant that is fine.
"""
from __future__ import annotations

import httpx
import pytest

from app.collectors import rapid7
from app.collectors.rapid7 import (
    ASSET_FLOOR_RATIO, EXPECTED_ASSETS, EXPECTED_SITES, Rapid7ConfigError, preflight,
)


class FakeConsole:
    """Answers only the four paths preflight asks for."""

    def __init__(self, assets: int, sites: int):
        self.assets, self.sites = assets, sites

    def get(self, path: str):
        if path.startswith("/api/3/assets"):
            body, code = {"page": {"totalResources": self.assets}}, 200
        elif path.startswith("/api/3/sites"):
            body, code = {"page": {"totalResources": self.sites}}, 200
        else:
            body, code = {}, 404  # admin endpoints: denied, as intended
        return httpx.Response(code, json=body, request=httpx.Request("GET", "https://c" + path))


def report(assets, sites, strict=False):
    return preflight(FakeConsole(assets, sites), strict=strict)


# ------------------------------------------------------------ ordinary churn


def test_a_decommissioned_machine_does_not_stop_collection():
    """One retired laptop: 600 -> 590."""
    assert report(EXPECTED_ASSETS - 10, EXPECTED_SITES)["full_visibility"] is True
    report(EXPECTED_ASSETS - 10, EXPECTED_SITES, strict=True)  # must not raise


def test_a_growing_estate_is_fine():
    assert report(EXPECTED_ASSETS + 200, EXPECTED_SITES)["full_visibility"] is True


def test_a_newly_added_site_is_noted_not_refused():
    """Someone adding a site to the console is not a loss of visibility."""
    assert report(EXPECTED_ASSETS, EXPECTED_SITES + 1)["full_visibility"] is True


# --------------------------------------------------------- a lost site grant


def test_losing_a_site_stops_the_run_even_with_the_assets_intact():
    """A grant is site-shaped. Losing "Demo External - Hosting" costs 30 assets -
    only 5% - so the asset floor would wave it through. The exact site count is
    what catches it."""
    r = report(EXPECTED_ASSETS - 30, EXPECTED_SITES - 1)
    assert r["full_visibility"] is False
    with pytest.raises(Rapid7ConfigError):
        report(EXPECTED_ASSETS - 30, EXPECTED_SITES - 1, strict=True)


def test_losing_the_agent_site_trips_the_asset_floor():
    """Most assets sit in one site; losing it is unmissable."""
    with pytest.raises(Rapid7ConfigError):
        report(26, EXPECTED_SITES, strict=True)


def test_a_drop_just_below_the_floor_is_refused():
    floor = int(EXPECTED_ASSETS * ASSET_FLOOR_RATIO)
    assert report(floor, EXPECTED_SITES)["full_visibility"] is True
    assert report(floor - 1, EXPECTED_SITES)["full_visibility"] is False


def test_an_unreadable_count_is_never_read_as_success():
    """total() returns None on a non-200. None must not compare its way past
    the floor."""
    assert report(None, EXPECTED_SITES)["full_visibility"] is False
    assert report(EXPECTED_ASSETS, None)["full_visibility"] is False


def test_the_floor_leaves_real_room_but_not_unlimited_room():
    assert 0.5 < ASSET_FLOOR_RATIO < 1.0


def test_the_refusal_says_what_was_actually_seen():
    with pytest.raises(Rapid7ConfigError) as exc:
        report(10, 1, strict=True)
    assert "10 asset" in str(exc.value) and "1 site" in str(exc.value)
