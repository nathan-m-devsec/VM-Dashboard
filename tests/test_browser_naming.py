"""One browser under several names must get one verdict.

The console reports Chromium Edge as "Edge" on 725 hosts and "Microsoft Edge"
on 9 more, with identical version numbers - 152.0.4191.66 under both. They did
not match: "microsoftedge" against "edge" is a suffix hit at a 0.31 length
ratio, under the 0.5 gate. So the same browser on the same build got opposite
answers on every Edge advisory, decided by nothing but which name that host
happened to be recorded under.

Fixed by canonicalising the variants, NOT by loosening the ratio gate - that
gate is load-bearing. MICROSOFT.MICROSOFTEDGEDEVTOOLSCLIENT sits on 580 hosts
and BIG-IP Edge Client is an F5 VPN client; both must stay out, and a looser
ratio would let both in.

The other half of the contract: the variants collapse onto their OWN browser
and never onto each other. Chrome, Edge and Brave share an engine, not a
version line - Chromium 152 is Chrome 152.0.7977.65 and Edge 152.0.4191.62.
That relationship belongs to CHROMIUM_FAMILY and is judged on the major alone.
Collapsing them here would compare Edge's build against Chrome's and read the
difference as a version gap.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetView, CveView, _asset_verdict
from app.core.matching import is_chromium_family, product_key, products_match

NOW = datetime(2026, 9, 7)


# ------------------------------------------------- the same browser, one key

@pytest.mark.parametrize("name", ["Edge", "Microsoft Edge", "microsoft-edge-stable"])
def test_every_edge_spelling_reduces_to_one_key(name):
    assert product_key(name) == "edge"
    assert products_match(name, "edge")


@pytest.mark.parametrize("name", ["Chrome", "google-chrome-stable"])
def test_every_chrome_spelling_reduces_to_one_key(name):
    assert product_key(name) == "chrome"
    assert products_match(name, "chrome")


@pytest.mark.parametrize("name", ["Brave", "Brave Browser"])
def test_every_brave_spelling_reduces_to_one_key(name):
    assert product_key(name) == "brave"
    assert products_match(name, "brave")


def test_the_two_edge_names_agree_on_a_real_advisory():
    """The regression, in the shape it occurred: identical builds, one verdict."""
    cve = CveView(
        cve_id="CVE-2026-9001", vendor="microsoft", product="edge",
        fixed_versions=["152.0.4191.70"], cvss_score=8.0, affected_ranges=[],
    )

    def host(product):
        return AssetView(
            hostname="h", site="S", plane="corporate", vendor="Microsoft",
            product=product, version="152.0.4191.66", last_scanned_at=NOW,
            agent_present=True, credentialed_scan=True, assessed_for_vulns=True,
        )

    verdicts = {name: _asset_verdict(host(name), cve)
                for name in ("Edge", "Microsoft Edge", "microsoft-edge-stable")}
    assert len(set(verdicts.values())) == 1, verdicts
    assert verdicts["Edge"] is True


# ------------------------------------- siblings stay siblings, not the same

@pytest.mark.parametrize("a,b", [
    ("Chrome", "Edge"),
    ("Microsoft Edge", "Chrome"),
    ("Brave", "Edge"),
    ("Brave Browser", "google-chrome-stable"),
    ("Chromium", "Chrome"),
    ("Opera", "Chrome"),
])
def test_sibling_browsers_are_not_collapsed_into_one_product(a, b):
    """They share an engine, not a build number. Judged on the major instead."""
    assert not products_match(a, b)
    assert is_chromium_family(a) and is_chromium_family(b)


# --------------------------------------- what the ratio gate must keep out

@pytest.mark.parametrize("name", [
    "Microsoft.MicrosoftEdgeDevToolsClient",   # 580 hosts - devtools
    "MICROSOFT.MICROSOFTEDGEDEVTOOLSCLIENT",
    "EdgeUpdater",
    "BIG-IP Edge Client",
    "BIG-IP Edge Client Components (All Users)",
    "LastPass for Chrome",
    "Chrome Web Store Payments",
    "Chrome Remote Desktop Host",
    "Chrome Media Router",
    "WebEx Browser Extension for Chrome",
    "node-electron-to-chromium",
    "Opera Mail 1.0",
])
def test_things_that_are_not_browsers_stay_out(name):
    assert not products_match(name, "edge")
    assert not products_match(name, "chrome")
    assert not is_chromium_family(name)
