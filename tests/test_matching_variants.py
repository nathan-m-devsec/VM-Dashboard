"""Two identity bugs the Rapid7 cross-check found.

1. by_product returned early on an exact product-name match, hiding every
   near-name variant behind it. Apache ships "Log4j" 1.2.x and "Log4j Core" 2.x;
   an exact hit on "log4j" answered with the harmless 1.2 rows, so Log4Shell
   read CONFIRMED_ABSENT while vulnerable 2.8/2.13 builds sat on the same hosts.

2. The estate counted hosts by hostname, which assumed a hostname names one
   machine. Six EC2 instances shared one, and their software was pooled.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetIndex, AssetView, CveView, _asset_verdict
from app.jobs.inventory import _disambiguate_hostnames


def asset(product, version, hostname="host-1", vendor="Apache"):
    return AssetView(
        hostname=hostname, site="UK", plane="corporate", vendor=vendor,
        product=product, version=version, last_scanned_at=datetime(2026, 9, 1),
        agent_present=True, credentialed_scan=True,
    )


# ------------------------------------------------- 1. variants behind a name


def test_an_exact_match_no_longer_hides_variants():
    index = AssetIndex([asset("Log4j", "1.2.17"), asset("Log4j Core", "2.13.2")])
    found = {(a.product, a.version) for a in index.by_product("apache", "log4j")}
    assert ("Log4j Core", "2.13.2") in found
    assert ("Log4j", "1.2.17") in found


def test_the_union_does_not_duplicate_rows():
    index = AssetIndex([asset("Log4j", "1.2.17"), asset("Log4j Core", "2.13.2")])
    found = index.by_product("apache", "log4j")
    assert len(found) == len(set(found))


def test_log4shell_is_no_longer_absent_when_a_vulnerable_build_is_present():
    """The exact case: patched 2.17 and vulnerable 2.13 on the same host."""
    log4shell = CveView(
        cve_id="CVE-2021-44228", vendor="apache", product="log4j",
        fixed_versions=["2.3.1", "2.12.2", "2.15.0"],
        affected_ranges=[{
            "vendor": "apache", "product": "log4j", "version": None,
            "start_including": "2.0.1", "start_excluding": None,
            "end_including": None, "end_excluding": "2.15.0",
        }],
    )
    index = AssetIndex([
        asset("Log4j", "1.2.17"),
        asset("Log4j Core", "2.17.1"),
        asset("Log4j Core", "2.13.2"),
    ])
    matches = index.by_product("apache", "log4j")
    assert any(_asset_verdict(a, log4shell) is True for a in matches), (
        "a vulnerable Log4j Core build is present but nothing was judged vulnerable"
    )


def test_a_vendor_only_match_still_works():
    """The fallback that existed before must not be lost."""
    index = AssetIndex([asset("Tomcat", "9.0.1")])
    assert index.by_product("apache", "tomcat")


def test_an_unrelated_product_is_still_excluded():
    """Widening what is considered must not widen what counts as a match."""
    index = AssetIndex([asset("Kafka", "3.1.0")])
    assert index.by_product("apache", "log4j") == []


def test_a_missing_vendor_matches_nothing():
    index = AssetIndex([asset("Log4j Core", "2.13.2")])
    assert index.by_product(None, "log4j") == []


# ------------------------------------------- 2. one hostname, one machine


def test_a_hostname_on_two_addresses_is_two_machines():
    rows, split = _disambiguate_hostnames([
        {"hostname": "DEMO-CLOUD-WEB", "ip_address": "10.0.0.1"},
        {"hostname": "DEMO-CLOUD-WEB", "ip_address": "10.0.0.2"},
    ])
    assert split == 1
    assert {r["hostname"] for r in rows} == {
        "DEMO-CLOUD-WEB (10.0.0.1)", "DEMO-CLOUD-WEB (10.0.0.2)"}


def test_the_same_machine_seen_twice_stays_one_machine():
    """Agent record plus network-scan record share an address. Splitting those
    would double-count the estate, which is the bug in the other direction."""
    rows, split = _disambiguate_hostnames([
        {"hostname": "ACME-LAP-DEMO-1", "ip_address": "10.0.0.9"},
        {"hostname": "ACME-LAP-DEMO-1", "ip_address": "10.0.0.9"},
    ])
    assert split == 0
    assert {r["hostname"] for r in rows} == {"ACME-LAP-DEMO-1"}


def test_a_host_with_no_address_is_left_alone():
    """A missing address must never rename or drop a host."""
    rows, split = _disambiguate_hostnames([{"hostname": "NO-IP", "ip_address": None}])
    assert split == 0
    assert rows[0]["hostname"] == "NO-IP"


def test_the_address_stays_visible_in_the_name():
    """The split name has to say which machine it is, or it is just noise."""
    rows, _ = _disambiguate_hostnames([
        {"hostname": "H", "ip_address": "10.1.2.3"},
        {"hostname": "H", "ip_address": "10.1.2.4"},
    ])
    assert any("10.1.2.3" in r["hostname"] for r in rows)


def test_split_names_stay_inside_the_column_width():
    long_name = "a" * 118
    rows, _ = _disambiguate_hostnames([
        {"hostname": long_name, "ip_address": "10.0.0.1"},
        {"hostname": long_name, "ip_address": "10.0.0.2"},
    ])
    assert all(len(r["hostname"]) <= 120 for r in rows)


def test_untouched_hostnames_are_not_rewritten():
    rows, split = _disambiguate_hostnames([
        {"hostname": "A", "ip_address": "10.0.0.1"},
        {"hostname": "B", "ip_address": "10.0.0.2"},
    ])
    assert split == 0
    assert [r["hostname"] for r in rows] == ["A", "B"]
