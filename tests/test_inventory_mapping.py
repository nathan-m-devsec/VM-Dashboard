"""Mapping from a Rapid7 console asset to our rows.

Pure functions, no network. The properties here are the ones that decide
whether a finding comes out honest.
"""
from __future__ import annotations

from app.jobs import inventory
from app.models import Plane


def record(**over):
    base = {
        "id": 42,
        "hostName": "SRV-EXAMPLE",
        "osFingerprint": {
            "vendor": "Microsoft",
            "product": "Windows Server 2019 Standard Edition",
            "version": "1809",
            "family": "Windows",
        },
        "software": [
            {"vendor": "Apache", "product": "Log4j Core", "version": "2.14.1"},
            {"vendor": "Google", "product": "Chrome", "version": "152.0.7977.65"},
            {"vendor": "Microsoft", "product": ".NET Framework 4.6.2", "version": None},
        ],
        "history": [
            {"type": "AGENT-IMPORT", "date": "2026-09-01T06:00:00.000Z", "version": 1},
            {"type": "SCAN", "date": "2026-08-20T06:00:00.000Z", "version": 2},
        ],
    }
    base.update(over)
    return base


# ---------------------------------------------------------------- shape


def test_one_row_per_product_plus_the_operating_system():
    rows = inventory.asset_rows(record())
    products = {r["product"] for r in rows}
    assert "Log4j Core" in products
    assert "Chrome" in products
    # The OS becomes a row too, so OS-level CVEs resolve like any other product.
    assert any(r["vendor"] == "Microsoft" and "Windows Server" in r["product"] for r in rows)


def test_versions_are_carried_through_and_nulls_preserved():
    rows = {(r["product"], r["version"]) for r in inventory.asset_rows(record())}
    assert ("Log4j Core", "2.14.1") in rows
    # A package with no version must stay None, not become an empty string -
    # the resolver treats None as undecidable and "" would compare as a version.
    assert (".NET Framework 4.6.2", None) in rows


def test_every_row_shares_the_hosts_identity_and_coverage():
    rows = inventory.asset_rows(record())
    assert {r["hostname"] for r in rows} == {"SRV-EXAMPLE"}
    assert {r["source_system"] for r in rows} == {inventory.SOURCE_SYSTEM}


def test_duplicate_software_entries_collapse():
    dupe = record(software=[
        {"vendor": "Apache", "product": "Log4j Core", "version": "2.14.1"},
        {"vendor": "apache", "product": "log4j core", "version": "2.14.1"},
    ])
    rows = [r for r in inventory.asset_rows(dupe) if "Log4j" in r["product"]]
    assert len(rows) == 1


# ---------------------------------------------------------------- coverage evidence


def test_software_inventory_is_treated_as_authenticated_visibility():
    """A populated software array is the evidence that something authenticated looked."""
    assert all(r["credentialed_scan"] for r in inventory.asset_rows(record()))


def test_an_asset_with_no_software_is_not_claimed_as_covered():
    """The 4% with an empty array are a real blind spot, not a clean result."""
    rows = inventory.asset_rows(record(software=[]))
    assert rows, "the OS row should still exist"
    assert not any(r["credentialed_scan"] for r in rows)


def test_agent_presence_comes_from_history():
    assert all(r["agent_present"] for r in inventory.asset_rows(record()))
    scan_only = record(history=[{"type": "SCAN", "date": "2026-08-20T06:00:00.000Z"}])
    assert not any(r["agent_present"] for r in inventory.asset_rows(scan_only))


def test_last_scanned_is_the_most_recent_history_entry():
    rows = inventory.asset_rows(record())
    # 2026-09-01 is newer than 2026-08-20, and history is not ordered by date.
    assert rows[0]["last_scanned_at"].date().isoformat() == "2026-09-01"


def test_an_asset_with_no_history_has_no_scan_date():
    rows = inventory.asset_rows(record(history=[]))
    assert rows[0]["last_scanned_at"] is None


# ---------------------------------------------------------------- plane


def test_plane_defaults_to_corporate():
    assert all(r["plane"] == Plane.CORPORATE.value for r in inventory.asset_rows(record()))


def test_plane_index_moves_tagged_assets_to_the_product_plane():
    rows = inventory.asset_rows(record(), {42: Plane.PRODUCT.value})
    assert all(r["plane"] == Plane.PRODUCT.value for r in rows)


# ---------------------------------------------------------------- derived coverage


def test_coverage_claims_visibility_only_where_a_version_was_resolved():
    rows = [
        {"vendor": "Apache", "product": "Log4j Core", "version": "2.14.1"},
        {"vendor": "Apache", "product": "Log4j Core", "version": "2.17.0"},
        {"vendor": "Microsoft", "product": "Mystery App", "version": None},
    ]
    coverage = {(c["vendor"], c["product"]): c for c in inventory.derive_coverage(rows)}

    assert coverage[("Apache", "Log4j Core")]["can_fingerprint"] is True
    # Present but never versioned: we cannot claim to see it, so CONFIRMED_ABSENT
    # must stay unavailable for it.
    assert coverage[("Microsoft", "Mystery App")]["can_fingerprint"] is False


def test_coverage_records_the_evidence_in_its_note():
    rows = [{"vendor": "Apache", "product": "Log4j Core", "version": "2.14.1"}]
    note = inventory.derive_coverage(rows)[0]["notes"]
    assert "1 of 1" in note


def test_production_is_read_from_the_group_or_tag_name():
    """The prod asset groups and tags decide the plane."""
    for name in ("Prod - DemoApp", "Domain - prod.demoapp.example", "CORE - DEMOAPPPROD",
                 "VLAN - Example Region B - PRODUCTION", "VLAN - Example Region A - Shared Prod"):
        assert inventory.is_production_name(name), name
    # The example directory belongs to Workplace IT; non-prod and pre-prod are not production.
    for name in ("Demo Directory - Servers", "Non-Prod X", "Pre-prod", "nonprod web", "", None):
        assert not inventory.is_production_name(name), name
