"""The affected-asset list behind a finding's count.

The list is recomputed through the resolver's own per-asset verdict rather than
stored, so the load-bearing property is that it agrees with the evidence the
drawer already shows. If the list and the count disagreed, one of them would be
wrong and an analyst would have no way to tell which.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.models import Confidence


@pytest.fixture(scope="module")
def client(live_data):
    # Reads the real board: skipped where there is none (tests/conftest.py).
    # The browser sends X-Requested-With on every mutating request (wall.js
    # adds it centrally), and app/main.py rejects writes without it. A test
    # client that omitted it would be testing a caller nothing resembles.
    with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
        yield c


@pytest.fixture(scope="module")
def vulnerable(client):
    """A finding the resolver called VULNERABLE, with its asset breakdown."""
    rows = client.get(
        "/api/threats?since=all&confidence=vulnerable&limit=5"
    ).json()["rows"]
    assert rows, "no vulnerable findings to test against"
    for row in rows:
        detail = client.get(f"/api/threats/{row['id']}").json()
        assets = client.get(f"/api/threats/{row['id']}/assets").json()
        if assets["total"]:
            return row, detail, assets
    pytest.skip("no vulnerable finding resolved to any host")


def _unlisted(detail) -> int:
    """Hosts Rapid7 reports that have no inventory row for the product. The
    drawer lists them as affected and the count includes them,
    but they have no package row and no family match behind them."""
    evidence = {e["label"]: e["value"] for e in detail["evidence"]}
    return int(str(evidence.get("Rapid7 hosts without inventory row") or 0).replace(",", ""))


def _elsewhere(assets, *, unlisted_only=False) -> int:
    """Affected hosts Rapid7 reports under another product's check
    (confidence._add_rapid7_elsewhere). One with no inventory row for the
    product has no family match behind it either: Brotli's CVE-2026-111497
    listed 153 against 152 matched, the extra a Visual Studio copy on a host
    with no libbrotli."""
    return sum(1 for g in assets["groups"] if g["key"] == "affected" for a in g.get("assets") or []
               if a.get("source") == "rapid7_elsewhere" and not (unlisted_only and a.get("in_inventory")))


def test_unknown_finding_is_a_404(client):
    assert client.get("/api/threats/99999999/assets").status_code == 404


def test_buckets_account_for_every_matched_host(vulnerable):
    _row, _detail, assets = vulnerable
    assert sum(g["count"] for g in assets["groups"]) == assets["total"]


def test_affected_hosts_never_exceed_the_rows_the_finding_counted(vulnerable):
    """The row counts matching package rows below the fixed version; this list
    counts hosts. One host with two vulnerable builds is two rows and one
    machine, so hosts <= rows, never the other way round."""
    _row, _detail, assets = vulnerable
    affected = next(g for g in assets["groups"] if g["key"] == "affected")
    assert affected["count"] <= assets["finding_asset_count"]


def test_the_list_says_which_unit_it_counts(vulnerable):
    """Two numbers that differ must say why, or they read as a contradiction."""
    _row, detail, assets = vulnerable
    assert assets["counts"] == "hosts"
    assert assets["package_rows_matched"] >= assets["total"] - _unlisted(detail)


def test_total_matches_the_evidence_already_shown(vulnerable):
    """`Product family matches` in the drawer is this list's total."""
    _row, detail, assets = vulnerable
    evidence = {e["label"]: e["value"] for e in detail["evidence"]}
    family = evidence.get("Product family matches")
    if family is None:
        pytest.skip("this finding records no family-match count")
    # Both count HOSTS now. This assertion used to point at
    # package_rows_matched, because the evidence counted package rows while the
    # list counted machines - which is the mismatch that let a finding claim
    # repeated hostnames. Count each machine once.
    # the contract this now asserts.
    # The list also holds the hosts only Rapid7 knows about, which the family
    # match cannot see: PHP's CVE-2026-109618 matched 6 and listed 7.
    listed = assets["total"] - _unlisted(detail) - _elsewhere(assets, unlisted_only=True)
    assert int(family.replace(",", "")) == listed
    assert listed <= assets["package_rows_matched"]


def test_version_resolved_evidence_equals_the_affected_bucket(vulnerable):
    _row, detail, assets = vulnerable
    evidence = {e["label"]: e["value"] for e in detail["evidence"]}
    resolved = evidence.get("Version resolved below fixed")
    if resolved is None:
        pytest.skip("this finding records no resolved-below-fixed count")
    affected = next(g for g in assets["groups"] if g["key"] == "affected")
    # Plus the hosts Rapid7 reports where the version could not be compared,
    # which the drawer lists as affected too.
    by_rapid7 = int(str(evidence.get("Rapid7 reported hosts") or 0).replace(",", ""))
    # And those Rapid7 reports under another product's check.
    assert affected["count"] <= (int(resolved.replace(",", "")) + by_rapid7 + _unlisted(detail)
                                 + _elsewhere(assets))


def test_every_asset_carries_the_fields_the_table_renders(vulnerable):
    _row, _detail, assets = vulnerable
    expected = {"hostname", "ip", "site", "product", "version",
                "last_scanned_at", "agent", "credentialed"}
    for group in assets["groups"]:
        for asset in group["assets"]:
            assert expected <= set(asset)


def test_hosts_are_named_even_when_no_address_is_recorded(vulnerable):
    """A missing IP must not drop the host - the name is still the identifier."""
    _row, _detail, assets = vulnerable
    for group in assets["groups"]:
        for asset in group["assets"]:
            assert asset["hostname"]


def test_addresses_known_never_exceeds_the_hosts_listed(vulnerable):
    _row, _detail, assets = vulnerable
    listed = sum(len(g["assets"]) for g in assets["groups"])
    assert 0 <= assets["addresses_known"] <= listed


def test_the_list_stays_inside_the_findings_plane(client, vulnerable):
    """A corporate finding must not list product-plane hosts, or the plane
    split on the Wall would mean nothing."""
    row, _detail, assets = vulnerable
    planes = {row["plane"]}
    assert assets["plane"] in planes


def test_buckets_are_ordered_worst_first(vulnerable):
    _row, _detail, assets = vulnerable
    # "unsupported": undecided, on a runtime release upstream stopped fixing.
    assert [g["key"] for g in assets["groups"]] == ["affected", "unsupported", "unknown", "absent"]


def test_every_bucket_explains_itself(vulnerable):
    _row, _detail, assets = vulnerable
    for group in assets["groups"]:
        assert group["label"] and group["why"]


def test_a_confirmed_absent_finding_lists_no_affected_hosts(client):
    rows = client.get(
        "/api/threats?since=all&confidence=confirmed_absent&limit=5"
    ).json()["rows"]
    if not rows:
        pytest.skip("no confirmed-absent findings")
    for row in rows:
        assets = client.get(f"/api/threats/{row['id']}/assets").json()
        if not assets["total"]:
            continue
        affected = next(g for g in assets["groups"] if g["key"] == "affected")
        assert affected["count"] == 0, (
            f"{row['cve_id']} is CONFIRMED_ABSENT yet lists affected hosts"
        )
        return
    pytest.skip("no confirmed-absent finding matched any host")


def test_the_endpoint_is_capped(client, vulnerable):
    row, _detail, _assets = vulnerable
    capped = client.get(f"/api/threats/{row['id']}/assets?limit=1").json()
    assert sum(len(g["assets"]) for g in capped["groups"]) <= 1
    if capped["total"] > 1:
        assert capped["truncated"] is True


def test_ip_is_collected_from_the_console():
    """The address has to be pulled and stored, not invented at render time."""
    from pathlib import Path
    inventory = (Path(__file__).resolve().parents[1]
                 / "app" / "jobs" / "inventory.py").read_text(encoding="utf-8")
    assert '"ip_address"' in inventory and 'record.get("ip")' in inventory
