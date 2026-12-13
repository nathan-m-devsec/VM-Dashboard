"""Rapid7 asset groups: where each asset sits, and the product plane.

The console's asset groups are treated as the definition of where each asset
sits. A host is on the product plane when it is in a group, or carries a tag,
named for production (better to be safe than sorry); every other group is
shown as a chip so its home is visible at a glance. The example directory belongs
to Workplace IT, so its servers are corporate.
"""
from __future__ import annotations

import sys

from app.jobs import inventory
from app.vm_mount import VM_DIR

if str(VM_DIR) not in sys.path:
    sys.path.append(str(VM_DIR))
import rapid7_assets  # noqa: E402

GROUPS = [
    {"id": 1, "name": "Prod - DemoApp"},
    {"id": 2, "name": "VLAN - Example Region A - Shared Prod"},
    {"id": 3, "name": "Demo Directory - Servers"},
    {"id": 4, "name": "All Windows Servers"},
    {"id": 5, "name": "Non-Prod Web"},
]
# Group 2 spans two pages, to prove paging is followed.
GROUP_PAGES = {1: [[201]], 2: [[202], [203]], 3: [[204]], 4: [[201, 202, 204, 205]], 5: [[205]]}
TAGS = [{"id": 10, "name": "CORE - DEMOAPPPROD", "type": "custom"},
        {"id": 11, "name": "Demo Directory - Client", "type": "custom"}]
TAG_MEMBERS = {10: [204], 11: [205]}


class _Resp:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self._body


class _Client:
    def __init__(self, broken_group=None):
        self.broken_group = broken_group

    def get(self, path, **_):
        base, _, query = path.partition("?")
        params = dict(p.split("=") for p in query.split("&") if p)
        page = int(params.get("page", 0))
        parts = base.split("/")
        if base == "/api/3/asset_groups":
            return _Resp({"resources": GROUPS, "page": {"totalPages": 1}})
        if base.startswith("/api/3/asset_groups/"):
            gid = int(parts[4])
            if gid == self.broken_group:
                raise RuntimeError("403")
            pages = GROUP_PAGES[gid]
            return _Resp({"resources": pages[page], "page": {"totalPages": len(pages)}})
        if base == "/api/3/tags":
            return _Resp({"resources": TAGS})
        tag = int(parts[4])
        return _Resp({"resources": [{"id": i, "sources": []} for i in TAG_MEMBERS[tag]]})


class _Down:
    def get(self, path, **_):
        raise RuntimeError("console down")


def test_group_membership_is_read_across_pages():
    index, sizes = inventory.build_group_index(_Client())
    assert sizes["VLAN - Example Region A - Shared Prod"] == 2
    assert "VLAN - Example Region A - Shared Prod" in index[203]
    assert set(index[201]) == {"Prod - DemoApp", "All Windows Servers"}


def test_one_unreadable_group_is_skipped_and_an_unreadable_list_gives_nothing():
    index, sizes = inventory.build_group_index(_Client(broken_group=1))
    assert "Prod - DemoApp" not in sizes and "All Windows Servers" in sizes
    assert inventory.build_group_index(_Down()) == ({}, {})


def test_prod_groups_or_prod_tags_decide_the_plane():
    client = _Client()
    groups, _ = inventory.build_group_index(client)
    decided: list[str] = []
    plane = inventory.build_plane_index(client, groups, decided)
    product = inventory.Plane.PRODUCT.value
    # 201/202/203 by prod group; 204 is only in Demo Directory - Servers, but its
    # CORE - DEMOAPPPROD tag keeps it production.
    assert {a for a, p in plane.items() if p == product} == {201, 202, 203, 204}
    # 205: Non-Prod Web and Demo Directory - Client -- corporate.
    assert 205 not in plane
    assert decided == ["group: Prod - DemoApp", "group: VLAN - Example Region A - Shared Prod",
                       "tag: CORE - DEMOAPPPROD"]


def test_demo_directory_servers_alone_are_corporate():
    plane = inventory.build_plane_index(_Down(), {204: ["Demo Directory - Servers"]})
    assert plane == {}


def test_unreadable_tags_still_leave_the_prod_groups():
    plane = inventory.build_plane_index(_Down(), {201: ["Prod - DemoApp"]})
    assert plane == {201: inventory.Plane.PRODUCT.value}


def test_catch_all_and_issue_groups_are_not_chips_and_the_rest_go_smallest_first():
    groups = ["All Windows Servers", "Internal - All Assets", "Critical Issues",
              "Stale assets", "No owner tag", "Asset Risk Score > 10k",
              "Prod - DemoApp", "Domain - prod.demoapp.example", "Prod - DemoApp"]
    sizes = {"Prod - DemoApp": 40, "Domain - prod.demoapp.example": 300}
    assert rapid7_assets.where_it_sits(groups, sizes) == ["Prod - DemoApp", "Domain - prod.demoapp.example"]
    assert rapid7_assets.where_it_sits(None) == []


def test_the_asset_record_carries_its_groups_and_plane():
    rec = {"id": 201, "hostName": "demoapp-01", "vulnerabilities": {}, "history": []}
    out = inventory.exposure_record(rec, {}, {201: ["Prod - DemoApp", "All Windows Servers"]},
                                    {"Prod - DemoApp": 40}, {201: "product"})
    assert out["asset_groups"] == ["Prod - DemoApp"] and out["plane"] == "product"
    bare = inventory.exposure_record(rec, {})
    assert bare["asset_groups"] == [] and bare["plane"] == "corporate"


def test_a_merged_machine_keeps_every_records_groups_and_stays_product():
    hw = [{"id": "HW-9", "source": "CSPRODUCT"}]
    old = {"host_name": "lap9", "identifiers": hw, "risk_score": 900, "last_assessed": "2026-11-19T07:00:00Z",
           "asset_groups": ["Prod - DemoApp"], "plane": "product"}
    new = {"host_name": "lap9", "identifiers": hw, "risk_score": 10, "last_assessed": "2026-11-19T08:00:00Z",
           "asset_groups": ["Domain - prod.demoapp.example"], "plane": "corporate"}
    [one], merged = rapid7_assets.one_per_machine([old, new])
    assert merged == 1 and one["plane"] == "product"
    assert set(one["asset_groups"]) == {"Prod - DemoApp", "Domain - prod.demoapp.example"}


def test_exposure_matches_retired_by_short_name_and_can_show_only_those():
    """Rapid7 holds host.domain.local where Freshservice holds the bare name:
    an exact match found none of the retired machines."""
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "app/templates/vm/exposure.html").read_text(encoding="utf-8")
    assert "fsState[shortName(a.host_name)]" in page
    assert "String(a.hostname).toLowerCase()" not in page
    assert 'data-v="retired"' in page and "filters.lens === 'retired'" in page
    # Plane and group share one select, so the toolbar stays one line.
    assert 'id="plane"' not in page and "plane:product" in page
