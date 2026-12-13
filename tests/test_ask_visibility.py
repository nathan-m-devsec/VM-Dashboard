"""What the AI can see of the dashboard itself.

Asked "are we vulnerable to RHSA-2026:85773?", it said it could not confirm --
while the Analyst page said CVE-2026-52935, one of that advisory's CVEs, was
VULNERABLE on 97 hosts. Its tools read Rapid7, the Intel page and the
inventory, but not the dashboard's own verdicts, not anything collected and
dropped, not the CVE record, and not how well the tools cover the estate.
Pinned here:
  - search_cves gives three views per CVE: Rapid7's, the dashboard's verdict
    (with the team's decision and who made it), and the CVE record;
  - analyst_findings searches the verdicts and lists decisions;
  - lookup_advisory finds a collected advisory by ID, dropped or not, with the
    reason and every CVE it covers;
  - coverage says what the tools cannot see, in placeholders only.
No test here talks to OpenAI.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import ask_ai, ask_tools, brief_facts as bf
from app.db import Base
from app.models import (Cve, EpssScore, Finding, Item, ItemCve, ItemDisposition, KevEntry,
                        Source)

NOW = datetime.now(timezone.utc)


class FakeCache:
    def __init__(self, data):
        self.data = data

    def load(self, name):
        return (NOW.isoformat(), self.data.get(name))


def days_ago(n):
    return (NOW - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%S")


@pytest.fixture
def box(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'v.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    rh = Source(name="Red Hat Security Data", lane="vendor_advisory", kind="api", url="https://x")
    s.add(rh)
    s.flush()
    adv = Item(source_id=rh.id, external_id="RHSA-2026:85773",
               title="RHSA-2026:85773 - Important - Kernel security update on Red Hat Enterprise Linux",
               summary="Red Hat published RHSA-2026:85773 covering 3 CVE(s).",
               url="https://access.redhat.com/errata/RHSA-2026:85773", content_hash="h1",
               cve_id="CVE-2026-52935", published_at=datetime(2026, 10, 20))
    s.add(adv)
    s.flush()
    s.add(ItemDisposition(item_id=adv.id, lane="vendor_advisory", disposition="dropped",
                          reason="Dropped by: vendor advisory lane - no host in the inventory runs this product"))
    for c in ("CVE-2026-52935", "CVE-2026-11111", "CVE-2026-22222"):
        s.add(ItemCve(item_id=adv.id, cve_id=c))
    s.add(Cve(cve_id="CVE-2026-52935", vendor="linux", product="linux kernel", cvss_score=7.8,
              description="In the Linux kernel, the following vulnerability has been resolved: xfrm.",
              published_at=datetime(2026, 6, 24), fixed_versions=["6.12.94", "6.18.36"]))
    s.add(EpssScore(cve_id="CVE-2026-52935", as_of_date=datetime(2026, 10, 19).date(),
                    score=0.0021, percentile=0.44))
    s.add(Finding(cve_id="CVE-2026-52935", plane="corporate", confidence="vulnerable",
                  asset_count=31, why="Inventory resolves 31 of 46 Linux Kernel hosts to a build "
                                      "below the fixed release.", recommended_action="Patch.",
                  score=0.6, state="accepted", state_by="Alex Analyst",
                  state_reason="Kernel rebuild scheduled for the November window",
                  state_at=datetime(2026, 10, 18), review_at=datetime(2026, 11, 30)))
    s.add(Finding(cve_id="CVE-2026-52935", plane="product", confidence="vulnerable",
                  asset_count=66, why="66 of 66 hosts below the fixed release.", score=0.63))
    s.add(Finding(cve_id="CVE-2021-44228", plane="corporate", confidence="confirmed_absent",
                  asset_count=0, why="No host runs an affected Log4j build.", score=0.1))
    s.add(Cve(cve_id="CVE-2021-44228", vendor="apache", product="log4j"))
    s.add(KevEntry(cve_id="CVE-2021-44228", source="cisa", date_added=datetime(2021, 12, 10).date()))
    s.commit()

    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache({
        "rapid7_assets": [
            {"host_name": "ACMEUK-LAP-DEMO-101", "os": "Microsoft Windows 11", "has_agent": True,
             "last_assessed": days_ago(1), "owner": "Workplace IT"},
            {"host_name": "ACMEUK-LAP-DEMO-102", "os": "Microsoft Windows 11", "has_agent": True,
             "last_assessed": days_ago(30), "owner": "Workplace IT"},
            {"host_name": "DEMO-DC-SOE-01", "os": "Windows Server 2019", "has_agent": False,
             "last_assessed": days_ago(2), "owner": "Billing"},
            {"host_name": "ACMEUK-LAP-DEMO-103", "os": "Microsoft Windows 11", "has_agent": True,
             "last_assessed": days_ago(1)},
        ],
        "ninja_devices": [
            {"name": "ACMEUK-LAP-DEMO-101", "node_class": "WINDOWS_WORKSTATION"},
            {"name": "ACMEUK-LAP-DEMO-900", "node_class": "WINDOWS_WORKSTATION"},   # Rapid7 cannot see it
        ],
        "freshservice_assets": [{"hostname": "ACMEUK-LAP-DEMO-103", "asset_state": "Retired"}],
        "ninja_patches": [],
    }), None))
    import sys

    from app.vm_mount import VM_DIR          # vm/'s flat modules, as bf._vm() would load them
    if str(VM_DIR) not in sys.path:
        monkeypatch.syspath_prepend(str(VM_DIR))
    import cve_lookup
    monkeypatch.setattr(cve_lookup, "sweep_lookup", lambda ids: {
        "swept_at": "2026-10-20T08:00", "results": [
            {"cve": c, "state": "not_in_sweep", "host_count": 0, "at_least": False,
             "checks": [], "hosts": []} for c in ids]})
    # Never the real console from a test. The default: the VPN is down.
    monkeypatch.setattr(cve_lookup, "live_lookup", lambda cve: {
        "cve": cve, "source": "live", "state": "unavailable",
        "reason": "The UK console is not reachable. Is the VPN connected?"})
    b = ask_tools.Toolbox(session=s, pack=bf.Pack(False))
    b._found = {}                       # no console sweep in these tests
    b._kinds = {"acmeuk-lap-demo-101": "endpoint", "acmeuk-lap-demo-102": "endpoint",
                "acmeuk-lap-demo-103": "endpoint", "demo-dc-soe-01": "server"}
    yield b
    s.close()


def section(out, name):
    return out["sections"][name]


def test_an_advisory_the_board_dropped_is_still_found_with_every_cve_it_covers(box):
    it = section(box.run("lookup_advisory", {"ids": ["RHSA-2026:85773"]}), "advisory_lookup")["items"][0]
    assert it["collected"] and it["on_the_board"].startswith("dropped")
    assert "no host in the inventory runs this product" in it["lanes"][0]["reason"]
    assert it["covers_cves"] == ["CVE-2026-11111", "CVE-2026-22222", "CVE-2026-52935"]


def test_a_cve_id_finds_the_advisories_that_name_it(box):
    items = section(box.run("lookup_advisory", {"ids": ["cve-2026-11111"]}), "advisory_lookup")["items"]
    assert items[0]["title"].startswith("RHSA-2026:85773")


def test_an_id_never_collected_says_so(box):
    it = section(box.run("lookup_advisory", {"ids": ["USN-0000-1"]}), "advisory_lookup")["items"][0]
    assert it["collected"] is False


def test_rapid7_checked_and_found_nothing_is_not_reported_as_no_check(box, monkeypatch):
    """The sweep holds only what Rapid7 reported; the live check (the CVE
    panel's) says whether it has checks at all."""
    import cve_lookup

    monkeypatch.setattr(cve_lookup, "live_lookup", lambda cve: {
        "cve": cve, "source": "live", "state": "not_found", "host_count": 0,
        "at_least": False, "hosts": [], "checks": [], "check_count": 3})
    it = section(box.run("search_cves", {"cves": ["CVE-2026-52935"]}), "cve_search")["items"][0]
    assert it["rapid7_state"].startswith("checked, not found: Rapid7 has 3 check(s)")


def test_when_the_live_check_cannot_run_both_possibilities_are_said(box):
    it = section(box.run("search_cves", {"cves": ["CVE-2026-52935"]}), "cve_search")["items"][0]
    assert "could not run" in it["rapid7_state"] and "VPN" in it["rapid7_state"]


def test_a_cve_search_gives_rapid7_the_dashboard_and_the_record(box):
    it = section(box.run("search_cves", {"cves": ["CVE-2026-52935"]}), "cve_search")["items"][0]
    assert it["rapid7_state"].startswith("not in the sweep")
    corporate, product = it["dashboard_verdict"]
    assert corporate["verdict"].startswith("vulnerable") and corporate["hosts"] == 31
    assert corporate["decision"] == "accepted" and corporate["decided_by"] == "Alex Analyst"
    assert corporate["review_by"] == "2026-11-30"
    assert product["hosts"] == 66 and product["decision"] == "none (open)"
    assert it["cve_record"]["cvss"] == 7.8 and it["cve_record"]["epss_probability"] == 0.0021
    assert it["cve_record"]["fixed_versions"] == ["6.12.94", "6.18.36"]


def test_a_cve_the_dashboard_does_not_track_says_so(box):
    it = section(box.run("search_cves", {"cves": ["CVE-2026-99999"]}), "cve_search")["items"][0]
    assert it["dashboard_verdict"].startswith("no dashboard finding")
    assert it["cve_record"].startswith("the dashboard holds no record")


def test_the_analyst_search_matches_products_and_lists_decisions(box):
    sec = section(box.run("analyst_findings", {"text": "kernel"}), "analyst_findings")
    assert sec["total_matching"] == 1 and sec["items"][0]["plane"] == "product"   # open only
    sec = section(box.run("analyst_findings", {"text": "kernel", "state": "any"}), "analyst_findings_2")
    assert sec["total_matching"] == 2
    sec = section(box.run("analyst_findings", {"text": "", "state": "accepted"}), "analyst_findings_3")
    assert [i["decided_by"] for i in sec["items"]] == ["Alex Analyst"]
    assert sec["items"][0]["reason"].startswith("Kernel rebuild")


def test_an_open_ended_analyst_search_asks_for_something_to_search(box):
    assert "Give a CVE" in box.run("analyst_findings", {"text": ""})["note"]


def test_coverage_names_the_blind_spots_in_placeholders_only(box):
    out = box.run("coverage", {"scope": "all"})
    got = {i["category"]: i["hosts"] for i in section(out, "coverage")["items"]}
    assert got["Rapid7 assets"] == 4
    assert got["Rapid7 scan-only (no agent)"] == 1
    assert got["no Rapid7 scan in 7 days"] == 1
    assert got["Windows/Mac endpoints NinjaOne is not managing"] == 1     # LAP102; LAP103 is retired
    assert got["seen by Rapid7 but retired in Freshservice"] == 1
    assert got["managed by NinjaOne but not seen by Rapid7"] == 1           # LAP900
    sent = json.dumps(out["sections"])
    assert "ACMEUK" not in sent and "DEMO-DC" not in sent


def test_one_hosts_details_say_how_well_it_is_seen(box):
    box.resolve_host = lambda token: "ACMEUK-LAP-DEMO-101"
    it = section(box.run("host_details", {"host": "HOST-1"}), "host")["items"][0]
    assert it["rapid7_agent"] == "agent" and it["managed_by_ninjaone"] is True
    assert it["rapid7_owner_team"] == "Workplace IT"


def test_the_model_is_told_what_each_new_view_is_for():
    for name in ("analyst_findings", "lookup_advisory", "coverage"):
        assert name in ask_tools.NAMES and name in ask_ai.SYSTEM
    assert "never pick one silently" in ask_ai.SYSTEM


def test_collection_keeps_every_cve_an_advisory_names_once(tmp_path):
    from app.collectors.base import RawItem
    from app.jobs.collect import _link_cves

    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    src = Source(name="Red Hat Security Data", lane="vendor_advisory", kind="api", url="https://x")
    s.add(src)
    s.flush()
    item = Item(source_id=src.id, external_id="RHSA-1", title="RHSA-1", content_hash="h")
    s.add(item)
    s.flush()
    raw = RawItem(external_id="RHSA-1", title="RHSA-1", cve_id="CVE-2026-1",
                  extra={"cves": ["CVE-2026-1", "cve-2026-2", "not-a-cve"]})
    _link_cves(s, item, raw)
    s.flush()
    _link_cves(s, item, raw)            # seen again on the next run
    s.flush()
    assert sorted(c for (c,) in s.query(ItemCve.cve_id).all()) == ["CVE-2026-1", "CVE-2026-2"]
