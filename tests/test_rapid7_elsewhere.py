"""Rapid7's reports under another product's check, and the copies of a
library other software carries.

Node2Shell (CVE-2026-111497, on VulnCheck KEV) is a flaw in
Brotli. The board counted 68 hosts, all Linux libbrotli packages, and said
"Rapid7's own check reports it on none of them". Rapid7 reported it on 67 other
hosts, under its Node.js and Visual Studio checks; the inventory listed 87
hosts on a Node.js release the 21 Oct security release fixes, and 96 of its 206
Node.js rows were filed under "Node.js Foundation", a vendor no Node.js CVE
matched. The same rule hid Spring4Shell (287 hosts reported under "spring",
board 0) and 21,196 host/CVE pairs over 447 CVEs in all.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import bundled_copies, scanner_reports
from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, recommended_action, resolve, why_text)
from app.core.matching import vendor_key
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.jobs import collect
from app.jobs.reconcile import _same_product
from app.jobs.resolve import _asset_count
from app.models import Asset, Cve, Finding
from app.routes import threats

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
BROTLI_ID = "CVE-2026-111497"
DISTRO = [{"vendor": "Ubuntu", "product": "libbrotli1", "platform": "ubuntu:22.04",
           "end_excluding": "1.0.9-2ubuntu0.1"}]
BROTLI = CveView(cve_id=BROTLI_ID, vendor="Google", product="brotli", fixed_versions=[],
                 affected_ranges=DISTRO, cvss_score=8.1)
NODE = bundled_copies.ranges_by_cve()[BROTLI_ID]
BROTLI_AND_NODE = CveView(cve_id=BROTLI_ID, vendor="Google", product="brotli", fixed_versions=[],
                          affected_ranges=DISTRO + NODE, cvss_score=8.1)
SPRING = CveView(cve_id="CVE-2022-22965", vendor="vmware", product="spring framework",
                 fixed_versions=["5.3.18"], cvss_score=9.8,
                 affected_ranges=[{"vendor": "vmware", "product": "spring framework",
                                   "end_excluding": "5.3.18"}])
ANYCONNECT = CveView(cve_id="CVE-2026-76462", vendor="Cisco",
                     product="Cisco Secure Client - AnyConnect VPN", fixed_versions=["5.1.13"],
                     cvss_score=5.5, affected_ranges=[{"vendor": "Cisco",
                                                       "product": "Cisco Secure Client - AnyConnect VPN",
                                                       "end_excluding": "5.1.13"}])


def row(name, vendor, product, version, plane="corporate", os="Ubuntu Linux 22.04"):
    return AssetView(hostname=name, site="UK", plane=plane, vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os)


def reports(cve_id, by_host):
    return ScannerReports({(h, cve_id): set(ps) for h, ps in by_host.items()}, NOW)


# The Brotli estate: one Linux host below Ubuntu's fix, one patched with a
# Node.js below Node's fix, a Windows laptop with Node.js and Visual Studio,
# and one with nothing the inventory relates to Brotli.
ESTATE = [
    row("ubu-old", "Ubuntu", "libbrotli1", "1.0.9-2build6"),
    row("ubu-new", "Ubuntu", "libbrotli1", "1.0.9-2ubuntu0.1"),
    row("ubu-new", "Node.js Foundation", "Node.js", "24.17.0"),
    row("acmeuk-lap-demo-1", "Node.js", "Node.js", "24.21.0", os="Microsoft Windows 11"),
    row("acmeuk-lap-demo-2", "Microsoft", "Microsoft Edge", "141.0.1", os="Microsoft Windows 11"),
]
SEEN = {"ubu-new": {"nodejs"}, "acmeuk-lap-demo-1": {"nodejs", "microsoft-visual_studio"},
        "acmeuk-lap-demo-2": {"microsoft-visual_studio"}}


# ------------------------------------------------ Rapid7 under another name

def test_reports_under_another_products_check_are_found():
    where = reports(BROTLI_ID, {**SEEN, "ubu-old": {None}}).elsewhere(BROTLI)
    assert where == {"ubu-new": {"nodejs"}, "acmeuk-lap-demo-1": {"nodejs", "microsoft-visual_studio"},
                     "acmeuk-lap-demo-2": {"microsoft-visual_studio"}}
    # With Node.js's own ranges on the CVE, its check is the same claim as ours.
    assert _same_product(BROTLI_AND_NODE, "nodejs")
    assert reports(BROTLI_ID, SEEN).elsewhere(BROTLI_AND_NODE) == {
        "acmeuk-lap-demo-1": {"microsoft-visual_studio"}, "acmeuk-lap-demo-2": {"microsoft-visual_studio"}}


def test_every_host_rapid7_finds_it_on_is_counted_once():
    state, ev = resolve(BROTLI, AssetIndex(ESTATE), CoverageIndex([]),
                        reports=reports(BROTLI_ID, SEEN))
    assert state is Confidence.VULNERABLE
    # ubu-old by version; ubu-new (cleared by its libbrotli1, but Rapid7 finds
    # it in Node.js), acmeuk-lap-demo-1 and -lap2 by Rapid7's other checks.
    assert ev["version_resolved_below_fixed"] == 1
    assert ev["rapid7_elsewhere_hosts"] == 3
    assert _asset_count(state, ev) == 4
    assert ev["rapid7_elsewhere"] == "Microsoft Visual Studio 2, Nodejs 2"
    assert "Rapid7's own check reports it on none of them." in why_text(state, BROTLI, ev)
    assert "other software also report it on 3 more host(s)" in why_text(state, BROTLI, ev)
    assert "update that software" in recommended_action(state, BROTLI, ev)


def test_the_check_titles_name_the_products():
    made = reports(BROTLI_ID, SEEN)
    made.titles = {BROTLI_ID: [
        ("nodejs", "Node.js: CVE-2026-111497: Brotli decoder out-of-bounds write permits remote code execution"),
        ("microsoft-visual_studio", "Microsoft Visual Studio: CVE-2026-111497: Google: CVE-2026-111497 "
                                    "Buffer overflow vulnerability in the Brotli decoder")]}
    assert made.elsewhere_summary(BROTLI, ["ubu-new", "acmeuk-lap-demo-1", "acmeuk-lap-demo-2"]) \
        == "Microsoft Visual Studio 2, Node.js 2"


def test_a_cve_only_rapid7_sees_under_another_name_is_on_the_board():
    """Spring4Shell: no inventory row names Spring, and Rapid7 says "spring"."""
    estate = AssetIndex([row("app-01", "Red Hat", "openssl", "3.0.7-27.el9")])
    state, ev = resolve(SPRING, estate, CoverageIndex([]),
                        reports=reports(SPRING.cve_id, {"app-01": {"spring"}, "gone-9": {"spring"}}))
    assert state is Confidence.VULNERABLE
    assert (ev["decided_by"], ev["rapid7_elsewhere_hosts"], _asset_count(state, ev)) == ("rapid7", 1, 1)
    assert "under another name" in why_text(state, SPRING, ev)
    assert "Rapid7 gives" in recommended_action(state, SPRING, ev)


def test_a_version_match_rapid7_reports_under_its_own_name_agrees():
    """CVE-2026-76462: 429 hosts, Rapid7's "cisco-anyconnect" on 369, and the
    row said Rapid7 reports it on none of them."""
    estate = AssetIndex([row(f"lap{i}", "Cisco", "Cisco Secure Client - AnyConnect VPN", "5.1.12.146",
                             os="Microsoft Windows 11") for i in range(3)])
    state, ev = resolve(ANYCONNECT, estate, CoverageIndex([]),
                        reports=reports(ANYCONNECT.cve_id, {"lap0": {"cisco-anyconnect"},
                                                            "lap1": {"cisco-anyconnect"}}))
    assert (ev["version_resolved_below_fixed"], ev["rapid7_also_reports"]) == (3, 2)
    assert "rapid7_elsewhere_hosts" not in ev          # already counted by version
    assert "reports it on 2 of the 3 too" in why_text(state, ANYCONNECT, ev)


def test_silence_still_decides_nothing():
    state, ev = resolve(BROTLI, AssetIndex(ESTATE), CoverageIndex([]), reports=reports(BROTLI_ID, {}))
    assert (state, _asset_count(state, ev)) == (Confidence.VULNERABLE, 1)


# ------------------------------------------------ Node.js's own copy

def test_node_js_is_one_vendor_however_its_installer_spells_it():
    assert vendor_key("Node.js Foundation") == vendor_key("nodejs") == vendor_key("Node.js")


@pytest.mark.parametrize("version, affected", [
    ("24.21.0", True), ("24.22.1", False), ("22.23.3", True), ("22.23.4", False),
    ("26.12.0", True), ("26.12.1", False), ("25.2.1", True), ("23.11.1", True),
    ("20.18.1", True),                     # end of life: always affected
    ("10.16.0", True),                     # Node.js took Brotli in 10.16.0
    ("8.17.0", None),                      # older than every range: not counted
    ("27.0.0", False),
])
def test_node_js_releases_against_nodes_own_fix(version, affected):
    asset = row("lap", "Node.js Foundation", "Node.js", version, os="Microsoft Windows 11")
    assert _asset_verdict(asset, BROTLI_AND_NODE) is affected


def test_the_carriers_ranges_name_their_advisory():
    raw = __import__("json").loads(bundled_copies.PATH.read_text(encoding="utf-8"))
    for cve_id, entry in raw.items():
        if cve_id.startswith("_"):
            continue
        assert entry["advisory"].startswith("https://") and entry["checked"], cve_id
        assert all(r["product"] and (r.get("end_excluding") or r.get("end_including"))
                   for r in entry["ranges"]), cve_id


@pytest.fixture
def db(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'b.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    yield s
    s.close()


def test_collect_merges_the_carriers_ranges_once(db):
    db.add(Cve(cve_id=BROTLI_ID, vendor="Google", product="brotli", affected_ranges=list(DISTRO)))
    db.flush()
    assert collect.merge_bundled_copies(db) == 1
    assert collect.merge_bundled_copies(db) == 0
    stored = db.get(Cve, BROTLI_ID).affected_ranges
    assert stored[0] == DISTRO[0]
    assert {r["end_excluding"] for r in stored[1:]} == {"22.23.4", "24.22.1", "26.12.1"}


# ------------------------------------------------ the drawers agree with the row

def test_the_drawer_lists_the_hosts_the_row_counts(db, monkeypatch):
    for a in ESTATE:
        db.add(Asset(hostname=a.hostname, site="UK", plane=a.plane, vendor=a.vendor, product=a.product,
                     version=a.version, source_system="rapid7", last_scanned_at=NOW,
                     agent_present=True, credentialed_scan=True, assessed_for_vulns=True,
                     os_release=a.os_release))
    db.add(Cve(cve_id=BROTLI_ID, vendor="Google", product="brotli", affected_ranges=list(DISTRO),
               description="Brotli decoder overflow."))
    db.add(Finding(cve_id=BROTLI_ID, plane="corporate", confidence="vulnerable", asset_count=4, evidence={}))
    db.commit()
    pairs = {(h, BROTLI_ID): set(ps) for h, ps in SEEN.items()}
    made = ScannerReports(pairs, NOW, feeds={"sweep": (NOW, pairs)})
    monkeypatch.setattr(scanner_reports, "load", lambda session: made)
    d = threats.cve_hosts(BROTLI_ID, session=db, compare=None)
    assert d["total"] == d["counted_at_resolve"] == 4
    assert d["by_source"]["version"] == 1 and d["by_source"]["rapid7_elsewhere"] == 3
    by_host = {h["hostname"]: h for h in d["hosts"]}
    assert by_host["acmeuk-lap-demo-1"]["product"] == "Microsoft Visual Studio, Nodejs"
    assert d["rapid7"]["hosts"] == 3
    finding = db.query(Finding).one()
    assets = threats.threat_assets(finding.id, session=db, limit=500)
    groups = {g["key"]: g["count"] for g in assets["groups"]}
    assert groups["affected"] == 4 and groups["absent"] == 0


def test_the_hosts_left_undecided_are_still_said():
    """CVE-2026-50324 read "present, version unknown" on 701 Windows hosts;
    Rapid7's .NET Framework check reports it on 37. "Vulnerable, 37" alone
    would hide the other 664."""
    widget = CveView(cve_id="CVE-2026-9", vendor="acme", product="widget", fixed_versions=[],
                     affected_ranges=[], cvss_score=7.5)
    estate = AssetIndex([row(f"lap{i}", "Acme", "Widget", "1.0", os="Microsoft Windows 11") for i in range(3)])
    assert resolve(widget, estate, CoverageIndex([]))[0] is Confidence.PRESENT_VERSION_UNKNOWN
    state, ev = resolve(widget, estate, CoverageIndex([]),
                        reports=reports("CVE-2026-9", {"lap0": {"microsoft-dot_net_framework"}}))
    assert (state, ev["rapid7_elsewhere_hosts"], ev["version_not_comparable_hosts_left"]) \
        == (Confidence.VULNERABLE, 1, 2)
    assert "The other 2 " in why_text(state, widget, ev) and "not counted" in why_text(state, widget, ev)


def test_one_product_is_named_once_in_the_by_product_line():
    estate = AssetIndex(ESTATE + [row("acmeuk-lap-demo-3", "nodejs", "Node.js LTS", "22.20.0",
                                      os="Microsoft Windows 11")])
    _, ev = resolve(BROTLI_AND_NODE, estate, CoverageIndex([]), reports=reports(BROTLI_ID, {}))
    line = ev["affected_hosts_by_product"]
    assert line.startswith("Node.js 3,") and line.count("Node.js") == 1, line
