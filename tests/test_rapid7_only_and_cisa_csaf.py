"""Two blind spots: Rapid7-only products, and CISA's CSAF advisories.

1. Defender's Malware Protection Engine is part of Windows, so no software row
   names it. ShieldBreak (CVE-2026-69414) and RoguePlanet (CVE-2026-50656)
   read "outside toolset, 0 hosts" while Rapid7's own checks - named
   "windows-defender-cve-..." - found them on 223 and 210 UK/IE hosts. Every
   report was ruled another product, and with nothing matched in the
   inventory the resolver never asked Rapid7 at all.

2. cisa.gov's RSS answers 403 to anything not a browser. CISA publishes the
   same advisories as CSAF on GitHub, machine-readable by design.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.psirt_rss import FEEDS, CisaCsafCollector, rss_collectors
from app.core import scanner_reports
from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 recommended_action, resolve, why_text)
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.jobs.reconcile import _same_product

NOW = datetime.now(timezone.utc).replace(tzinfo=None)

SHIELDBREAK = CveView(cve_id="CVE-2026-69414", vendor="microsoft",
                      product="malware protection engine", fixed_versions=["1.1.26080.3"],
                      affected_ranges=[{"vendor": "microsoft", "product": "malware protection engine",
                                        "end_excluding": "1.1.26080.3"}], cvss_score=7.8)


def host(name, plane="corporate"):
    """A Windows host as the inventory lists it: no software row for the engine."""
    return AssetView(hostname=f"{name}.acme.test", site="UK", plane=plane, vendor="Microsoft",
                     product="Microsoft Edge", version="141.0.3537.71", last_scanned_at=NOW,
                     agent_present=True, credentialed_scan=True,
                     os_release="Microsoft Windows 11 Enterprise")


def reports(*hosts, product="windows-defender", capped=None):
    return ScannerReports({(h.lower(), SHIELDBREAK.cve_id): {product} for h in hosts}, NOW,
                          capped or {})


# ------------------------------------------------------- 1. Rapid7-only

def test_rapid7s_defender_checks_are_the_engines_product():
    assert _same_product(SHIELDBREAK, "windows-defender")
    assert not _same_product(SHIELDBREAK, "google-chrome")


def test_a_product_the_inventory_cannot_see_is_decided_by_rapid7():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1"), host("ACMEUK-LAP-DEMO-2"), host("ACMEUK-LAP-DEMO-3")])
    state, ev = resolve(SHIELDBREAK, estate, CoverageIndex([]),
                        reports=reports("acmeuk-lap-demo-1", "acmeuk-lap-demo-2", "elsewhere-9"))
    assert state is Confidence.VULNERABLE
    assert (ev["decided_by"], ev["inventory_lists_product"], ev["rapid7_reported_hosts"]) \
        == ("rapid7", "no", 2)                       # elsewhere-9 is not in this plane
    assert "does not list" in why_text(state, SHIELDBREAK, ev)
    assert "Rapid7 gives" in recommended_action(state, SHIELDBREAK, ev)


def test_without_a_report_nothing_changes():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1")])
    assert resolve(SHIELDBREAK, estate, CoverageIndex([]))[0] is Confidence.OUTSIDE_TOOLSET


def test_a_report_under_another_check_counts_as_found_in_that_software():
    """Not as Defender: as the CVE in the software whose check found it
    (tests/test_rapid7_elsewhere.py)."""
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1")])
    state, ev = resolve(SHIELDBREAK, estate, CoverageIndex([]),
                        reports=reports("acmeuk-lap-demo-1", product="google-chrome"))
    assert state is Confidence.VULNERABLE
    assert (ev["decided_by"], ev["rapid7_reported_hosts"], ev["rapid7_elsewhere_hosts"],
            ev["rapid7_elsewhere"]) == ("rapid7", 0, 1, "Google Chrome 1")
    assert "inventory_lists_product" not in ev


def test_capped_names_make_it_a_floor():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1")])
    _, ev = resolve(SHIELDBREAK, estate, CoverageIndex([]),
                    reports=reports("acmeuk-lap-demo-1", capped={SHIELDBREAK.cve_id: [
                        ("windows-defender", 200, 223)]}))
    assert ev["count_is_a_floor"] and ev["rapid7_unnamed_here_at_most"] == 222


@pytest.fixture
def db(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    monkeypatch.setattr(scanner_reports, "_sweep", lambda: ({}, None))
    scanner_reports._memo.clear()
    yield s
    s.close()


def test_the_host_list_names_rapid7s_hosts(db):
    from app.models import Asset, Cve, ExternalVerdict, Finding
    from app.routes.threats import threat_assets

    for name in ("ACMEUK-LAP-DEMO-1", "ACMEUK-LAP-DEMO-2"):
        db.add(Asset(hostname=name, site="UK", plane="corporate", vendor="Microsoft",
                     product="Microsoft Edge", version="141.0.3537.71", source_system="rapid7",
                     last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                     os_release="Microsoft Windows 11 Enterprise"))
    db.add(Cve(cve_id=SHIELDBREAK.cve_id, vendor="microsoft", product="malware protection engine",
               affected_ranges=SHIELDBREAK.affected_ranges))
    f = Finding(cve_id=SHIELDBREAK.cve_id, plane="corporate", confidence="vulnerable", asset_count=1)
    db.add(f)
    db.add(ExternalVerdict(source="rapid7_console", hostname="ACMEUK-LAP-DEMO-2", cve_id=SHIELDBREAK.cve_id,
                           status="vulnerable", their_product="windows-defender",
                           collected_at=NOW - timedelta(hours=1)))
    db.commit()

    out = threat_assets(f.id, session=db, limit=500)
    affected = {g["key"]: g for g in out["groups"]}["affected"]["assets"]
    assert [a["hostname"] for a in affected] == ["ACMEUK-LAP-DEMO-2"]
    assert affected[0]["source"] == "rapid7" and "not in the software inventory" in affected[0]["product"]


# ------------------------------------------------------- 2. CISA, officially

DOC = {
    "document": {
        "title": "Siemens RUGGEDCOM APE1808 Devices",
        "tracking": {"id": "ICSA-26-295-18", "initial_release_date": "2026-10-22T06:00:00Z"},
        "notes": [{"category": "summary", "text": "Successful exploitation could allow..."}],
    },
    "vulnerabilities": [
        {"cve": "CVE-2026-1", "scores": [{"cvss_v3": {"baseScore": 5.0}}]},
        {"cve": "cve-2026-2", "scores": [{"cvss_v3": {"baseScore": 9.8}}]},
    ],
}


def test_the_rss_row_is_gone_and_the_csaf_collector_keeps_its_name():
    assert not any(f["name"] == "CISA advisories" for f in FEEDS)
    cisa = [c for c in rss_collectors() if c.name == "CISA advisories"]
    assert len(cisa) == 1 and isinstance(cisa[0], CisaCsafCollector)
    assert cisa[0].lane == "situational"


def test_an_advisory_becomes_one_item_carrying_every_cve():
    item = CisaCsafCollector()._item(DOC, "OT", "2026/icsa-26-295-18.json")
    assert item.title == "ICSA-26-295-18: Siemens RUGGEDCOM APE1808 Devices"
    assert item.cve_id == "CVE-2026-2"                  # the highest-scored one leads
    assert item.extra["cves"] == ["CVE-2026-2", "CVE-2026-1"]
    assert item.url == "https://www.cisa.gov/news-events/ics-advisories/icsa-26-295-18"
    assert item.summary.startswith("Successful exploitation")


def test_fetch_reads_the_newest_across_sections(monkeypatch):
    collector = CisaCsafCollector()
    collector.LIMIT = 2
    csv = {"IT": "2026/va-26-294-01.json,2026-10-22T17:14:18Z\n2026/va-26-200-01.json,2026-07-01T00:00:00Z",
           "OT": '"2026/icsa-26-295-18.json","2026-10-22T06:00:00.000000Z"'}
    fetched = []

    def get(url, expect="json", **_):
        if url.endswith("changes.csv"):
            return csv["IT" if "/IT/" in url else "OT"]
        fetched.append(url.rsplit("/", 1)[-1])
        return DOC
    monkeypatch.setattr(collector, "get", get)
    items = collector.fetch()
    assert len(items) == 2 and fetched == ["va-26-294-01.json", "icsa-26-295-18.json"]
