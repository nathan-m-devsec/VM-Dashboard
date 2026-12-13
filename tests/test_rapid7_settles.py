"""Check how scanner evidence resolves uncertain findings."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import scanner_reports
from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 recommended_action, resolve, why_text)
from app.core.scanner_reports import ScannerReports
from app.db import Base

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def host(name, product="Windows 10 1607", version=None, vendor="Microsoft",
         os_release="Microsoft Windows 10 1607"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


WIN = CveView(cve_id="CVE-2026-33824", vendor="microsoft", product="windows 10 1607",
              fixed_versions=[], affected_ranges=[], cvss_score=8.8)


def reports(*pairs, product="msft"):
    return ScannerReports({(h.lower(), c): {product} for h, c in pairs}, NOW)


def test_an_unknown_rapid7_reports_becomes_vulnerable_labelled_as_rapid7s():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1"), host("ACMEUK-LAP-DEMO-2"), host("ACMEUK-LAP-DEMO-3")])
    state, ev = resolve(WIN, estate, CoverageIndex([]),
                        reports=reports(("ACMEUK-LAP-DEMO-2", WIN.cve_id)))
    assert state is Confidence.VULNERABLE
    assert (ev["decided_by"], ev["rapid7_reported_hosts"], ev["version_not_comparable_hosts"]) \
        == ("rapid7", 1, 3)
    why = why_text(state, WIN, ev)
    assert "Rapid7's own check reports this CVE on 1 of the 3" in why
    assert "not a version comparison" in why
    assert "Rapid7 gives" in recommended_action(state, WIN, ev)


def test_without_reports_it_stays_unknown():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1")])
    assert resolve(WIN, estate, CoverageIndex([]))[0] is Confidence.PRESENT_VERSION_UNKNOWN
    assert resolve(WIN, estate, CoverageIndex([]), reports=reports())[0] \
        is Confidence.PRESENT_VERSION_UNKNOWN


CHROME = CveView(cve_id="CVE-2026-1", vendor="google", product="chrome",
                 fixed_versions=["141.0.7390.65"], affected_ranges=[])


def test_a_host_the_dashboard_decided_keeps_its_verdict():
    """Rapid7 says vulnerable on a host whose Chrome is patched: the version
    verdict stands, and the disagreement is reconcile's to show."""
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1", "Chrome", "141.0.7390.70", vendor="Google")])
    state, ev = resolve(CHROME, estate, CoverageIndex([]),
                        reports=reports(("ACMEUK-LAP-DEMO-1", "CVE-2026-1"), product="google-chrome"))
    assert state is Confidence.CONFIRMED_ABSENT and "decided_by" not in ev


def test_a_version_match_is_never_relabelled():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1", "Chrome", "141.0.7390.54", vendor="Google")])
    state, ev = resolve(CHROME, estate, CoverageIndex([]),
                        reports=reports(("ACMEUK-LAP-DEMO-1", "CVE-2026-1"), product="google-chrome"))
    assert state is Confidence.VULNERABLE and "decided_by" not in ev


def test_an_unversioned_copy_beside_patched_ones_is_settled_too():
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1", "Chrome", "141.0.7390.70", vendor="Google"),
                         host("ACMEUK-LAP-DEMO-2", "Chrome", None, vendor="Google")])
    state, ev = resolve(CHROME, estate, CoverageIndex([]),
                        reports=reports(("ACMEUK-LAP-DEMO-2", "CVE-2026-1"), product="google-chrome"))
    assert state is Confidence.VULNERABLE and ev["rapid7_reported_hosts"] == 1


def test_a_report_about_another_product_settles_nothing():
    """Rapid7 raises a shared Chromium CVE on Edge; that says nothing about
    Firefox on the same host."""
    ff = CveView(cve_id="CVE-2026-2", vendor="mozilla", product="firefox",
                 fixed_versions=[], affected_ranges=[])
    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1", "Firefox", "140.0", vendor="Mozilla")])
    state, ev = resolve(ff, estate, CoverageIndex([]),
                        reports=reports(("ACMEUK-LAP-DEMO-1", "CVE-2026-2"), product="microsoft-edge"))
    # Firefox's version stays undecided. The host is counted as Rapid7 finding
    # the CVE in Edge, and labelled so (tests/test_rapid7_elsewhere.py).
    assert (ev["rapid7_reported_hosts"], ev["rapid7_elsewhere_hosts"]) == (0, 1)
    assert "version_not_comparable_hosts" not in ev
    assert ev["rapid7_elsewhere"] == "Microsoft Edge 1" and state is Confidence.VULNERABLE


# ---------------------------------------------------------------- loading


@pytest.fixture
def db(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    monkeypatch.setattr(scanner_reports, "_sweep", lambda: ({}, None))
    scanner_reports._memo.clear()
    yield s
    s.close()


def add_verdict(s, collected, status="vulnerable"):
    from app.models import ExternalVerdict

    s.add(ExternalVerdict(source="rapid7_console", hostname="ACMEUK-LAP-DEMO-2", cve_id=WIN.cve_id,
                          status=status, their_product="msft", collected_at=collected))
    s.commit()


def test_recent_verdicts_are_loaded_and_only_vulnerable_ones(db):
    add_verdict(db, NOW - timedelta(hours=2))
    loaded = scanner_reports.load(db)
    assert loaded.reported("acmeuk-lap-demo-2.acme.test", WIN)          # short names, any case
    assert loaded.as_of_text == (NOW - timedelta(hours=2)).strftime("%Y-%m-%d")


def test_old_verdicts_are_not_used(db):
    add_verdict(db, NOW - timedelta(hours=scanner_reports.MAX_AGE_HOURS + 5))
    assert scanner_reports.load(db) is None


def test_the_sweeps_count_as_reports_too(db, monkeypatch):
    found = {"msft-cve-2026-33824": {"vid": "msft-cve-2026-33824", "cves": ["CVE-2026-33824"],
                                     "hosts": ["acmeuk-lap-demo-3"]}}
    monkeypatch.setattr(scanner_reports, "_sweep",
                        lambda: (found, (NOW - timedelta(hours=1)).isoformat()))
    assert scanner_reports.load(db).reported("ACMEUK-LAP-DEMO-3", WIN)


# ---------------------------------------------------------------- the drawer


def test_the_drawer_lists_rapid7s_hosts_as_affected(db):
    from app.models import Asset, Cve, Finding
    from app.routes.threats import threat_assets

    for name in ("ACMEUK-LAP-DEMO-1", "ACMEUK-LAP-DEMO-2"):
        db.add(Asset(hostname=name, site="UK", plane="corporate", vendor="Microsoft",
                     product="Windows 10 1607", version=None, source_system="rapid7",
                     last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                     os_release="Microsoft Windows 10 1607"))
    db.add(Cve(cve_id=WIN.cve_id, vendor="microsoft", product="windows 10 1607"))
    f = Finding(cve_id=WIN.cve_id, plane="corporate", confidence="vulnerable", asset_count=1)
    db.add(f)
    db.commit()
    add_verdict(db, NOW - timedelta(hours=1))

    out = threat_assets(f.id, session=db, limit=500)
    groups = {g["key"]: g for g in out["groups"]}
    assert [a["hostname"] for a in groups["affected"]["assets"]] == ["ACMEUK-LAP-DEMO-2"]
    assert groups["affected"]["assets"][0]["source"] == "rapid7"
    assert [a["hostname"] for a in groups["unknown"]["assets"]] == ["ACMEUK-LAP-DEMO-1"]
    assert out["rapid7_as_of"]


def test_a_version_match_and_rapid7s_reports_are_counted_together_apart():
    """The drawer listed Rapid7's hosts as affected beside the version matches,
    while the row counted only the version matches: more affected hosts in the
    drawer than on the row."""
    from app.jobs.resolve import _asset_count

    estate = AssetIndex([host("ACMEUK-LAP-DEMO-1", "Chrome", "141.0.7390.54", vendor="Google"),
                         host("ACMEUK-LAP-DEMO-2", "Chrome", None, vendor="Google")])
    state, ev = resolve(CHROME, estate, CoverageIndex([]),
                        reports=reports(("ACMEUK-LAP-DEMO-2", "CVE-2026-1"), product="google-chrome"))
    assert state is Confidence.VULNERABLE and "decided_by" not in ev
    assert (ev["version_resolved_below_fixed"], ev["rapid7_reported_hosts"]) == (1, 1)
    assert _asset_count(state, ev) == 2
    assert "also reports it on 1 more host" in why_text(state, CHROME, ev)
