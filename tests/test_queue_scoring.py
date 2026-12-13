"""The Wall's queue ranks what matters now.

The finding score was capped at 1.0, so every vulnerable CVE on an exploited
list with a fair EPSS tied at the cap, and inside a priority the queue ordered
by the date the board first saw a CVE, oldest first. The twelve slots held
2015-2022 CVEs from September for good; CVE-2026-33824 (CVSS 9.8, CISA KEV
since August, reported by Rapid7 on 16 hosts) could not get in.

Two of the four oldest were not even real: Windows 11 laptops inventoried as
plain "Windows", version "25H2", were judged against every Windows edition an
advisory named, and an unbounded "Windows RT 8.1" entry made 432 of them
vulnerable to PrintNightmare and SMBGhost. A release channel now decides
nothing; Rapid7's own check settles those hosts.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, resolve)
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.jobs.resolve import _finding_score

TODAY = date(2026, 10, 22)


def score(**kw):
    base = dict(state=Confidence.VULNERABLE, asset_count=10, epss=0.5, on_kev=True,
                today=TODAY)
    base.update(kw)
    state, n, epss, kev = base.pop("state"), base.pop("asset_count"), base.pop("epss"), \
        base.pop("on_kev")
    return _finding_score(state, n, epss, kev, **base)


def test_nothing_reaches_the_old_cap_so_nothing_ties_there():
    top = score(asset_count=5000, epss=1.0, kev_added=TODAY, ransomware=True,
                published=datetime(2026, 10, 21))
    assert top <= 1.0
    assert score(epss=0.97) != score(epss=0.95)


def test_a_fresh_exploited_listing_outranks_an_old_one():
    assert score(kev_added=TODAY - timedelta(days=60)) > score(kev_added=date(2021, 12, 10))


def test_ransomware_use_and_a_recent_cve_count():
    assert score(ransomware=True) > score()
    assert score(published=datetime(2026, 9, 1)) > score(published=datetime(2015, 5, 1))


def test_hosts_count_on_a_log_scale():
    """432 hosts is not forty times 10: reach matters, it does not drown the rest."""
    gap_hosts = score(asset_count=432) - score(asset_count=10)
    gap_kev = score(kev_added=TODAY) - score(kev_added=date(2021, 1, 1))
    assert 0 < gap_hosts < 0.05 and gap_kev > 0.05


def test_a_confirmed_vulnerability_still_outranks_an_unknown():
    assert score() > score(state=Confidence.PRESENT_VERSION_UNKNOWN)


def test_the_queue_orders_by_score_inside_a_priority(tmp_path):
    from app.jobs import score as score_job
    from app.models import Action, Cve, Finding, KevEntry

    engine = create_engine(f"sqlite:///{tmp_path / 'q.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    for cve, first_seen, sc in (("CVE-2015-1701", datetime(2026, 9, 1), 0.80),
                                ("CVE-2026-33824", datetime(2026, 10, 22), 0.85)):
        s.add(Cve(cve_id=cve, vendor="microsoft", product="windows"))
        s.add(KevEntry(cve_id=cve, source="cisa"))
        s.add(Finding(cve_id=cve, plane="corporate", confidence="vulnerable", asset_count=10,
                      score=sc, first_seen=first_seen))
    s.commit()
    score_job.run(s)
    first = s.query(Action).order_by(Action.id).first()
    newer = s.query(Finding).filter_by(cve_id="CVE-2026-33824").one()
    assert first.finding_id == newer.id          # higher score first, not oldest first
    s.close()


def windows11(name="ACMEUK-LAP-DEMO-1"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor="Microsoft",
                     product="Windows", version="25H2", last_scanned_at=None,
                     agent_present=True, credentialed_scan=True,
                     os_release="Microsoft Windows 11 25H2")


PRINTNIGHTMARE = CveView(
    cve_id="CVE-2021-34527", vendor="microsoft", product="windows 10 1507",
    fixed_versions=["10.0.10240.18969"],
    affected_ranges=[
        {"vendor": "microsoft", "product": "windows 10 1507", "end_excluding": "10.0.10240.18969"},
        {"vendor": "microsoft", "product": "windows 11 22h2", "end_excluding": "10.0.22621.674"},
        {"vendor": "microsoft", "product": "windows rt 8.1"},
    ])


def test_a_windows_11_laptop_is_not_judged_by_other_editions():
    assert _asset_verdict(windows11(), PRINTNIGHTMARE) is None


def test_rapid7_still_settles_a_windows_host_it_reports():
    estate = AssetIndex([windows11("ACMEUK-LAP-DEMO-1"), windows11("ACMEUK-LAP-DEMO-2")])
    reports = ScannerReports({("acmeuk-lap-demo-2", "CVE-2021-34527"): {"msft"}}, datetime(2026, 10, 22))
    state, ev = resolve(PRINTNIGHTMARE, estate, CoverageIndex([]), reports=reports)
    assert state is Confidence.VULNERABLE and ev["decided_by"] == "rapid7"
    assert ev["rapid7_reported_hosts"] == 1
    state, _ = resolve(PRINTNIGHTMARE, estate, CoverageIndex([]))
    assert state is Confidence.PRESENT_VERSION_UNKNOWN


def test_one_row_per_product_with_the_rest_counted(tmp_path):
    """Four of nine slots were Log4j: one product, one fix."""
    from app.jobs import score as score_job
    from app.models import Action, Cve, Finding, KevEntry

    engine = create_engine(f"sqlite:///{tmp_path / 'p.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    for cve, sc in (("CVE-2021-44228", 0.87), ("CVE-2021-45046", 0.86), ("CVE-2021-45105", 0.85)):
        s.add(Cve(cve_id=cve, vendor="apache", product="log4j"))
        s.add(KevEntry(cve_id=cve, source="cisa"))
        s.add(Finding(cve_id=cve, plane="product", confidence="vulnerable", asset_count=105,
                      score=sc, first_seen=datetime(2026, 9, 1)))
    s.commit()
    score_job.run(s)
    rows = s.query(Action).all()
    assert len(rows) == 1
    assert rows[0].finding_id == s.query(Finding).filter_by(cve_id="CVE-2021-44228").one().id
    assert "+2 more CVEs in this product" in rows[0].detail
    s.close()


def test_the_wall_shows_the_queue_in_the_order_it_was_ranked(tmp_path):
    """The Wall read the queue back by opened_at, oldest first, undoing the ranking."""
    from app.jobs import score as score_job
    from app.models import Cve, Finding, KevEntry
    from app.routes.wall import queue

    engine = create_engine(f"sqlite:///{tmp_path / 'w.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    for cve, product, first_seen, sc in (
            ("CVE-2015-1701", "windows 7", datetime(2026, 9, 1), 0.80),
            ("CVE-2026-43284", "linux kernel", datetime(2026, 10, 22), 0.88)):
        s.add(Cve(cve_id=cve, vendor="v", product=product))
        s.add(KevEntry(cve_id=cve, source="cisa"))
        s.add(Finding(cve_id=cve, plane="corporate", confidence="vulnerable", asset_count=6,
                      score=sc, first_seen=first_seen))
    s.commit()
    score_job.run(s)
    shown = queue(s, limit=6)
    assert [r["source_label"] for r in shown][:2] == ["CVE-2026-43284", "CVE-2015-1701"]
    s.close()
