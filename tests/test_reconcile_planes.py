"""A host belongs to one plane, and must be judged once.

Findings exist per plane; the console's verdicts are per host and know nothing
about planes. The reconciliation took every host the console had a verdict for
and judged it against EACH plane's index in turn - so a corporate host was also
judged against the product-plane index, where it has no entry by construction.
`ours.get(hostname)` then returned None, which classify() reads as "Rapid7 has
a verdict, we could not resolve one".

That put 120,671 pairs into we_unsure - 74% of the bucket - none of them
anything the board had got wrong. The number was an artefact of the loop.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs.reconcile import WE_UNSURE, _host_planes, run
from app.models import Asset, Confidence, Cve, ExternalVerdict, Finding

SOURCE = "rapid7-console-uk"


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def add_asset(s, hostname, plane, product="Tomcat", version="9.0.50",
              vendor="Apache"):
    s.add(Asset(hostname=hostname, site="Demo Internal - Gateway", plane=plane,
                vendor=vendor, product=product, version=version,
                source_system=SOURCE, last_scanned_at=datetime(2026, 9, 1),
                agent_present=True, credentialed_scan=True,
                assessed_for_vulns=True))


def add_cve_with_findings(s, cve_id="CVE-2016-8735", planes=("corporate", "product")):
    s.add(Cve(cve_id=cve_id, vendor="apache", product="tomcat",
              fixed_versions=["9.0.99"], cvss_score=9.8,
              affected_ranges=[{"vendor": "apache", "product": "tomcat",
                                "end_excluding": "9.0.99"}]))
    for plane in planes:
        s.add(Finding(cve_id=cve_id, plane=plane,
                      confidence=Confidence.VULNERABLE.value, score=90.0))


def add_verdict(s, hostname, cve_id="CVE-2016-8735", status="vulnerable"):
    s.add(ExternalVerdict(source=SOURCE, hostname=hostname, cve_id=cve_id,
                          status=status, their_product="apache-tomcat"))


# ------------------------------------------------------------ the plane map


def test_host_planes_reports_the_plane_a_host_sits_on(session):
    add_asset(session, "web1", "product")
    add_asset(session, "desk1", "corporate")
    session.commit()

    planes = _host_planes(session)
    assert planes["web1"] == frozenset({"product"})
    assert planes["desk1"] == frozenset({"corporate"})


def test_a_host_the_estate_does_not_hold_has_no_plane(session):
    add_asset(session, "web1", "product")
    session.commit()
    assert _host_planes(session).get("stranger") is None


# --------------------------------------------- the artefact this removes


def test_a_corporate_host_is_not_judged_against_the_product_plane(session):
    """The whole bug in one case. One host, one CVE, findings on both planes.

    Before the fix this produced two outcomes - one real verdict and one
    we_unsure from the plane the host is not on.
    """
    add_asset(session, "desk1", "corporate")
    add_cve_with_findings(session, planes=("corporate", "product"))
    add_verdict(session, "desk1")
    session.commit()

    report = run(session)
    assert report["tally"].get(WE_UNSURE, 0) == 0
    assert report["verdicts_skipped_other_plane"] == 1
    # judged exactly once, on its own plane
    assert report["host_cve_pairs_compared"] == 1


def test_the_verdict_itself_still_lands(session):
    add_asset(session, "desk1", "corporate", version="9.0.50")
    add_cve_with_findings(session, planes=("corporate",))
    add_verdict(session, "desk1")
    session.commit()

    report = run(session)
    assert report["tally"].get("agree_vulnerable") == 1
    assert report["verdicts_skipped_other_plane"] == 0


def test_a_host_on_both_planes_is_judged_on_both(session):
    """Splitting by plane must not lose a host that genuinely spans them."""
    add_asset(session, "dual", "corporate")
    add_asset(session, "dual", "product")
    add_cve_with_findings(session, planes=("corporate", "product"))
    add_verdict(session, "dual")
    session.commit()

    report = run(session)
    assert report["verdicts_skipped_other_plane"] == 0
    assert report["host_cve_pairs_compared"] == 2


def test_a_host_the_estate_never_heard_of_is_counted_not_dropped(session):
    """It cannot be judged - but it must not vanish silently either, or a
    console verdict for a machine we do not hold would leave no trace."""
    add_asset(session, "desk1", "corporate")
    add_cve_with_findings(session, planes=("corporate",))
    add_verdict(session, "ghost-host")
    session.commit()

    report = run(session)
    assert report["verdicts_skipped_host_unknown"] == 1
    assert report["tally"].get(WE_UNSURE, 0) == 0


def test_skipping_never_invents_or_hides_a_disagreement(session):
    """A host on another plane is not a disagreement, and must not become one
    in either direction."""
    add_asset(session, "web1", "product", version="9.0.50")
    add_asset(session, "desk1", "corporate", version="9.0.50")
    add_cve_with_findings(session, planes=("corporate", "product"))
    add_verdict(session, "web1")
    add_verdict(session, "desk1")
    session.commit()

    report = run(session)
    assert report["tally"].get("we_miss", 0) == 0
    assert report["tally"].get("we_overcall", 0) == 0
    assert report["tally"].get("agree_vulnerable") == 2
    assert report["verdicts_skipped_other_plane"] == 2


# ------------------------- both sides must describe the same moment in time


def test_a_fresh_estate_against_stale_verdicts_is_flagged(session):
    """This is not hypothetical. Reconciling a freshly swept inventory against
    verdicts collected three days earlier produced 17,537 phantom Chrome
    misses and dropped apparent agreement from 99.8% to 83.5% - every one a
    host that had simply been patched in between. Nothing in the report said
    so, and the obvious reading was that the matching had collapsed."""
    from app.jobs.reconcile import comparison_freshness

    add_asset(session, "web1", "product")
    session.query(Asset).update({"last_scanned_at": datetime(2026, 9, 7, 12, 0)})
    add_verdict(session, "web1")
    session.query(ExternalVerdict).update(
        {"collected_at": datetime(2026, 9, 4, 19, 0)})
    session.commit()

    freshness = comparison_freshness(session)
    assert freshness["stale_comparison"] is True
    assert freshness["estate_newer_by_hours"] > 24


def test_a_contemporaneous_comparison_is_not_flagged(session):
    from app.jobs.reconcile import comparison_freshness

    add_asset(session, "web1", "product")
    session.query(Asset).update({"last_scanned_at": datetime(2026, 9, 7, 12, 0)})
    add_verdict(session, "web1")
    session.query(ExternalVerdict).update(
        {"collected_at": datetime(2026, 9, 7, 9, 0)})
    session.commit()

    assert comparison_freshness(session)["stale_comparison"] is False


def test_verdicts_newer_than_the_estate_are_not_flagged(session):
    """Only the estate running AHEAD misleads: a host patched after the console
    looked reads as a disagreement. The reverse is the normal order of a run."""
    from app.jobs.reconcile import comparison_freshness

    add_asset(session, "web1", "product")
    session.query(Asset).update({"last_scanned_at": datetime(2026, 9, 4, 12, 0)})
    add_verdict(session, "web1")
    session.query(ExternalVerdict).update(
        {"collected_at": datetime(2026, 9, 7, 9, 0)})
    session.commit()

    assert comparison_freshness(session)["stale_comparison"] is False


def test_the_report_carries_the_freshness_of_its_own_inputs(session):
    add_asset(session, "desk1", "corporate")
    add_cve_with_findings(session, planes=("corporate",))
    add_verdict(session, "desk1")
    session.commit()

    report = run(session)
    assert "stale_comparison" in report
    assert "verdicts_collected_at" in report
    assert "estate_scanned_at" in report
