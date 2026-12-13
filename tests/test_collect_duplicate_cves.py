"""One CVE arriving twice in a single collection batch.

An RHSA covers several CVEs, and Red Hat ships the same CVE across several
RHSAs: CVE-2026-56860 arrived in both RHSA-2026:94163 and RHSA-2026:94127 in
one window. The upsert looked for an existing row with session.get(), which
consults the identity map - and the session runs with autoflush=False, so a row
added moments earlier is still pending and invisible to it. The CVE was added
twice and the collect stage died on a UNIQUE violation, taking the whole
nightly feed refresh down with it.

A feed that cannot survive two advisories naming one CVE is not a feed.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.collectors.base import RawItem
from app.db import Base
from app.jobs.collect import _upsert_cve_from_extra
from app.models import Cve

LANE = "vendor_advisory"


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    # autoflush=False on purpose: it is the condition the bug needed.
    with Session(engine, autoflush=False) as s:
        yield s


def rhsa(advisory_id, cves):
    """The shape the Red Hat collector actually emits: one advisory, many CVEs."""
    return RawItem(
        external_id=advisory_id,
        title=f"{advisory_id} (Important)",
        url=f"https://access.redhat.com/errata/{advisory_id}",
        summary=f"Red Hat published {advisory_id} covering {len(cves)} CVE(s)",
        published_at=datetime(2026, 9, 4),
        extra={
            "origin": "redhat", "cves": cves, "product": "Enterprise Linux",
            "advisory_id": advisory_id,
            "fixed_by_product": {"Enterprise Linux": ["1.2.3"]},
        },
    )


def count(session) -> int:
    return session.execute(select(func.count()).select_from(Cve)).scalar()


def test_one_cve_named_by_two_advisories_does_not_break_the_batch(session):
    """The exact failure that took the refresh down."""
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94163", ["CVE-2026-56860"]), LANE)
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94127", ["CVE-2026-56860"]), LANE)
    session.commit()
    assert count(session) == 1


def test_one_advisory_naming_a_cve_twice_is_also_survivable(session):
    """Belt and braces: the duplicate can be inside a single advisory's list."""
    _upsert_cve_from_extra(
        session, rhsa("RHSA-2026:94163", ["CVE-2026-56860", "CVE-2026-56860"]), LANE)
    session.commit()
    assert count(session) == 1


def test_the_second_advisory_does_not_replace_the_first(session):
    """First vendor advisory wins - churning the link makes the analyst drawer
    unstable between runs."""
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94163", ["CVE-2026-56860"]), LANE)
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94127", ["CVE-2026-56860"]), LANE)
    session.commit()

    row = session.get(Cve, "CVE-2026-56860")
    # id and url are one fact and must not come from different advisories.
    assert row.advisory_id == "RHSA-2026:94163"
    assert row.advisory_url.endswith("RHSA-2026:94163")


def test_overlapping_advisories_all_land_exactly_once(session):
    """Two example advisories share one CVE."""
    first = ["CVE-2026-42499", "CVE-2026-56853", "CVE-2026-56858",
             "CVE-2026-56859", "CVE-2026-56860", "CVE-2026-56862"]
    second = ["CVE-2026-56860", "CVE-2026-56862", "CVE-2026-70001"]
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94163", first), LANE)
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94127", second), LANE)
    session.commit()

    stored = set(session.execute(select(Cve.cve_id)).scalars())
    assert stored == set(first) | set(second)
    assert count(session) == 7


def test_a_cve_already_in_the_database_is_updated_not_duplicated(session):
    session.add(Cve(cve_id="CVE-2026-56860", description="already here"))
    session.commit()

    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94163", ["CVE-2026-56860"]), LANE)
    session.commit()

    assert count(session) == 1
    assert session.get(Cve, "CVE-2026-56860").vendor == "Red Hat"


def test_a_malformed_id_is_skipped_rather_than_stored(session):
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94163", ["RHSA-2026:94163"]), LANE)
    session.commit()
    assert count(session) == 0


def test_case_alone_cannot_duplicate_a_cve(session):
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94163", ["cve-2026-56860"]), LANE)
    _upsert_cve_from_extra(session, rhsa("RHSA-2026:94127", ["CVE-2026-56860"]), LANE)
    session.commit()

    assert count(session) == 1
    assert session.get(Cve, "CVE-2026-56860") is not None
