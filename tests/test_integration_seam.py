"""What has to hold before a second inventory source can be connected.

Two defects sat here, and both were invisible until you asked what happens when
Checkmarx arrives.

1. THE INVENTORY JOB DELETED OTHER SYSTEMS' ASSETS. The line read
   `delete(Asset).where(Asset.source_system != SOURCE_SYSTEM)` - "remove
   everything that is not mine". Correct while Rapid7 was the only real source
   and seeded rows were the only other thing in the table; fatal the moment a
   second integration exists, because the first Checkmarx import would have
   been destroyed by the next console sweep with nothing logged.

2. THE SEED WROTE source_system="checkmarx". The same string a real Checkmarx
   One import carries. Mock and live rows would have been indistinguishable in
   the table, in the provenance caption on the wall, and to any job trying to
   replace one without eating the other.

Together they meant the estate could not hold two sources at once. A job may
replace its own rows and purge seeded ones; it may never touch another
integration's.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, delete, select
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs.inventory import SEED_PREFIX, SOURCE_SYSTEM
from app.models import Asset, Plane

NOW = datetime(2026, 9, 9)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'seam.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def asset(s, hostname, source_system, plane=Plane.CORPORATE.value, product="Thing"):
    s.add(Asset(hostname=hostname, site="Site", plane=plane, vendor="Vendor",
                product=product, version="1.0", source_system=source_system,
                last_scanned_at=NOW))
    s.flush()


def purge(s):
    """Exactly what the inventory job runs before re-inserting its own rows."""
    s.execute(delete(Asset).where(Asset.source_system.like(f"{SEED_PREFIX}%")))
    s.execute(delete(Asset).where(Asset.source_system == SOURCE_SYSTEM))
    s.flush()


def systems(s):
    return sorted({a.source_system for a in s.execute(select(Asset)).scalars()})


# ------------------------------------------- the sweep may not eat its neighbour

def test_a_console_sweep_leaves_checkmarx_alone(session):
    """The regression, in the shape it would have happened: Checkmarx imports,
    the nightly console sweep runs, and the SBOM is gone by morning."""
    asset(session, "web-01", SOURCE_SYSTEM)
    asset(session, "svc-api", "checkmarx", plane=Plane.PRODUCT.value)

    purge(session)
    assert systems(session) == ["checkmarx"], "the console sweep destroyed the SBOM"


def test_it_still_replaces_its_own_rows(session):
    """Scoping the delete must not turn a replace into an append - the console
    is authoritative for its own hosts and stale ones have to go."""
    asset(session, "old-host", SOURCE_SYSTEM)
    purge(session)
    assert session.execute(select(Asset)).scalars().all() == []


def test_seeded_rows_are_still_purged(session):
    """The property the old wildcard delete was protecting: real and invented
    hosts must never sit in the same table, counted in the same percentages."""
    asset(session, "mock-1", SEED_PREFIX + "checkmarx", plane=Plane.PRODUCT.value)
    asset(session, "mock-2", SEED_PREFIX + "device42")
    asset(session, "mock-3", SEED_PREFIX + "rapid7-eu")
    asset(session, "real-1", "checkmarx", plane=Plane.PRODUCT.value)

    purge(session)
    assert systems(session) == ["checkmarx"]


def test_an_unknown_future_source_is_not_assumed_to_be_disposable(session):
    """Device42 is the next one after Checkmarx. Neither should have to edit
    this job to survive it."""
    asset(session, "cmdb-only", "device42")
    purge(session)
    assert systems(session) == ["device42"]


# ------------------------------------------------ mock can never pass for real

def test_the_seed_marks_every_row_it_writes():
    """Read from the generator itself rather than asserted about it."""
    import io
    import re

    text = io.open("seed/mock_assets.py", encoding="utf-8").read()
    written = re.findall(r'"source_system":\s*([^,\n]+)', text)
    assert written, "the seed no longer writes source_system - check this test"
    for expression in written:
        assert "SEED_PREFIX" in expression, (
            f"seeded rows must be prefixed so they cannot pass for real: {expression}")


def test_no_seeded_value_collides_with_a_real_integration():
    from app.routes.wall import SOURCE_SYSTEM_LABEL

    real = {k for k in SOURCE_SYSTEM_LABEL if not k.startswith(SEED_PREFIX)}
    seeded = {k for k in SOURCE_SYSTEM_LABEL if k.startswith(SEED_PREFIX)}
    assert seeded, "the label table should know about seeded rows too"
    assert not (real & seeded)
    # "seed-checkmarx" and "checkmarx" are different keys and read differently,
    # which is the whole point of the prefix.
    for name in seeded:
        assert SOURCE_SYSTEM_LABEL[name] != SOURCE_SYSTEM_LABEL.get(
            name[len(SEED_PREFIX):])


# --------------------------------------------- the caption says what is true

def test_the_plane_source_label_is_read_from_the_assets(session):
    """It used to be a hardcoded pair. It said "Checkmarx SBOM only (seeded)"
    over 556 product-plane hosts that all came from Rapid7 - a true number
    under a false provenance, which is the one thing this board exists to
    prevent."""
    from app.routes.wall import plane_sources

    asset(session, "web-01", SOURCE_SYSTEM)
    asset(session, "svc-api", "checkmarx", plane=Plane.PRODUCT.value)

    sources = plane_sources(session)
    assert sources[Plane.CORPORATE.value] == "Rapid7 InsightVM (UK console)"
    assert sources[Plane.PRODUCT.value] == "Checkmarx One SBOM"


def test_a_plane_fed_by_two_systems_names_both(session):
    from app.routes.wall import plane_sources

    asset(session, "svc-api", SOURCE_SYSTEM, plane=Plane.PRODUCT.value)
    asset(session, "svc-api", "checkmarx", plane=Plane.PRODUCT.value, product="lib")
    assert plane_sources(session)[Plane.PRODUCT.value] == (
        "Checkmarx One SBOM + Rapid7 InsightVM (UK console)")


def test_an_empty_plane_borrows_nobody_s_credibility(session):
    """Answerability is reported per plane. An empty product plane must not be
    captioned with the name of a system that supplied nothing to it."""
    from app.routes.wall import answerable_by_plane

    asset(session, "web-01", SOURCE_SYSTEM)
    product = [p for p in answerable_by_plane(session)
               if p["plane"] == Plane.PRODUCT.value][0]
    assert product["source_label"] == "no inventory source"
    assert product["tracked"] == 0
    assert product["answerable_pct"] == 0.0


def test_a_seeded_plane_says_so(session):
    from app.routes.wall import plane_sources

    asset(session, "mock-1", SEED_PREFIX + "checkmarx", plane=Plane.PRODUCT.value)
    assert "mock" in plane_sources(session)[Plane.PRODUCT.value]
