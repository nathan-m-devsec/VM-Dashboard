"""A site with hosts in it must never render as a site with none.

`Asset.site` holds ONE site per host so the estate totals stay a partition.
That choice is lossy and it lost a real site: four of the five hosts in
"Demo External - Hosting" are also in "Demo External - All Addresses", which is the same
size, so the alphabetical tie-break took them - and the site chart, built by
grouping on `Asset.site`, then had no Colo row at all. The console said
five hosts. The board said the site did not exist.

Membership is now kept alongside placement. The two answer different questions
and are allowed to disagree; what is not allowed is the chart answering the
membership question with the placement data.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.sites import hosts_by_site
from app.db import Base
from app.jobs.inventory import site_memberships
from app.models import Asset, AssetSite

COLO = "Demo External - Hosting"
WAN = "Demo External - All Addresses"
AGENTS = "Rapid7 Insight Agents"


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 's.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def asset(s, hostname, site, covered=True):
    s.add(Asset(hostname=hostname, site=site, plane="corporate",
                vendor="Microsoft", product="Windows Server", version="2019",
                source_system="rapid7-console-uk", last_scanned_at=datetime(2026, 9, 1),
                agent_present=covered, credentialed_scan=covered,
                ip_address="10.0.0.1", console_asset_id=1,
                assessed_for_vulns=True))
    s.flush()


# ------------------------------------------------- building the memberships

def test_every_site_an_asset_belongs_to_is_kept():
    rows = site_memberships({565: [{"hostname": "edge-a"}]}, {565: {WAN, COLO}})
    assert {r["site"] for r in rows} == {WAN, COLO}
    assert {r["hostname"] for r in rows} == {"edge-a"}


def test_two_console_records_for_one_machine_pool_their_sites():
    """55 console records collapse into 7 hostnames; the sites must not be lost
    with the duplicate records."""
    rows = site_memberships(
        {1: [{"hostname": "box"}], 2: [{"hostname": "box"}]},
        {1: {AGENTS}, 2: {"Demo Internal - Gateway"}},
    )
    assert {r["site"] for r in rows} == {AGENTS, "Demo Internal - Gateway"}
    assert {r["hostname"] for r in rows} == {"box"}


def test_the_hostname_used_is_the_one_after_disambiguation():
    """`_disambiguate_hostnames` rewrites rows in place before this runs, so a
    split name must carry its sites, not the pre-split name."""
    rows = site_memberships({9: [{"hostname": "shared (10.0.0.7)"}]}, {9: {WAN}})
    assert rows == [{"hostname": "shared (10.0.0.7)", "site": WAN}]


def test_an_asset_in_no_visible_site_contributes_nothing():
    assert site_memberships({1: [{"hostname": "stray"}]}, {}) == []


# ------------------------------------------------------- reading them back

def test_the_lost_site_is_visible_again(session):
    """The regression, in the shape it actually occurred."""
    for host in ("edge-a", "edge-b"):
        asset(session, host, WAN)            # placement sent both to WAN
        session.add(AssetSite(hostname=host, site=WAN))
        session.add(AssetSite(hostname=host, site=COLO))
    session.flush()

    by_site = hosts_by_site(session)
    assert by_site[COLO] == {"edge-a", "edge-b"}
    assert by_site[WAN] == {"edge-a", "edge-b"}


def test_a_host_in_two_sites_is_counted_in_both(session):
    asset(session, "edge-a", WAN)
    session.add_all([AssetSite(hostname="edge-a", site=WAN),
                     AssetSite(hostname="edge-a", site=COLO)])
    session.flush()

    by_site = hosts_by_site(session)
    assert sum(len(h) for h in by_site.values()) == 2
    assert len({h for hosts in by_site.values() for h in hosts}) == 1


def test_it_falls_back_to_placement_when_nothing_was_collected(session):
    """A mock estate, or a database whose last sweep predates the table. The
    fallback is the old answer, not an empty chart."""
    asset(session, "seeded", "UK")
    assert hosts_by_site(session) == {"UK": {"seeded"}}
