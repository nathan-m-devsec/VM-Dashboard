"""Real site placement, and the console's own answer to "did we look?".

Two changes meet here. `site` used to be the literal string "UK" on every row -
one bar on a chart headed "Coverage by site", which is not a coverage chart,
it is a total with a label on it. And coverage was inferred from an agent being
installed, when the console will say outright whether it ever assessed the host.

The second one only ever takes coverage AWAY, which is the direction that
matters: a CONFIRMED_ABSENT built on a host nobody assessed is the failure this
board exists to prevent.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import distinct, select

from app.core.confidence import AssetView, _is_covered
from app.db import Base
from app.jobs import inventory
from app.jobs.inventory import UNFINGERPRINTED, UNPLACED_SITE, choose_primary_sites
from app.models import Asset, covered_asset_clause


# --------------------------------------------------------- one site per asset

AGENTS = "Rapid7 Insight Agents"
SIZES = {AGENTS: 1398, "Demo Internal - Gateway": 8, "Internal - Mgmt VLAN": 45,
         "Demo External - All Addresses": 5}


def test_a_host_in_one_site_gets_that_site():
    assert choose_primary_sites({7: {"Demo Internal - Gateway"}}, SIZES) == {
        7: "Demo Internal - Gateway"}


def test_the_specific_site_beats_the_agent_catch_all():
    """A broad agent site yields to a more specific membership."""
    got = choose_primary_sites({7: {AGENTS, "Demo Internal - Gateway"}}, SIZES)
    assert got[7] == "Demo Internal - Gateway"


def test_the_smaller_of_two_real_sites_wins():
    got = choose_primary_sites(
        {7: {"Internal - Mgmt VLAN", "Demo External - All Addresses"}}, SIZES)
    assert got[7] == "Demo External - All Addresses"


def test_a_tie_is_broken_by_name_not_by_dict_order():
    """A site chart that reshuffles between runs reads as the estate moving."""
    sizes = {"B site": 10, "A site": 10}
    first = choose_primary_sites({7: {"B site", "A site"}}, sizes)
    second = choose_primary_sites({7: {"A site", "B site"}}, sizes)
    assert first == second == {7: "A site"}


def test_an_asset_in_no_site_is_left_alone_rather_than_invented():
    assert choose_primary_sites({7: set()}, SIZES) == {}


def test_an_unknown_site_name_does_not_crash_the_rule():
    assert choose_primary_sites({7: {"Brand New Site"}}, {}) == {7: "Brand New Site"}


# ------------------------------------------------------ the site reaches a row


def test_asset_rows_carry_the_site_they_were_found_in():
    rows = inventory.asset_rows(
        {"id": 1, "hostName": "H", "software": [{"product": "Chrome", "version": "1"}]},
        None, "Demo Internal - Gateway",
    )
    assert rows and all(r["site"] == "Demo Internal - Gateway" for r in rows)


def test_a_row_is_never_labelled_uk_again():
    rows = inventory.asset_rows({"id": 1, "hostName": "H",
                                 "software": [{"product": "Chrome", "version": "1"}]})
    assert all(r["site"] == UNPLACED_SITE for r in rows)


@pytest.mark.parametrize("value", [True, False, None])
def test_the_consoles_assessment_flag_is_read_verbatim(value):
    rows = inventory.asset_rows(
        {"id": 1, "hostName": "H", "assessedForVulnerabilities": value,
         "software": [{"product": "Chrome", "version": "1"}]}, None, "S")
    assert all(r["assessed_for_vulns"] is value for r in rows)


def test_a_console_that_says_nothing_leaves_it_unknown():
    rows = inventory.asset_rows({"id": 1, "hostName": "H",
                                 "software": [{"product": "Chrome", "version": "1"}]},
                                None, "S")
    assert all(r["assessed_for_vulns"] is None for r in rows)


# ------------------------------------------------------------- what "covered"means


def view(**over):
    base = dict(hostname="h1", site="S", plane="corporate", vendor="v", product="p",
                version="1", last_scanned_at=datetime(2026, 9, 1),
                agent_present=False, credentialed_scan=False, assessed_for_vulns=None)
    base.update(over)
    return AssetView(**base)


def test_an_unassessed_host_is_not_covered_even_with_an_agent():
    """An agent that is installed but has never run an assessment is exactly
    the host a "we looked and it is clean" must not be built on."""
    assert _is_covered(view(agent_present=True, assessed_for_vulns=False)) is False


def test_an_unassessed_host_is_not_covered_even_with_software_reported():
    assert _is_covered(view(credentialed_scan=True, assessed_for_vulns=False)) is False


def test_silence_from_the_console_keeps_the_old_inference():
    """NULL is not False. Older and seeded rows have no flag, and adding the
    field must not silently shrink the estate's coverage."""
    assert _is_covered(view(agent_present=True, assessed_for_vulns=None)) is True


def test_being_assessed_does_not_by_itself_grant_coverage():
    """An uncredentialed network scan is an assessment, but it cannot read
    installed versions. The flag is allowed to withdraw coverage, not to
    manufacture it."""
    assert _is_covered(view(assessed_for_vulns=True)) is False


def test_assessed_and_agented_is_covered():
    assert _is_covered(view(agent_present=True, assessed_for_vulns=True)) is True


# ------------------------------------------- the SQL twin must not drift

TRUTH_TABLE = [
    (agent, cred, assessed)
    for agent in (True, False)
    for cred in (True, False)
    for assessed in (True, False, None)
]


def test_the_sql_clause_agrees_with_the_python_rule(tmp_path):
    """Two definitions of "covered" - one in the resolver, one in the tiles
    that report it. They were written out twice before this; a page that
    disagrees with the resolver about who was scanned is worse than no page."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)

    with Session(engine) as s:
        for i, (agent, cred, assessed) in enumerate(TRUTH_TABLE):
            s.add(Asset(hostname=f"h{i}", site="S", plane="corporate", vendor="v",
                        product="p", version="1", source_system="test",
                        agent_present=agent, credentialed_scan=cred,
                        assessed_for_vulns=assessed))
        s.commit()

        sql_covered = set(s.execute(
            select(distinct(Asset.hostname)).where(covered_asset_clause())).scalars())

    py_covered = {
        f"h{i}" for i, (agent, cred, assessed) in enumerate(TRUTH_TABLE)
        if _is_covered(view(agent_present=agent, credentialed_scan=cred,
                            assessed_for_vulns=assessed))
    }
    assert sql_covered == py_covered
    assert py_covered, "the table would pass vacuously if nothing were covered"


# ------------------------------------------- hosts the console knows nothing about


BARE = {"id": 8301, "hostName": "EXT-1", "ip": "203.0.113.9", "history": []}


def test_an_asset_with_no_software_and_no_os_still_reaches_the_estate():
    """It used to produce no rows at all, so the host vanished. "External - AWS
    WAN IPs" is four such assets: the console knows the machine exists and has
    never fingerprinted it. Dropping them flattered the coverage figures by
    hiding their worst cases."""
    rows = inventory.asset_rows(BARE, None, "External - AWS WAN IPs")
    assert len(rows) == 1
    assert rows[0]["product"] == UNFINGERPRINTED
    assert rows[0]["site"] == "External - AWS WAN IPs"


def test_the_placeholder_host_reads_as_uncovered():
    row = inventory.asset_rows(BARE, None, "S")[0]
    assert row["credentialed_scan"] is False
    assert _is_covered(view(credentialed_scan=row["credentialed_scan"],
                            agent_present=row["agent_present"])) is False


def test_the_placeholder_keeps_the_address_so_the_host_is_identifiable():
    assert inventory.asset_rows(BARE, None, "S")[0]["ip_address"] == "203.0.113.9"


def test_the_placeholder_can_never_match_an_advisory():
    """It counts for coverage and for nothing else. A host we know nothing
    about must not be paired with a CVE on the strength of a placeholder."""
    from app.core.matching import products_match

    for real in ("chrome", "Google Chrome", "tomcat", "windows", "log4j", "unknown"):
        assert products_match(real, UNFINGERPRINTED) is False


def test_a_placeholder_is_not_added_when_an_os_was_fingerprinted():
    rows = inventory.asset_rows(
        {"id": 1, "hostName": "H", "osFingerprint": {"vendor": "Microsoft",
                                                     "product": "Windows 11"}}, None, "S")
    # canon_product() normalises "Windows 11" to "Windows"; what matters here
    # is only that a real fingerprint suppresses the stand-in.
    assert [r["product"] for r in rows] == ["Windows"]


def test_a_placeholder_is_not_added_when_software_was_reported():
    rows = inventory.asset_rows(
        {"id": 1, "hostName": "H",
         "software": [{"vendor": "Google", "product": "Chrome", "version": "1"}]}, None, "S")
    assert UNFINGERPRINTED not in [r["product"] for r in rows]


def test_software_entries_with_no_product_name_do_not_suppress_the_placeholder():
    """Entries without a product are skipped, so an asset whose whole software
    list is unusable still ends up with no rows - and still needs the stand-in."""
    rows = inventory.asset_rows(
        {"id": 1, "hostName": "H", "software": [{"vendor": "X", "product": ""}]}, None, "S")
    assert [r["product"] for r in rows] == [UNFINGERPRINTED]
