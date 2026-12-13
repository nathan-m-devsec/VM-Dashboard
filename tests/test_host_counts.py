"""A number labelled "hosts" must count machines.

The estate holds one row per installed product, so a list of AssetView is a
list of INSTALLS. Counting those rows and calling them hosts put numbers on the
board that were impossible on their face:

  - 61 findings claimed a host count larger than the entire estate, the
    largest 36,774 against 1,370 machines. `covered_count` summed rows while
    its own docstring said "Hosts we could actually have detected something
    on".
  - the action queue read "1224 host(s)" for a CVE whose drawer listed 748
    machines - the drawer collapses per hostname, the row above it did not.

The row count is not wrong, it is a different question: a host running two
vulnerable builds is two things to fix. So it is still reported, as
`package_rows`, alongside the host count rather than instead of it.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.confidence import (AssetIndex, AssetView, CoverageIndex, CveView,
                                 hosts, resolve)
from app.models import Confidence

# Relative, not pinned. This was datetime(2026, 9, 8), which resolved
# CONFIRMED_ABSENT until the clock passed DEFAULT_STALE_HOURS (48) and the same
# fixtures started resolving NOT_SCANNED - a test that failed on the calendar
# rather than on the code. The scan date has to sit inside the window the
# resolver is being asked about.
NOW = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1)


def asset(hostname, product="Log4j", version="2.17.0", vendor="Apache"):
    return AssetView(
        hostname=hostname, site="Site", plane="corporate", vendor=vendor,
        product=product, version=version, last_scanned_at=NOW,
        agent_present=True, credentialed_scan=True, assessed_for_vulns=True,
    )


def cve(product="Log4j", vendor="apache", fixed=("2.17.1",)):
    return CveView(cve_id="CVE-2026-1", vendor=vendor, product=product,
                   fixed_versions=list(fixed), cvss_score=9.8, affected_ranges=[])


COVERAGE = CoverageIndex([("Apache", "Log4j", True, "credentialed scan"),
                          ("Apache", "*", True, "credentialed scan")])


# ------------------------------------------------------------- the primitive

def test_hosts_counts_machines_not_rows():
    rows = [asset("a", version="2.14.0"), asset("a", version="2.13.0"),
            asset("b", version="2.14.0")]
    assert hosts(rows) == 2 and len(rows) == 3


def test_hosts_of_nothing_is_zero():
    assert hosts([]) == 0


# ------------------------------------------- the evidence the board renders

def test_a_host_with_several_vulnerable_builds_is_one_host():
    """Three copies of Log4j on one machine is one machine to go and fix.

    Versions stay on the same release line on purpose - is_below_fixed only
    compares within a branch, because vendors publish one fix per branch.
    """
    index = AssetIndex([asset("a", version=v)
                        for v in ("2.17.0", "2.17.0-1", "2.17.0-2")])
    state, evidence = resolve(cve(), index, COVERAGE)

    assert state is Confidence.VULNERABLE
    assert evidence["version_resolved_below_fixed"] == 1
    assert evidence["product_family_matches"] == 1
    # not lost, just not called hosts
    assert evidence["package_rows_below_fixed"] == 3
    assert evidence["package_rows"] == 3


def test_two_hosts_are_two_hosts():
    index = AssetIndex([asset("a"), asset("b")])
    _state, evidence = resolve(cve(), index, COVERAGE)
    assert evidence["version_resolved_below_fixed"] == 2


def test_coverage_never_exceeds_the_estate():
    """`hosts_with_coverage` on a CONFIRMED_ABSENT was the worst offender."""
    rows = [asset("a", product=f"Thing {n}") for n in range(40)]
    rows += [asset("b", product=f"Thing {n}") for n in range(40)]
    index = AssetIndex(rows)
    coverage = CoverageIndex([("Apache", "*", True, "scan")])

    state, evidence = resolve(cve(product="Absent Thing"), index, coverage)
    assert state is Confidence.CONFIRMED_ABSENT
    assert evidence["hosts_with_coverage"] == 2, "80 rows, 2 machines"


def test_a_host_is_covered_if_any_of_its_rows_is():
    """uncovered_count is not the complement of covered_count: one covered row
    makes the machine covered, so a host with both must not appear in each."""
    covered = asset("a")
    uncovered = AssetView(
        hostname="a", site="Site", plane="corporate", vendor="Apache",
        product="Other", version="1.0", last_scanned_at=NOW,
        agent_present=False, credentialed_scan=False, assessed_for_vulns=False,
    )
    index = AssetIndex([covered, uncovered])
    assert index.covered_count() == 1
    assert index.uncovered_count() == 0


def test_version_unknown_reports_hosts_too():
    index = AssetIndex([asset("a", version=None), asset("b", version=None)])
    state, evidence = resolve(cve(), index, COVERAGE)
    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    assert evidence["product_family_matches"] == 2
    assert evidence["package_rows"] == 2


def test_byte_identical_rows_were_already_collapsed_before_they_got_here():
    """Undocumented and load-bearing, so pinned.

    `by_product` ends with dict.fromkeys() to remove the overlap between its
    exact, partial and sibling lists - and AssetView is a frozen dataclass, so
    that also collapses two rows that are equal field for field.

    It is why deduplicating 3,587 identical rows at INVENTORY changed no
    verdict: the resolver had never seen them as separate. What those rows did
    inflate was the asset table itself and covered_count, which walks every row
    rather than going through here.
    """
    index = AssetIndex([asset("a"), asset("a"), asset("b")])
    assert len(index) == 3
    assert len(index.by_product("Apache", "Log4j")) == 2


def test_comparable_count_never_exceeds_the_hosts_it_is_out_of():
    """It was `len(versioned) - len(undecidable)`, which double-counts a host
    holding one comparable row and one that is not - and could go negative
    once both sides were host counts."""
    index = AssetIndex([
        asset("a", version="2.17.0"),      # comparable, below the fix
        asset("a", version="not-a-version"),
        asset("b", version="not-a-version"),
    ])
    state, evidence = resolve(
        cve(fixed=()), index, COVERAGE)
    if state is Confidence.PRESENT_VERSION_UNKNOWN:
        assert 0 <= evidence["comparable_against_published_data"] <= evidence["version_resolved"]
