"""SQL Server names the fix on each branch, not the affected set.

The largest single group of misses on the board: 95 pairs where Rapid7 said a
host was vulnerable and we said it was not.

CVE-2024-20701 carries, for SQL Server 2019:

    version 15.0.2116.2      <- the GDR branch fix
    version 15.0.4382.1      <- the CU branch fix

Two branches, patched independently, one named build each. Exact-matching them
called a host on 15.0.4375.4 - seven builds below the fix on its own branch -
not affected.

This is the convention `oracle_lines` already implements ("names the LAST
affected build on each release line"), one level of the version deeper. What
makes it deeper is that SQL Server runs two branches inside one release, and
the thousands digit of the build number is which branch you are on.

THE TRAP, and why the naive fix is not available: collapse both branches to
"15.0", take the newest named build, and 15.0.2180.2 - a GDR build correctly
patched past 2116.2, on 83 hosts - gets judged against the CU build 4382.1 and
called vulnerable. That trades 95 misses for ~90 over-calls on a board whose
we_overcall has never left zero.
"""
from __future__ import annotations

import pytest

from app.core.versions import in_affected_range, servicing_branch


def rng(product, version, vendor="microsoft"):
    return {"vendor": vendor, "product": product, "version": version,
            "update_qualified": False, "base_version": version, "update_level": None,
            "start_including": None, "start_excluding": None,
            "end_including": None, "end_excluding": None, "target_sw": None}


# CVE-2024-20701, scoped to one product as evidence_for would hand it over.
SQL2019 = [rng("sql server 2019", "15.0.2116.2"),
           rng("sql server 2019", "15.0.4382.1")]
SQL2022 = [rng("sql server 2022", "16.0.1121.4"),
           rng("sql server 2022", "16.0.4131.2")]


# ------------------------------------------------------- the branch itself

def test_the_branch_is_the_thousands_digit_of_the_build():
    assert servicing_branch("15.0.4382.1") == ((15, 0, 4), (4382, 1))
    assert servicing_branch("15.0.2116.2") == ((15, 0, 2), (2116, 2))


@pytest.mark.parametrize("version", ["15.0", "15.0.4382", "SP1", None, "", "abc"])
def test_anything_that_is_not_a_four_part_build_is_not_a_branch(version):
    assert servicing_branch(version) is None


# ------------------------------------------------------------ the 95 misses

@pytest.mark.parametrize("installed", ["15.0.4375.4", "15.0.4365.2", "15.0.4198.2"])
def test_a_cu_build_below_the_cu_fix_is_affected(installed):
    assert in_affected_range(installed, SQL2019, None) is True


@pytest.mark.parametrize("installed", ["15.0.2000.5", "15.0.2080.9", "15.0.2104.1"])
def test_a_gdr_build_below_the_gdr_fix_is_affected(installed):
    assert in_affected_range(installed, SQL2019, None) is True


# --------------------------------------------- what must NOT become a miss

@pytest.mark.parametrize("installed,hosts", [
    ("15.0.2170.1", 7),
    ("15.0.2180.2", 83),   # the one the naive fix would have broken
])
def test_a_gdr_build_above_the_gdr_fix_stays_not_affected(installed, hosts):
    """Judged against ITS OWN branch, never against the CU build."""
    assert in_affected_range(installed, SQL2019, None) is False


@pytest.mark.parametrize("installed", ["15.0.4480.2", "15.0.4470.1", "15.0.4430.1"])
def test_a_cu_build_above_the_cu_fix_stays_not_affected(installed):
    assert in_affected_range(installed, SQL2019, None) is False


def test_the_named_build_itself_is_affected():
    """NVD marks it vulnerable=true, so it is the last affected build."""
    assert in_affected_range("15.0.4382.1", SQL2019, None) is True
    assert in_affected_range("15.0.2116.2", SQL2019, None) is True


# ------------------------------------------------- a branch nobody names

def test_a_branch_the_advisory_never_names_is_undecidable():
    """14.0.1000.169 is RTM - below every fix, on a branch neither entry names.
    Not affected would be a false negative; affected would be inventing
    evidence. Unknown is the honest answer."""
    sql2017 = [rng("sql server 2017", "14.0.2056.2"),
               rng("sql server 2017", "14.0.3471.2")]
    assert in_affected_range("14.0.1000.169", sql2017, None) is None


# --------------------------------------------------- the same across 2022

@pytest.mark.parametrize("installed,expected", [
    ("16.0.1000.6", True),    # 29 hosts, GDR below 1121.4
    ("16.0.1190.2", False),   # 39 hosts, GDR above it
    ("16.0.4135.4", False),   # CU above 4131.2
    ("16.0.4265.3", False),   # 81 hosts, CU well above
])
def test_sql_server_2022_branches(installed, expected):
    assert in_affected_range(installed, SQL2022, None) is expected


# ------------------------------------------- the rule stays scoped

def test_another_vendor_that_enumerates_is_untouched():
    """Adobe lists every affected update, so an exact version means exactly
    that version and silence is a real negative. This rule must not reach it."""
    adobe = [rng("coldfusion", "2023.0.4", vendor="adobe"),
             rng("coldfusion", "2023.0.5", vendor="adobe")]
    assert in_affected_range("2023.0.5", adobe, None) is True
    assert in_affected_range("2023.0.1", adobe, None) is False


def test_a_four_part_build_of_an_unlisted_product_is_untouched():
    other = [rng("some appliance", "15.0.4382.1", vendor="acme")]
    assert in_affected_range("15.0.4375.4", other, None) is False
