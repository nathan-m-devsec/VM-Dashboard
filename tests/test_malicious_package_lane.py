"""
The malicious_package lane.

Every item on this lane is malicious by definition, so the gate does not ask
whether it is bad -- it asks whether WE pull it. These tests pin that, and pin
the two decisions that are easy to "tidy" into something wrong later: the lane
drops (because ~33 a day would otherwise bury the board) and a match is
actioned without any severity test.
"""
import pytest

from app.collectors.github_advisory import GithubAdvisoryCollector
from app.core.lanes import (LANES, Disposition, GateContext, apply_gate,
                            malicious_package_gate)


def ctx(**kw):
    return GateContext(title=kw.pop("title", "malicious package"),
                       summary=kw.pop("summary", ""), **kw)


# --- the gate ---

def test_a_package_we_pull_is_actioned():
    r = malicious_package_gate(ctx(label="lodash", packages_pulled=("lodash",)))
    assert r.disposition is Disposition.ACTIONED
    assert "lodash" in r.reason


def test_a_package_we_do_not_pull_is_dropped_with_a_reason():
    r = malicious_package_gate(ctx(label="niksinnkatalapp"))
    assert r.disposition is Disposition.DROPPED
    assert "no project" in r.reason.lower()


def test_a_match_is_actioned_with_no_severity_or_kev():
    """Everywhere else severity decides urgency. Here a package we ship turning
    up in a malware feed IS the finding -- there is no version of it that waits
    until tomorrow, so no severity signal is required."""
    r = malicious_package_gate(ctx(label="lodash", packages_pulled=("lodash",),
                                   severity=None, cvss_score=None, kev_ids=set()))
    assert r.disposition is Disposition.ACTIONED
    assert r.score == 1.0


def test_the_reason_names_the_packages_so_it_is_actionable_without_a_click():
    r = malicious_package_gate(ctx(label="x", packages_pulled=("a-pkg", "b-pkg", "c-pkg", "d-pkg")))
    assert "a-pkg" in r.reason and "+1" in r.reason


# --- the lane's contract ---

def test_the_lane_is_allowed_to_drop():
    """may_drop=False would add ~12,000 critical items a year, almost none of
    them ours. Dropped is not discarded: the reason is kept and the item stays
    readable in Intake."""
    assert LANES["malicious_package"].may_drop is True


def test_apply_gate_lets_the_drop_through():
    """apply_gate enforces the may_drop contract at the boundary, so this is
    the check that the drop actually survives to the caller."""
    result = apply_gate("malicious_package", ctx(label="something-nobody-pulls"))
    assert result.disposition is Disposition.DROPPED


# --- the collector wiring ---

def test_the_malware_collector_uses_its_own_lane_and_name():
    c = GithubAdvisoryCollector(malware_only=True)
    assert c.lane == "malicious_package"
    assert "malicious" in c.name.lower()


def test_the_default_and_ai_collectors_are_unchanged():
    assert GithubAdvisoryCollector().lane == "vendor_advisory"
    assert GithubAdvisoryCollector(ai_only=True).lane == "ai_intel"


def test_malware_and_ai_modes_are_independent():
    c = GithubAdvisoryCollector(malware_only=True)
    assert c.malware_only is True and c.ai_only is False
