"""Lane gates. The contract that matters is: no-drop lanes never drop."""
from __future__ import annotations

import pytest

from app.core.lanes import (
    LANES,
    GateContext,
    applicable_lanes,
    apply_gate,
    effective_disposition,
    extract_cve,
    relevance_score,
)
from app.models import Disposition

WATCHLIST = {
    "Okta": ["okta", "okta inc"],
    "Checkmarx": ["checkmarx one", "checkmarx ast", "kics"],
    "Zendesk": ["zendesk"],
}
TIERS = {"Okta": 1, "Checkmarx": 1, "Zendesk": 2}


def ctx(title, summary="", **kw):
    kw.setdefault("watchlist", WATCHLIST)
    kw.setdefault("watchlist_tiers", TIERS)
    return GateContext(title=title, summary=summary, **kw)


# ---------------------------------------------------------------- the contract


@pytest.mark.parametrize(
    "lane_key", [k for k, lane in LANES.items() if not lane.may_drop]
)
def test_no_drop_lanes_never_drop_anything(lane_key):
    """watchlist, kev_epss, ai_intel and situational may not lose an item.

    This is the specific failure being fixed: a single gate deleted a breach
    story that had no CVE and no asset match. Feed exactly that shape in.
    """
    nothing_matches = ctx(
        "Large-scale credential exposure at a consumer platform",
        "No CVE. No vendor of ours. No asset match.",
    )
    result = apply_gate(lane_key, nothing_matches)
    assert result.disposition is not Disposition.DROPPED
    assert result.reason


def test_a_rogue_gate_returning_dropped_on_a_no_drop_lane_is_coerced():
    """A bug in a gate must not be able to silently lose an item."""
    from app.core.lanes import GateResult, Lane
    import app.core.lanes as lanes_module

    rogue = Lane(
        "rogue", "Rogue", lambda c: GateResult(Disposition.DROPPED, "oops"),
        may_drop=False, gate_label="broken", description="test double",
    )
    lanes_module.LANES["rogue"] = rogue
    try:
        result = apply_gate("rogue", ctx("anything"))
        assert result.disposition is Disposition.FILED
        assert "coerced to FILED" in result.reason
    finally:
        del lanes_module.LANES["rogue"]


def test_only_these_three_lanes_are_allowed_to_drop():
    """An exact set, not a count, because the cost of a wrong may_drop is
    one-directional: a lane that drops when it should not loses findings
    silently. malicious_package drops because GitHub publishes ~33 malware
    advisories a day and almost none of them are packages we pull -- the drop
    keeps the board readable, and the reason keeps the item in Intake."""
    droppers = {k for k, lane in LANES.items() if lane.may_drop}
    assert droppers == {"vendor_advisory", "general_news", "malicious_package"}


def test_every_dropped_result_carries_a_reason():
    """A drop with no reason is invisible, which defeats the Intake view."""
    result = apply_gate("general_news", ctx("Cryptocurrency exchange outage", "nothing relevant"))
    assert result.disposition is Disposition.DROPPED
    assert "Dropped by:" in result.reason
    assert len(result.reason) > 20


# ---------------------------------------------------------------- individual gates


def test_situational_lane_has_no_drop_rule_at_all():
    result = apply_gate("situational", ctx("Anything at all", ""))
    assert result.disposition is Disposition.FILED
    assert "no drop rule" in result.reason.lower()


def test_vendor_advisory_drops_when_nothing_in_the_estate_runs_it():
    result = apply_gate("vendor_advisory", ctx("Some product nobody here runs", ""))
    assert result.disposition is Disposition.DROPPED
    assert "no host in the inventory" in result.reason


def test_vendor_advisory_files_a_match_that_is_not_urgent():
    result = apply_gate(
        "vendor_advisory",
        ctx("Routine platform update", "", asset_match_count=412, severity="Moderate"),
    )
    assert result.disposition is Disposition.FILED
    assert "412" in result.reason


def test_vendor_advisory_actions_a_match_that_is_on_kev():
    result = apply_gate(
        "vendor_advisory",
        ctx("Exploited flaw", "", cve_id="CVE-2026-1", kev_ids={"CVE-2026-1"},
            asset_match_count=41),
    )
    assert result.disposition is Disposition.ACTIONED
    assert "KEV" in result.reason


def test_vendor_advisory_keeps_a_kev_cve_even_with_no_asset_match():
    result = apply_gate(
        "vendor_advisory",
        ctx("Exploited flaw in something else", "", cve_id="CVE-2026-2",
            kev_ids={"CVE-2026-2"}, asset_match_count=0),
    )
    assert result.disposition is Disposition.FILED


def test_watchlist_files_a_tier_3_mention_and_actions_a_severe_tier_1_one():
    quiet = apply_gate("watchlist", ctx("Zendesk publishes a changelog", ""))
    assert quiet.disposition is Disposition.FILED
    assert "Zendesk" in quiet.reason

    severe = apply_gate(
        "watchlist",
        ctx("Okta discloses an authentication flaw", "", severity="critical"),
    )
    assert severe.disposition is Disposition.ACTIONED
    assert "Okta" in severe.reason


def test_kev_epss_actions_a_threshold_crossing():
    result = apply_gate(
        "kev_epss",
        ctx("Score moved", "", cve_id="CVE-2026-3", epss_crossings={"CVE-2026-3"}),
    )
    assert result.disposition is Disposition.ACTIONED
    assert "EPSS" in result.reason


def test_ai_lane_matches_a_vector_keyword():
    result = apply_gate("ai_intel", ctx("MCP tool poisoning and rug pulls", ""))
    assert result.disposition is not Disposition.DROPPED
    assert result.matched_on == "mcp"


# ---------------------------------------------------------------- multi-lane routing


def test_a_news_item_naming_a_supplier_also_reaches_the_watchlist_lane():
    """The fix, end to end: one gate would have dropped this. Several do not."""
    story = ctx(
        "Identity provider discloses a breach of its support system",
        "Okta says attackers accessed a support case management system.",
    )
    lanes = applicable_lanes("general_news", story, has_vendor_match=True)
    assert "watchlist" in lanes

    verdicts = [apply_gate(lane, story).disposition.value for lane in lanes]
    assert effective_disposition(verdicts) != Disposition.DROPPED.value


def test_an_exploited_cve_reaches_the_kev_lane_from_any_source():
    story = ctx("Something obscure", "", cve_id="CVE-2026-9", kev_ids={"CVE-2026-9"})
    assert "kev_epss" in applicable_lanes("general_news", story, has_vendor_match=False)


def test_effective_disposition_takes_the_strongest_verdict():
    assert effective_disposition(["dropped", "filed"]) == "filed"
    assert effective_disposition(["dropped", "filed", "actioned"]) == "actioned"
    assert effective_disposition(["dropped"]) == "dropped"
    assert effective_disposition([]) == "dropped"


# ---------------------------------------------------------------- helpers


def test_relevance_score_is_explainable():
    score, hits = relevance_score(
        ctx("Actively exploited zero-day in a SaaS platform", "", cve_id="CVE-2026-4",
            asset_match_count=3)
    )
    assert score > 0.7
    # Every point on the board has to be traceable to something named.
    assert any("CVE-2026-4" in h for h in hits)
    assert "actively exploited" in hits


def test_extract_cve_finds_an_id_in_free_text():
    assert extract_cve("see cve-2026-59114 for detail") == "CVE-2026-59114"
    assert extract_cve("no identifier here") is None
