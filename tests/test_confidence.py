"""The confidence resolver. Every branch, plus the rules that must not bend."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.core.confidence import (
    AssetIndex,
    AssetView,
    CoverageIndex,
    CveView,
    answerable_pct,
    resolve,
    why_text,
)
from app.models import ANSWERABLE, Confidence

NOW = datetime(2026, 9, 1, 8, 0, 0)


def asset(
    vendor="PaperCut",
    product="NG/MF",
    version="22.1.3",
    scanned_hours_ago=6,
    credentialed=True,
    agent=False,
    site="UK",
    plane="corporate",
    hostname="lon-uk-0001",
):
    return AssetView(
        hostname=hostname,
        site=site,
        plane=plane,
        vendor=vendor,
        product=product,
        version=version,
        last_scanned_at=None if scanned_hours_ago is None else NOW - timedelta(hours=scanned_hours_ago),
        agent_present=agent,
        credentialed_scan=credentialed,
    )


def index(assets):
    return AssetIndex(assets, now=NOW)


FULL_COVERAGE = CoverageIndex([("PaperCut", "*", True, "Rapid7 InsightVM")])
NO_COVERAGE = CoverageIndex([("PaperCut", "*", False, None)])


# ---------------------------------------------------------------- the five states


def test_outside_toolset_when_nothing_can_fingerprint_it():
    cve = CveView("CVE-2026-0768", "Langflow", "Langflow", ["1.4.3"])
    state, evidence = resolve(cve, index([asset()]), FULL_COVERAGE)

    assert state is Confidence.OUTSIDE_TOOLSET
    assert evidence["asset_matches"] == 0
    assert evidence["fingerprint_coverage"] == "none"
    # The evidence has to say why zero is not a negative result.
    assert "not a negative result" in evidence["note"]


def test_not_scanned_when_coverage_exists_but_the_scan_is_stale():
    stale = asset(product="Mobility Print", scanned_hours_ago=200, credentialed=False)
    cve = CveView("CVE-2026-1111", "PaperCut", "NG/MF", ["22.1.5"])

    state, evidence = resolve(cve, index([stale]), FULL_COVERAGE, stale_hours=48)

    assert state is Confidence.NOT_SCANNED
    assert evidence["hosts_scanned_within_window"] == 0
    assert evidence["window_hours"] == 48


def test_confirmed_absent_needs_positive_coverage_evidence():
    covered = asset(product="Mobility Print", scanned_hours_ago=2, credentialed=True)
    cve = CveView("CVE-2026-2222", "PaperCut", "NG/MF", ["22.1.5"])

    state, evidence = resolve(cve, index([covered]), FULL_COVERAGE)

    assert state is Confidence.CONFIRMED_ABSENT
    assert evidence["hosts_with_coverage"] >= 1
    assert evidence["affected_builds_found"] == 0


def test_present_version_unknown_when_no_build_string_was_captured():
    cve = CveView("CVE-2026-3333", "PaperCut", "NG/MF", ["22.1.5"])
    state, evidence = resolve(cve, index([asset(version=None)]), FULL_COVERAGE)

    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    assert evidence["product_family_matches"] == 1
    assert evidence["version_resolved"] == 0


def test_vulnerable_when_a_resolved_build_is_below_the_fixed_release():
    cve = CveView("CVE-2026-59114", "PaperCut", "NG/MF", ["22.1.5"])
    assets = index([asset(version="22.1.3"), asset(version="22.1.6", hostname="lon-uk-0002")])

    state, evidence = resolve(cve, assets, FULL_COVERAGE)

    assert state is Confidence.VULNERABLE
    assert evidence["product_family_matches"] == 2
    assert evidence["version_resolved_below_fixed"] == 1


def test_all_hosts_above_the_fixed_release_is_a_real_negative():
    cve = CveView("CVE-2026-59114", "PaperCut", "NG/MF", ["22.1.5"])
    state, evidence = resolve(cve, index([asset(version="22.1.6")]), FULL_COVERAGE)

    assert state is Confidence.CONFIRMED_ABSENT
    assert evidence["all_outside_affected_set"] is True


# ---------------------------------------------------------------- the rules


def test_confirmed_absent_is_never_returned_without_coverage():
    """The rule the whole design rests on: no coverage, no green tick.

    Every no-match shape is tried against a product nothing can fingerprint.
    None of them may come back CONFIRMED_ABSENT.
    """
    cve = CveView("CVE-2026-4444", "PaperCut", "NG/MF", ["22.1.5"])
    shapes = [
        [],                                                   # empty estate
        [asset(product="Mobility Print")],                    # different product
        [asset(product="Mobility Print", scanned_hours_ago=None, credentialed=False)],
        [asset(product="Mobility Print", scanned_hours_ago=900, credentialed=False)],
    ]
    for shape in shapes:
        state, _ = resolve(cve, index(shape), NO_COVERAGE)
        assert state is Confidence.OUTSIDE_TOOLSET
        assert state is not Confidence.CONFIRMED_ABSENT


def test_an_undecidable_version_comparison_is_an_unknown_not_a_pass():
    """No published fix and no affected range means unknown - never absent."""
    cve = CveView("CVE-2026-5555", "PaperCut", "NG/MF", fixed_versions=[])
    state, evidence = resolve(cve, index([asset(version="22.1.3")]), FULL_COVERAGE)

    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    assert state not in ANSWERABLE
    assert evidence["comparable_against_published_data"] == 0


def test_affected_ranges_are_used_when_no_fixed_version_is_published():
    cve = CveView(
        "CVE-2026-6666", "PaperCut", "NG/MF",
        fixed_versions=[],
        affected_ranges=[
            {"product": "NG/MF", "version": None, "end_excluding": "22.1.5",
             "start_including": "20.0.0"}
        ],
    )
    state, _ = resolve(cve, index([asset(version="22.1.3")]), FULL_COVERAGE)
    assert state is Confidence.VULNERABLE

    state, _ = resolve(cve, index([asset(version="22.1.6")]), FULL_COVERAGE)
    assert state is Confidence.CONFIRMED_ABSENT


def test_every_state_carries_evidence():
    """The drawer renders the evidence dict as-is, so it can never be empty."""
    cases = [
        (CveView("C1", "Langflow", "Langflow"), [asset()], FULL_COVERAGE),
        (CveView("C2", "PaperCut", "NG/MF", ["22.1.5"]),
         [asset(product="Mobility Print", scanned_hours_ago=900, credentialed=False)],
         FULL_COVERAGE),
        (CveView("C3", "PaperCut", "NG/MF", ["22.1.5"]), [asset(version=None)], FULL_COVERAGE),
        (CveView("C4", "PaperCut", "NG/MF", ["22.1.5"]), [asset(version="22.1.3")], FULL_COVERAGE),
        (CveView("C5", "PaperCut", "NG/MF", ["22.1.5"]), [asset(version="22.1.6")], FULL_COVERAGE),
    ]
    for cve, assets, coverage in cases:
        state, evidence = resolve(cve, index(assets), coverage)
        assert evidence, f"{state} produced no evidence"
        assert why_text(state, cve, evidence).strip()


def test_scan_is_stale_is_not_triggered_by_an_empty_estate():
    """No hosts is not a stale scan - there is nothing to scan."""
    assert index([]).scan_is_stale("PaperCut") is False


# ---------------------------------------------------------------- answerable %


def test_answerable_counts_only_vulnerable_and_confirmed_absent():
    states = [
        Confidence.VULNERABLE,
        Confidence.CONFIRMED_ABSENT,
        Confidence.PRESENT_VERSION_UNKNOWN,
        Confidence.NOT_SCANNED,
        Confidence.OUTSIDE_TOOLSET,
    ]
    assert answerable_pct(states) == 40.0
    assert answerable_pct([]) == 0.0


def test_planes_are_reported_separately_never_averaged():
    """A healthy corporate number must not be able to hide a blind product plane."""
    corporate = [Confidence.VULNERABLE] * 6 + [Confidence.OUTSIDE_TOOLSET] * 4
    product = [Confidence.OUTSIDE_TOOLSET] * 9 + [Confidence.VULNERABLE]

    assert answerable_pct(corporate) == 60.0
    assert answerable_pct(product) == 10.0

    # Pooling the two planes reports 35% for an estate whose product side can
    # answer 10% of questions. That gap is why the wall never pools them, and
    # why /api/wall returns a figure per plane rather than one number.
    pooled = answerable_pct(corporate + product)
    assert pooled >= answerable_pct(product) + 20


# ---------------------------------------------------------------- coverage index


def test_coverage_is_per_product_not_per_vendor():
    """Fingerprinting RHEL kernels does not mean fingerprinting every Red Hat RPM."""
    coverage = CoverageIndex(
        [
            ("Red Hat", "*", False, None),
            ("Red Hat", "Kernel", True, "Rapid7 InsightVM"),
        ]
    )
    assert coverage.can_fingerprint("Red Hat", "Kernel") is True
    assert coverage.can_fingerprint("Red Hat", "Firefox") is False


def test_a_vendor_absent_from_the_coverage_table_is_not_fingerprintable():
    assert CoverageIndex([]).can_fingerprint("Anything", "At all") is False
