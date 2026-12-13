"""Red Hat advisories reaching the Linux estate at all.

The RHEL feed had been running for weeks and touching nothing. Two reasons,
both of which had to go:

  1. An RHSA was filed under the product `_products()` chose, which falls back
     to "Enterprise Linux" whenever no package is in NOTABLE - and
     products_match("enterprise linux", "Kernel") is False. The estate names
     Linux software by PACKAGE, which is exactly what an RHSA lists.

  2. The console's software inventory reports an RPM's vendor as "Linux" while
     Red Hat's own advisory says "Red Hat", so vendor_key() never agreed and
     for_cve reached zero assets.

The danger in fixing either is cross-stream comparison. An el7 and an el9
kernel are different software that happen to look like ordinary version
numbers: a fully patched el7 kernel at 3.10.0-1160.x measured against an el9
fix of 5.14.0-427.x reads "3.10 is below 5.14" and reports it vulnerable.
`platform` exists to stop exactly that, and most of this file is about it.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.collectors.redhat import RedHatCollector
from app.core.confidence import (AssetIndex, AssetView, CveView, _asset_verdict,
                                 _platform_ok, evidence_for)

EL9_KERNEL = "kernel-0:5.14.0-427.42.1.el9_4.x86_64"
EL7_KERNEL = "kernel-0:3.10.0-1160.119.1.el7.x86_64"
EL9_BASH = "bash-0:5.1.8-9.el9.x86_64"


def asset(product, version, vendor="Linux"):
    return AssetView(
        hostname=f"h-{version}", site="Demo Internal - Gateway", plane="corporate",
        vendor=vendor, product=product, version=version,
        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
        credentialed_scan=True,
    )


def advisory(*packages):
    ranges = RedHatCollector._ranges(list(packages))
    return CveView(cve_id="CVE-2026-0001", vendor="Red Hat",
                   product="Enterprise Linux", fixed_versions=[],
                   affected_ranges=ranges)


# ------------------------------------------------------- the ranges themselves


def test_a_package_becomes_a_range_tagged_with_its_stream():
    """The fix keeps the FULL release, tag included.

    It used to be truncated at the stream tag - "5.14.0-427.42.1" - because
    versions.parse() stopped there anyway, so keeping the rest looked like dead
    weight. It was not: Amazon orders rebuilds after the tag, and truncating
    made a host one rebuild behind the fix read as patched. See rpm_compare.

    What keeps el7 from being measured against el9 is `platform`, asserted here
    alongside, and that has not changed.
    """
    ranges = RedHatCollector._ranges([EL9_KERNEL, EL7_KERNEL])
    assert {(r["product"], r["platform"], r["end_excluding"]) for r in ranges} == {
        ("Kernel", "el9", "5.14.0-427.42.1.el9_4"),
        ("Kernel", "el7", "3.10.0-1160.119.1.el7"),
    }


def test_a_package_outside_NOTABLE_still_gets_a_range():
    """The old rollup only surfaced NOTABLE packages and lost the rest under
    "Enterprise Linux", which matched nothing."""
    assert {r["product"] for r in RedHatCollector._ranges([EL9_BASH])} == {"Bash"}


def test_a_build_with_no_stream_tag_publishes_no_range():
    """Nothing would bound the comparison, and an unbounded RPM range is worse
    than no range."""
    assert RedHatCollector._ranges(["somepkg-0:1.2.3-4.noarch"]) == []


def test_the_same_build_across_architectures_is_stored_once():
    ranges = RedHatCollector._ranges([
        EL9_KERNEL, "kernel-0:5.14.0-427.42.1.el9_4.aarch64"])
    assert len(ranges) == 1


# ------------------------------------------------------------- the stream gate


@pytest.mark.parametrize("installed,platform,expected", [
    ("5.14.0-687.42.1.el9_8", "el9", True),
    ("3.10.0-1160.119.1.el7", "el7", True),
    ("5.14.0-687.42.1.el9_8", "el7", False),
    ("3.10.0-1160.119.1.el7", "el9", False),
    ("6.12.0-211.49.1.el10_2", "el10", True),
])
def test_a_range_only_applies_to_its_own_stream(installed, platform, expected):
    assert _platform_ok(asset("Kernel", installed), platform) is expected


def test_a_range_with_no_platform_is_unconstrained():
    """Every NVD range. Adding the field must not narrow what already worked."""
    assert _platform_ok(asset("Kernel", "152.0.7977.65"), None) is True
    assert _platform_ok(asset("Kernel", None), None) is True


def test_a_version_with_no_stream_tag_matches_no_platform_range():
    """An RPM fix cannot be checked against something that is not an RPM."""
    assert _platform_ok(asset("Kernel", "152.0.7977.65"), "el9") is False
    assert _platform_ok(asset("Kernel", None), "el9") is False


def test_a_patched_el7_kernel_is_not_condemned_by_an_el9_fix():
    """The failure the gate exists for. 3.10 < 5.14 numerically, and that
    comparison is meaningless."""
    cve = advisory(EL9_KERNEL)
    assert _asset_verdict(asset("Kernel", "3.10.0-1160.200.1.el7"), cve) is None


# ------------------------------------------------- the advisory reaches a host


def test_an_rhsa_now_reaches_a_linux_vendor_host():
    """The console calls the vendor "Linux"; Red Hat calls it "Red Hat". That
    disagreement alone meant every RHSA landed on nothing."""
    index = AssetIndex([asset("Kernel", "5.14.0-427.13.1.el9_4")])
    cve = advisory(EL9_KERNEL)
    assert index.by_product(cve.vendor, cve.product) == []      # the old path
    assert len(index.for_cve(cve)) == 1                         # the new one


@pytest.mark.parametrize("version,expected", [
    ("5.14.0-427.13.1.el9_4", True),    # below the el9 fix
    ("5.14.0-427.42.1.el9_4", False),   # exactly the fix
    ("5.14.0-687.42.1.el9_8", False),   # a later el9 stream
])
def test_an_el9_host_is_judged_against_the_el9_fix(version, expected):
    assert _asset_verdict(asset("Kernel", version), advisory(EL9_KERNEL)) is expected


def test_each_stream_is_judged_against_its_own_fix():
    cve = advisory(EL9_KERNEL, EL7_KERNEL)
    assert _asset_verdict(asset("Kernel", "5.14.0-427.13.1.el9_4"), cve) is True
    assert _asset_verdict(asset("Kernel", "3.10.0-1160.100.1.el7"), cve) is True
    assert _asset_verdict(asset("Kernel", "3.10.0-1160.200.1.el7"), cve) is False


def test_a_host_only_sees_its_own_streams_range():
    _fixed, ranges = evidence_for(
        asset("Kernel", "3.10.0-1160.100.1.el7"), advisory(EL9_KERNEL, EL7_KERNEL))
    assert {r["platform"] for r in ranges} == {"el7"}


def test_a_package_the_advisory_did_not_ship_is_undecidable_not_clear():
    """bash is in the estate but not in this advisory, so there is nothing to
    compare - which is an unknown, never a clean bill of health."""
    assert _asset_verdict(asset("bash", "5.1.8-9.el9"), advisory(EL9_KERNEL)) is None


def test_an_unrelated_product_is_never_reached():
    index = AssetIndex([asset("Chrome", "152.0.1", vendor="Google")])
    assert index.for_cve(advisory(EL9_KERNEL)) == []


# ------------------------------------------ the vendor drop stays narrow


def test_dropping_the_vendor_needs_an_exact_product_name():
    """Without a vendor to bound it, a loose name match would reach far too
    wide - so this path takes exact product keys only."""
    index = AssetIndex([asset("Kernel Extra Tools", "5.14.0-1.el9")])
    assert index.by_product_any_vendor("Kernel") == []


def test_the_vendor_drop_does_not_apply_without_a_platform_tag():
    """An NVD range has no platform, so it keeps needing a vendor match and
    cannot quietly reach across the estate."""
    cve = CveView(cve_id="CVE-2026-2", vendor="Red Hat", product="Enterprise Linux",
                  affected_ranges=[{"vendor": "Red Hat", "product": "Kernel",
                                    "end_excluding": "5.14.0-427.42.1"}])
    index = AssetIndex([asset("Kernel", "5.14.0-427.13.1.el9_4")])
    assert index.for_cve(cve) == []


# ------------------------------- a tag must not match a longer tag beside it


@pytest.mark.parametrize("installed,platform,expected", [
    ("3.19.1-1.amzn2023.0.1", "amzn2023", True),
    ("3.19.1-1.amzn2023.0.1", "amzn2", False),   # amzn2 sits inside amzn2023
    ("4.14.355-284.741.amzn2", "amzn2", True),
    ("4.14.355-284.741.amzn2", "amzn2023", False),
    ("6.12.0-211.49.1.el10_2", "el10", True),
    ("6.12.0-211.49.1.el10_2", "el1", False),    # el1 sits inside el10
    ("5.14.0-687.42.1.el9_8", "el9", True),
])
def test_a_stream_tag_is_not_matched_inside_a_longer_one(installed, platform, expected):
    """Found while building the Amazon collector: a plain substring test applies
    an Amazon Linux 2 fix to an AL2023 build, which is a different distribution
    with different package versions entirely."""
    assert _platform_ok(asset("Kernel", installed), platform) is expected
