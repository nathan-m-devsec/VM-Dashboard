"""One advisory across many products the estate actually runs.

Microsoft ships a single advisory covering every affected Windows SKU.
CVE-2026-66799 carries 24 cpeMatch entries over 13 SKUs; we filed it under
`windows 10 1607`, stored that one bucket and discarded the rest - including
the `windows_server_2022` the console was flagging on a real host. Across a
25-CVE sample we were keeping 16.4% of the products NVD publishes, and it left
36,255 host/CVE pairs where the console said vulnerable and we held no entry
for the product on that host.

Widening this is the code path that once compared a 9.0.x Tomcat against an
Oracle 21.1.2 release number and called 445 hosts vulnerable, so the two
guardrails are what most of this file is about:

  1. only buckets the estate actually RUNS are kept (relevance "product"),
  2. an asset is only ever compared against ranges describing its own product.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.collectors.nvd import MAX_RANGES, EstateIndex, NvdCollector
from app.core.confidence import (AssetIndex, AssetView, CveView, _asset_verdict,
                                 cve_products, evidence_for)
from tests.test_sibling_products import configurations, cpe_match

WINDOWS_ESTATE = [
    ("Microsoft", "Windows 10 1607"),
    ("Microsoft", "Windows Server 2022"),
]


def windows_advisory(estate_pairs=WINDOWS_ESTATE):
    """The CVE-2026-66799 shape, cut down to two SKUs with different builds."""
    collector = NvdCollector(estate=EstateIndex.from_pairs(estate_pairs))
    return collector._affected(configurations(
        cpe_match("cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:*:*",
                  end_excluding="10.0.14393.9418"),
        cpe_match("cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*",
                  end_excluding="10.0.20348.4171"),
    ))


def asset(product, version, vendor="Microsoft"):
    return AssetView(
        hostname="h1", site="Demo Internal - Gateway", plane="corporate",
        vendor=vendor, product=product, version=version,
        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
        credentialed_scan=True,
    )


def as_view(affected):
    vendor, product, ranges, fixed, _rel = affected
    return CveView(cve_id="CVE-2026-66799", vendor=vendor, product=product,
                   fixed_versions=fixed, affected_ranges=ranges)


# ------------------------------------------------------ ingest keeps the SKUs


def test_every_sku_the_estate_runs_is_kept():
    _v, product, ranges, _fixed, _rel = windows_advisory()
    assert product == "windows 10 1607"
    assert {r["product"] for r in ranges} == {
        "windows 10 1607", "windows server 2022"}


def test_the_filed_products_fix_is_not_widened():
    """`fixed` is compared directly against an installed build, so it stays the
    filed product's alone. The other SKU's fix comes from its own range."""
    _v, _p, _ranges, fixed, _rel = windows_advisory()
    assert fixed == ["10.0.14393.9418"]
    assert "10.0.20348.4171" not in fixed


def test_a_sku_the_estate_does_not_run_is_dropped():
    _v, _p, ranges, _fixed, _rel = windows_advisory([("Microsoft", "Windows 10 1607")])
    assert {r["product"] for r in ranges} == {"windows 10 1607"}


def test_a_vendor_only_match_never_widens_the_advisory():
    """The Oracle guard. CVE-2018-15756 lists forty products under `oracle`,
    most of them things that merely BUNDLE WebLogic - Agile PLM, Debian. Each
    matches on vendor alone, and pooling them is the 445-host failure."""
    collector = NvdCollector(estate=EstateIndex.from_pairs([("Oracle", "WebLogic Server")]))
    _v, product, ranges, fixed, _rel = collector._affected(configurations(
        cpe_match("cpe:2.3:a:oracle:weblogic_server:12.2.1.3.0:*:*:*:*:*:*:*",
                  end_excluding="12.2.1.4.0"),
        cpe_match("cpe:2.3:a:oracle:agile_product_lifecycle_management:9.3.6:*:*:*:*:*:*:*",
                  end_excluding="9.3.7"),
    ))
    assert product == "weblogic server"
    assert {r["product"] for r in ranges} == {"weblogic server"}
    assert "9.3.7" not in fixed


# --------------------------------------------------- the advisory finds the host


def test_cve_products_lists_every_product_the_advisory_names():
    view = as_view(windows_advisory())
    assert set(cve_products(view)) == {
        ("microsoft", "windows 10 1607"), ("microsoft", "windows server 2022")}


def test_the_filed_product_is_listed_first():
    """It is the display name and the primary bucket; order should be stable."""
    assert cve_products(as_view(windows_advisory()))[0] == (
        "microsoft", "windows 10 1607")


def test_an_advisory_with_no_ranges_still_names_its_own_product():
    view = CveView(cve_id="CVE-1", vendor="apache", product="tomcat")
    assert cve_products(view) == [("apache", "tomcat")]


def test_the_index_reaches_a_host_running_the_other_sku():
    """The whole point: the console flags CVE-2026-66799 on a Windows Server
    2022 host, and we filed the CVE under windows 10 1607."""
    index = AssetIndex([asset("Windows Server 2022", "10.0.20348.1000")])
    view = as_view(windows_advisory())
    assert index.by_product(view.vendor, view.product) == []
    assert len(index.for_cve(view)) == 1


def test_a_host_is_not_returned_twice_when_two_skus_match_it(monkeypatch):
    index = AssetIndex([asset("Windows 10 1607", "10.0.14393.1")])
    view = as_view(windows_advisory())
    assert len(index.for_cve(view)) == 1


def test_an_unrelated_host_is_still_not_reached():
    index = AssetIndex([asset("Chrome", "152.0.1", vendor="Google")])
    assert index.for_cve(as_view(windows_advisory())) == []


# ------------------------------------ each host judged on its own SKU's evidence


@pytest.mark.parametrize("product,version,expected", [
    ("Windows 10 1607", "10.0.14393.1000", True),      # below its own fix
    ("Windows 10 1607", "10.0.14393.9999", False),     # above its own fix
    ("Windows Server 2022", "10.0.20348.1000", True),  # previously invisible
    ("Windows Server 2022", "10.0.20348.9999", False),
])
def test_each_sku_is_judged_against_its_own_build(product, version, expected):
    """Server 2022's builds are 20348.x and 1607's are 14393.x. Pooled, every
    Server 2022 host would read "above 14393.9418" and come out clear."""
    view = as_view(windows_advisory())
    assert _asset_verdict(asset(product, version), view) is expected


def test_a_host_only_ever_sees_its_own_skus_ranges():
    view = as_view(windows_advisory())
    _fixed, ranges = evidence_for(asset("Windows Server 2022", "10.0.20348.1"), view)
    assert {r["product"] for r in ranges} == {"windows server 2022"}


def test_a_wildcard_on_one_sku_does_not_answer_for_another():
    """A channel-named host is decided only by an "every version" entry. With
    several SKUs on one advisory, that entry must not speak for a SKU it does
    not describe."""
    collector = NvdCollector(estate=EstateIndex.from_pairs(WINDOWS_ESTATE))
    view = as_view(collector._affected(configurations(
        # every version of Server 2022 is affected
        cpe_match("cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*"),
        cpe_match("cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:*:*",
                  end_excluding="10.0.14393.9418"),
    )))
    # Neither decides: a channel never does (see test_windows_channels.py),
    # and certainly not from another SKU's entry.
    assert _asset_verdict(asset("Windows Server 2022", "21H2"), view) is None
    # 1607 is named with a bounded build range, so a channel cannot decide it.
    assert _asset_verdict(asset("Windows 10 1607", "1607"), view) is None


def test_an_asset_matching_on_vendor_alone_keeps_the_old_behaviour():
    """No range names its product, so it sees the whole advisory exactly as it
    did before - which resolves to PRESENT_VERSION_UNKNOWN, not a verdict."""
    view = as_view(windows_advisory())
    fixed, ranges = evidence_for(asset("Some Other Microsoft Thing", "1.0"), view)
    assert fixed == view.fixed_versions
    assert ranges == view.affected_ranges


# ------------------------------------------------------------- the storage cap


def test_the_cap_is_large_enough_for_a_full_microsoft_advisory():
    """13 SKUs at two entries each. The old cap of 60 was set when one bucket
    was kept; leaving it would make the cap the thing dropping a SKU."""
    assert MAX_RANGES >= 26 * 4


# --------------------------------- an edition year belonging to another product


def office_and_outlook():
    """CVE-2026-62882's shape: filed under office 2019, also naming outlook by
    EDITION in the CPE version field."""
    collector = NvdCollector(estate=EstateIndex.from_pairs(
        [("Microsoft", "Office 2019"), ("Microsoft", "Outlook 365")]))
    return collector._affected(configurations(
        cpe_match("cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:*:*"),
        cpe_match("cpe:2.3:a:microsoft:outlook:2016:*:*:*:*:*:*:*"),
    ))


def test_a_rolling_edition_is_undecidable_not_cleared():
    """Outlook 365 build 16.0.20228.20124 against a CPE naming outlook:2016.

    "2016" is an edition, not a version, so comparing a build against it is not
    a version comparison. It came out unequal and reported NOT AFFECTED for 52
    host/CVE pairs the console was flagging.

    The edition rule already knew a rolling edition cannot be placed - it was
    gated on the CVE's FILED product, which is "office 2019" here, so it never
    ran. The gate belongs on each range's own product.
    """
    view = as_view(office_and_outlook())
    assert _asset_verdict(asset("Outlook 365", "16.0.20228.20124"), view) is None


def test_a_named_edition_is_still_a_real_negative():
    """Office 2019 is genuinely untouched by an advisory listing only 2016."""
    view = as_view(office_and_outlook())
    assert _asset_verdict(asset("Outlook 2013", "15.0.1"), view) is False


def test_a_windows_channel_is_not_read_as_an_edition_year():
    """The gate exists because Windows ships channels called 2004 and 1909. A
    range whose PRODUCT already names the edition puts something else in the
    version field, and reading it as a year decided a 2016 host was clear."""
    collector = NvdCollector(estate=EstateIndex.from_pairs(
        [("Microsoft", "Windows Server 2016")]))
    view = as_view(collector._affected(configurations(
        cpe_match("cpe:2.3:o:microsoft:windows_server_2016:2004:*:*:*:*:*:*:*"),
    )))
    assert _asset_verdict(asset("Windows Server 2016", "1607"), view) is not False
