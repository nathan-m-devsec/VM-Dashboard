"""One advisory, split across a vendor's product variants.

Adobe ships CVE-2025-24431 as four CPE entries across two release tracks:

    acrobat_reader     :classic     -> < 20.005.30763
    acrobat_reader_dc  :continuous  -> < 25.001.20432

`_affected` kept a single product bucket, so it stored the classic fix alone.
An installed 25.001.20428 was then compared against 20.005.30763, came out
newer, and read CONFIRMED_ABSENT - while the continuous range that actually
covered it had been discarded.

The guardrail is SAME VENDOR. Pooling across vendors once compared a 9.0.x
Tomcat against an Oracle 21.1.2 release number and called 445 hosts vulnerable.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.collectors.nvd import EstateIndex, NvdCollector
from app.core.confidence import AssetView, CveView, _asset_verdict, evidence_for
from app.core.versions import in_affected_range


def cpe_match(criteria, start=None, end_excluding=None):
    return {"vulnerable": True, "criteria": criteria,
            "versionStartIncluding": start, "versionEndExcluding": end_excluding}


def configurations(*matches):
    return [{"nodes": [{"cpeMatch": list(matches)}]}]


ADOBE = EstateIndex.from_pairs([("Adobe", "Acrobat Reader"), ("Adobe", "Acrobat")])


def test_sibling_product_variants_are_merged():
    collector = NvdCollector(estate=ADOBE)
    _v, product, ranges, fixed, _rel = collector._affected(configurations(
        cpe_match("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:classic:*:*:*",
                  "20.001.30002", "20.005.30763"),
        cpe_match("cpe:2.3:a:adobe:acrobat_reader_dc:*:*:*:*:continuous:*:*:*",
                  "15.008.20082", "25.001.20432"),
    ))
    assert product == "acrobat reader"
    assert {r["product"] for r in ranges} == {"acrobat reader", "acrobat reader dc"}
    assert set(fixed) == {"20.005.30763", "25.001.20432"}


def test_the_continuous_track_now_decides_the_verdict():
    collector = NvdCollector(estate=ADOBE)
    _v, _p, ranges, _f, _r = collector._affected(configurations(
        cpe_match("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:classic:*:*:*",
                  "20.001.30002", "20.005.30763"),
        cpe_match("cpe:2.3:a:adobe:acrobat_reader_dc:*:*:*:*:continuous:*:*:*",
                  "15.008.20082", "25.001.20432"),
    ))
    assert in_affected_range("25.001.20428", ranges, None) is True   # below the fix
    assert in_affected_range("25.001.20500", ranges, None) is False  # above it


def test_another_vendors_bucket_is_never_merged():
    """CVE-2020-13935 covers Apache Tomcat AND Oracle products fixed in 21.1.2.
    Tomcat has no version 21, and pooling them marked 445 hosts vulnerable."""
    estate = EstateIndex.from_pairs([("Apache", "Tomcat")])
    collector = NvdCollector(estate=estate)
    _v, product, ranges, fixed, _rel = collector._affected(configurations(
        cpe_match("cpe:2.3:a:apache:tomcat:9.0.43:*:*:*:*:*:*:*",
                  end_excluding="9.0.46"),
        cpe_match("cpe:2.3:a:oracle:communications:21.1.1:*:*:*:*:*:*:*",
                  end_excluding="21.1.2"),
    ))
    assert product == "tomcat"
    assert {r["vendor"] for r in ranges} == {"apache"}
    assert "21.1.2" not in fixed


def _adobe_two_products(estate_pairs):
    collector = NvdCollector(estate=EstateIndex.from_pairs(estate_pairs))
    return collector._affected(configurations(
        cpe_match("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:*:*:*",
                  end_excluding="20.005.30763"),
        cpe_match("cpe:2.3:a:adobe:photoshop:*:*:*:*:*:*:*:*",
                  end_excluding="26.0.0"),
    ))


def test_an_unrelated_product_of_the_same_vendor_is_kept_but_never_pooled():
    """Same vendor is necessary, not sufficient - one Adobe advisory must not
    speak for every Adobe product.

    This used to be enforced by DISCARDING the photoshop entry, which also
    meant a vulnerable Photoshop host was invisible. It is now enforced by
    scoping instead: the range is kept, so the Photoshop host is judged, but no
    Acrobat asset can ever be measured against it. The guarantee is stronger,
    not weaker - the assertions below are what actually matters.
    """
    _v, product, ranges, fixed, _rel = _adobe_two_products(
        [("Adobe", "Acrobat Reader"), ("Adobe", "Photoshop")])

    assert product == "acrobat reader"
    # The photoshop fix must never enter the filed product's fixed list: that
    # list is compared directly against an installed build.
    assert "26.0.0" not in fixed
    assert fixed == ["20.005.30763"]
    # The range itself is kept, tagged with the product it describes.
    assert {(r["product"], r["end_excluding"]) for r in ranges} == {
        ("acrobat reader", "20.005.30763"), ("photoshop", "26.0.0")}


@pytest.mark.parametrize("product,version,expected", [
    ("Acrobat Reader", "19.0.0", True),    # below its own fix
    ("Acrobat Reader", "21.0.0", False),   # above its own fix, NOT judged on 26.0.0
    ("Photoshop", "25.0.0", True),         # below its own fix - previously invisible
    ("Photoshop", "27.0.0", False),
])
def test_each_asset_is_judged_only_against_its_own_products_evidence(
        product, version, expected):
    """The load-bearing property of keeping several products on one CVE.

    Acrobat Reader 21.0.0 sits below photoshop's 26.0.0 fix. If the two were
    pooled it would read vulnerable on the strength of a different product's
    release number - which is the 445-host Tomcat/Oracle failure exactly.
    """
    _v, filed, ranges, fixed, _rel = _adobe_two_products(
        [("Adobe", "Acrobat Reader"), ("Adobe", "Photoshop")])
    cve = CveView(cve_id="CVE-2026-1000", vendor="adobe", product=filed,
                  fixed_versions=fixed, affected_ranges=ranges)
    asset = AssetView(
        hostname="h1", site="Demo Internal - Gateway", plane="corporate",
        vendor="Adobe", product=product, version=version,
        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
        credentialed_scan=True,
    )
    seen_fixed, seen_ranges = evidence_for(asset, cve)
    assert {r["product"] for r in seen_ranges} == {product.lower()}
    assert _asset_verdict(asset, cve) is expected


def test_a_product_the_estate_does_not_run_is_still_dropped():
    """Widening is bounded by the estate. Nothing reaches the board for a
    product nobody has, which is what stops CVE-2018-15756's forty Oracle
    entries from arriving with it."""
    _v, _p, ranges, fixed, _rel = _adobe_two_products([("Adobe", "Acrobat Reader")])
    assert {r["product"] for r in ranges} == {"acrobat reader"}
    assert "26.0.0" not in fixed
