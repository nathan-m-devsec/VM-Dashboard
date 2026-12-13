"""Matching CVE CPE names against what the estate actually runs.

This is the join that decides whether a CVE reaches the board. Too loose and
the wall fills with things we do not run; too tight and we miss our own
products - and a miss is invisible, because a product nothing matches looks
exactly like a product with no vulnerabilities.
"""
from __future__ import annotations

from app.collectors.nvd import MIN_CONTAINMENT_LEN, EstateIndex

ESTATE = EstateIndex.from_pairs([
    ("Apache", "Log4j Core"),
    ("Apache", "Tomcat"),
    ("Microsoft", "Windows Server 2019 Standard Edition"),
    ("Google", "Chrome"),
    ("CrowdStrike, Inc.", "CrowdStrike Windows Sensor"),
])


def test_exact_product_names_match():
    assert ESTATE.match("apache", "tomcat") == "product"
    assert ESTATE.match("google", "chrome") == "product"


def test_containment_finds_the_same_product_under_a_different_name():
    """CPE says 'log4j'; Rapid7 says 'Log4j Core'. Same thing."""
    assert ESTATE.match("apache", "log4j") == "product"


def test_a_vendor_we_run_with_an_unknown_product_is_a_vendor_match():
    """Kept deliberately: this is where naming failures hide."""
    assert ESTATE.match("apache", "struts") == "vendor"


def test_a_vendor_we_do_not_run_is_not_relevant():
    assert ESTATE.match("adobe", "acrobat") is None
    assert ESTATE.match("", "") is None


def test_short_product_names_do_not_match_by_containment():
    """'core' must not sweep in 'Log4j Core' - that would be a false positive.

    Short tokens are the main way a containment join goes wrong, so below the
    threshold the names have to be equal.
    """
    assert len("core") < MIN_CONTAINMENT_LEN
    assert ESTATE.match("apache", "core") == "vendor"   # not "product"


def test_corporate_suffixes_do_not_prevent_a_vendor_match():
    """The estate says 'CrowdStrike, Inc.'; a CPE would say 'crowdstrike'."""
    assert ESTATE.match("crowdstrike", "falcon_sensor") == "vendor"


def test_index_reports_its_own_size():
    assert len(ESTATE) == 5
    assert len(EstateIndex()) == 0


def test_an_empty_estate_matches_nothing():
    """Guards against a failed inventory pull silently making everything relevant."""
    empty = EstateIndex()
    assert empty.match("apache", "tomcat") is None


def test_a_disproportionate_containment_match_is_rejected():
    """'windowsapp' inside 'windowsserver2019standardedition' is not the same product.

    Without a ratio guard this matched, and every Windows host then inherited
    a CVE for an unrelated product.
    """
    assert ESTATE.match("microsoft", "windows app") == "vendor"


def test_fixed_versions_never_cross_product_boundaries():
    """The bug this guards: CVE-2020-13935 lists Apache Tomcat AND Oracle
    products fixed in 21.1.2. Tomcat has no version 21, so pooling them marked
    445 Tomcat hosts vulnerable against an Oracle release number.
    """
    from app.collectors.nvd import NvdCollector

    collector = NvdCollector(estate=ESTATE)
    configurations = [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:9.0.43:*:*:*:*:*:*:*",
         "versionEndExcluding": "9.0.46"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:communications:21.1.1:*:*:*:*:*:*:*",
         "versionEndExcluding": "21.1.2"},
    ]}]}]
    vendor, product, ranges, fixed, relevance = collector._affected(configurations)

    assert (vendor, product) == ("apache", "tomcat")
    assert fixed == ["9.0.46"], f"an Oracle fixed version leaked onto Tomcat: {fixed}"
    assert all(r["product"] == "tomcat" for r in ranges)
