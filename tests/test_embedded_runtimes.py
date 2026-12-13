r"""Java ships bundled inside other applications, so absence is not observable.

Rapid7's software inventory lists what a package manager installed. Its
vulnerability checks also read the disk, and every jre proof sampled pointed at
a runtime the inventory never reported:

    .../JetBrains/Toolbox/apps/datagrip/.../jbr/lib/jrt-fs.jar  -> JRE 11.0.9.1
    /usr/local/logicmonitor/agent                               -> bundled JRE
    C:\Program Files\Java\jdk-17\bin\java.dll                   -> by file

A host whose visible Java is patched can still run an old copy inside an app,
so "no vulnerable build found" must not become CONFIRMED_ABSENT.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.core.confidence import AssetView, CveView, _asset_verdict
from app.core.matching import is_embedded_runtime


def asset(product, version):
    return AssetView(
        hostname="h1", site="UK", plane="corporate", vendor="Oracle",
        product=product, version=version, last_scanned_at=datetime(2026, 9, 1),
        agent_present=True, credentialed_scan=True,
    )


JAVA_CVE = CveView(
    cve_id="CVE-2021-2341", vendor="oracle", product="jre",
    fixed_versions=None,
    affected_ranges=[{
        "vendor": "oracle", "product": "jre", "version": "11.0.11",
        "update_qualified": False, "base_version": "11.0.11", "update_level": None,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }],
)

TOMCAT_CVE = CveView(
    cve_id="CVE-2020-1938", vendor="apache", product="tomcat",
    fixed_versions=["9.0.31"],
)


@pytest.mark.parametrize("product", ["JRE", "jdk", "OpenJDK", "Java", "GraalVM"])
def test_java_runtimes_are_treated_as_embedded(product):
    assert is_embedded_runtime(product) is True


@pytest.mark.parametrize("product", ["Chrome", "Tomcat", "ColdFusion", "Log4j", None])
def test_ordinary_products_are_not(product):
    assert is_embedded_runtime(product) is False


def test_a_patched_java_host_is_undecidable_not_clear():
    """The whole point: the visible Java is newer than the affected build, but
    a bundled copy may be older and was never enumerated."""
    assert _asset_verdict(asset("JRE", "11.0.12"), JAVA_CVE) is None


def test_a_vulnerable_java_build_is_still_reported():
    """Softening absence must not weaken detection."""
    assert _asset_verdict(asset("JRE", "11.0.10"), JAVA_CVE) is True


def test_a_patched_ordinary_product_is_still_a_real_negative():
    """Tomcat is not bundled inside applications; absence stays observable, or
    every finding on the board becomes an unknown."""
    assert _asset_verdict(asset("Tomcat", "9.0.40"), TOMCAT_CVE) is False


def test_a_vulnerable_ordinary_product_is_unaffected():
    assert _asset_verdict(asset("Tomcat", "9.0.30"), TOMCAT_CVE) is True


def test_the_softening_only_touches_a_negative():
    """None stays None; True stays True. Only False is downgraded."""
    from app.core.confidence import _soften_absent
    assert _soften_absent(True, JAVA_CVE) is True
    assert _soften_absent(None, JAVA_CVE) is None
    assert _soften_absent(False, JAVA_CVE) is None
    assert _soften_absent(False, TOMCAT_CVE) is False


# ------------------------------------------ Oracle names the LAST affected build
#
# CVE-2021-2341 lists 1.7.0.301, 1.8.0.291, 11.0.11, 16.0.1 - one per release
# line, each the newest release at the time, each fixed in the next quarterly
# update. Exact-matching those reported 11.0.10 as untouched by a CVE that
# names 11.0.11.

from app.core.versions import in_affected_range  # noqa: E402


def oracle(version):
    return {
        "vendor": "oracle", "product": "jre", "version": version,
        "update_qualified": False, "base_version": version, "update_level": None,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }


ORACLE_CPU = [oracle(v) for v in ["1.7.0.301", "1.8.0.291", "11.0.11", "16.0.1"]]


@pytest.mark.parametrize("version,expected", [
    ("11.0.9", True),      # below the named build
    ("11.0.10", True),
    ("11.0.11", True),     # the named build itself
    ("11.0.12", False),    # the quarterly update that fixed it
    ("1.8.0.281", True),
    ("1.8.0.301", False),
])
def test_at_or_below_the_named_build_is_affected(version, expected):
    assert in_affected_range(version, ORACLE_CPU) is expected


def test_a_release_line_the_advisory_never_names_is_untouched():
    """Java 21 did not exist when CVE-2021-2341 was published."""
    assert in_affected_range("21.0.10", ORACLE_CPU) is False


@pytest.mark.parametrize("version,expected", [
    ("152.0.7977.64", False),
    ("152.0.7977.65", True),
    ("152.0.7977.66", False),
])
def test_other_vendors_keep_exact_matching(version, expected):
    """This convention is Oracle's. Applying it to a vendor that enumerates
    its affected builds would mark every older release vulnerable."""
    chrome = [{
        "vendor": "google", "product": "chrome", "version": "152.0.7977.65",
        "update_qualified": False, "base_version": None, "update_level": None,
        "start_including": None, "start_excluding": None,
        "end_including": None, "end_excluding": None,
    }]
    assert in_affected_range(version, chrome) is expected
