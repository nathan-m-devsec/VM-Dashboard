"""Checking the KEV banner row by row.

1. "Ubuntu Php8.2": a versioned package of a product spelled its own way.
2. PHP2Shell's "By product" listed each php7.4-* package as a product.
3. CVE-2026-99999 told RHEL 9.8 hosts to go to 9.6's fix, older than what they
   run, and left out 9.8's own.
4. RPM builds at or above their own minor stream's fix read vulnerable against
   a later stream's (libcap el9_7 against el9_8): 30 hosts, none Rapid7's.
5. Tomcat's Rapid Reset ranges end at the last affected release, and the
   action read "upgrade to not published".
"""
from __future__ import annotations

from datetime import datetime, timezone

from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, _by_product, recommended_action, resolve)
from app.core.eol import runtime_name
from app.core.matching import display_name

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def host(name, vendor, product, version="1", os_release="Red Hat Enterprise Linux 9.8", plane="corporate"):
    return AssetView(hostname=name, site="UK", plane=plane, vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


def rh(product, fix, platform="el9"):
    return {"vendor": "Red Hat", "product": product, "platform": platform, "end_excluding": fix}


# ------------------------------------------------------------ 1. spelling

def test_versioned_packages_keep_the_products_spelling():
    assert display_name("Ubuntu", "php8.2") == "Ubuntu PHP8.2"
    # A package keeps its own name past the respelled word (test_no_product_cves).
    assert display_name("Ubuntu", "php8.3-cli") == "Ubuntu PHP8.3-cli"
    assert display_name("Linux", "mysql-server") == "Linux MySQL-server"
    # aliases never respell: rhel is Enterprise Linux's alias, not its spelling
    assert display_name("Linux", "rhel-release") == "Linux rhel-release"
    assert display_name("Linux", "kernel-core") == "Linux kernel-core"


# ------------------------------------------------------------ 2. PHP is one product

def test_phps_packages_are_one_product_whoever_built_them():
    assert {runtime_name(p) for p in ("PHP", "php8.2", "php7.4-cli", "libapache2-mod-php7.4")} == {"php"}
    assert runtime_name("php-symfony-console") is None       # a library written in PHP
    rows = [host("w1", "PHP", "PHP"), host("u1", "Ubuntu", "php8.2"), host("u1", "Ubuntu", "php8.2-cli"),
            host("u2", "Ubuntu", "php7.4-cli"), host("u2", "Ubuntu", "php7.4-common"),
            host("u3", "Ubuntu", "libapache2-mod-php7.4")]
    assert _by_product(rows) == {}                            # all PHP: no breakdown
    assert _by_product(rows + [host("t1", "Apache", "Tomcat")])["affected_hosts_by_product"] \
        == "PHP 4, Apache Tomcat 1"


# ------------------------------------------------------------ 3 + 4. RHEL minor streams

KERNEL = CveView(cve_id="CVE-2026-99999", vendor="Linux", product="Kernel", fixed_versions=[], cvss_score=7.8,
                 affected_ranges=[rh("Kernel", "5.14.0-284.199.1.el9_2"), rh("Kernel", "5.14.0-427.157.1.el9_4"),
                                  rh("Kernel", "5.14.0-570.150.1.el9_6"), rh("Kernel", "5.14.0-687.59.1.el9_8")])


def test_the_fix_shown_is_the_one_that_clears_the_host():
    estate = AssetIndex([host("r1", "Linux", "Kernel", "5.14.0-687.58.1.el9_8"),
                         host("r2", "Linux", "Kernel", "5.14.0-687.26.1.el9_8")])
    state, ev = resolve(KERNEL, estate, CoverageIndex([]))
    assert state is Confidence.VULNERABLE
    assert ev["fixed_versions"] == "Red Hat el9: 5.14.0-687.59.1.el9_8"
    assert "5.14.0-687.59.1.el9_8 or later" in recommended_action(state, KERNEL, ev)


def test_a_build_is_judged_by_its_own_streams_fix():
    libcap = CveView(cve_id="CVE-2026-4878", vendor="redhat", product="enterprise linux", fixed_versions=[],
                     cvss_score=7.0, affected_ranges=[rh("libcap", "2.48-9.el9_2.1"), rh("libcap", "2.48-9.el9_6.1"),
                                                      rh("libcap", "2.48-10.el9_7.1"), rh("libcap", "2.48-11.el9_8")])
    at_own_fix = host("a", "Linux", "libcap", "2.48-10.el9_7.1")
    below_own_fix = host("b", "Linux", "libcap", "2.48-10.el9_7")
    no_own_fix = host("c", "Linux", "libcap", "2.48-8.el9_5")
    assert _asset_verdict(at_own_fix, libcap) is False       # was True against el9_8's
    assert _asset_verdict(below_own_fix, libcap) is True
    assert _asset_verdict(no_own_fix, libcap) is True        # 9.5 has no fix of its own


# ------------------------------------------------------------ 5. last affected release

def test_a_range_ending_at_its_last_affected_release_names_the_fix_after_it():
    cve = CveView(cve_id="CVE-2023-44487", vendor="apache", product="tomcat", fixed_versions=[], cvss_score=7.5,
                  affected_ranges=[
                      {"vendor": "apache", "product": "tomcat", "start_including": "8.5.0", "end_including": "8.5.93"},
                      {"vendor": "apache", "product": "tomcat", "start_including": "9.0.0", "end_including": "9.0.80"}])
    estate = AssetIndex([host("t1", "Apache", "Tomcat", "9.0.43", os_release="Microsoft Windows Server 2019"),
                         host("t2", "Apache", "Tomcat", "8.5.8", os_release="Microsoft Windows Server 2019")])
    state, ev = resolve(cve, estate, CoverageIndex([]))
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 2
    assert ev["fixed_versions"] == "after 8.5.93, after 9.0.80"
    assert "not published" not in recommended_action(state, cve, ev)


# ------------------------------------------------------------ 6. where the hosts come from

def test_a_row_says_which_hosts_rapid7_reports_too_and_why_not_the_rest():
    from pathlib import Path
    from app.core.confidence import why_text
    from app.core.scanner_reports import ScannerReports

    php = CveView(cve_id="CVE-2026-109618", vendor="php", product="php", fixed_versions=["8.2.35", "8.5.12"],
                  cvss_score=9.8, affected_ranges=[
                      {"vendor": "php", "product": "php", "start_including": "7.3.0", "end_excluding": "8.2.35"},
                      {"vendor": "php", "product": "php", "start_including": "8.5.0", "end_excluding": "8.5.12"},
                      {"vendor": "Ubuntu", "product": "php8.2", "platform": "ubuntu:22.04",
                       "end_excluding": "8.2.12-1ubuntu0.22.04.3"}])
    estate = AssetIndex([
        host("win-1", "PHP", "PHP", "8.5.5", os_release="Microsoft Windows 11"),
        host("win-2", "PHP", "PHP", "8.5.11", os_release="Microsoft Windows 11"),
        host("lap-1", "Ubuntu", "php8.2", "8.2.25-1+ubuntu22.04.1+deb.sury.org+1", os_release="Ubuntu 22.04"),
        host("lap-1", "Ubuntu", "php8.2-cli", "8.2.25-1+ubuntu22.04.1+deb.sury.org+1", os_release="Ubuntu 22.04")])
    reports = ScannerReports({(h, php.cve_id): {"php"} for h in ("win-1", "win-2")}, NOW)
    state, ev = resolve(php, estate, CoverageIndex([]), reports=reports)
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 3
    assert ev["rapid7_also_reports"] == 2
    assert ev["version_only_third_party"] == 1 and ev["third_party_repository"] == "deb.sury.org"
    why = why_text(state, php, ev)
    assert "Rapid7's own check reports it on 2 of the 3 too" in why
    assert "1 of the rest run deb.sury.org builds" in why
    # without Rapid7's data nothing is claimed either way
    _state, ev = resolve(php, estate, CoverageIndex([]))
    assert "rapid7_also_reports" not in ev
    js = (Path(__file__).resolve().parent.parent / "app" / "static" / "look.js").read_text(encoding="utf-8")
    assert "function nxSourcesText(s)" in js and "r.src = nxSources(details[i]);" in js


def test_the_evidence_headline_counts_only_hosts_rapid7_added():
    # The agreement sentence in the why text is not Rapid7 adding hosts.
    from pathlib import Path
    js = (Path(__file__).resolve().parent.parent / "app" / "static" / "look.js").read_text(encoding="utf-8")
    start = js.index("const nxDecided = (d) => {")
    body = js[start:js.index("};", start)]
    assert "d.why" not in body
    assert "'Rapid7 reported hosts', 'Rapid7 hosts without inventory row'" in body
