"""The 109 beyond-KEV disagreements with Rapid7.

1. SQL Server: NVD starts the CU range at the latest cumulative update, so
   older CU builds read "not affected" (22 CVEs, 65 hosts against 113).
2. A bare upstream version ("OpenSSL 3.0.2") beside the distro package read
   below every distro fix (about 20 OpenSSL, Edk2 and rsync CVEs).
3. A Debian build Ubuntu took unchanged ("4.6.4-1") sorted above the upstream
   range's end (32 Wireshark CVEs on one host).
"""
from __future__ import annotations

from datetime import datetime, timezone

from app.core.confidence import AssetView, CveView, _asset_verdict

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def host(product, version, vendor="Microsoft", os_release="Microsoft Windows Server 2019"):
    return AssetView(hostname="h1", site="UK", plane="product", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


def rng(product, end_excluding=None, start_including=None, end_including=None, platform=None,
        vendor="microsoft"):
    return {"vendor": vendor, "product": product, "version": None, "platform": platform,
            "start_including": start_including, "start_excluding": None,
            "end_including": end_including, "end_excluding": end_excluding}


SQL = CveView(cve_id="CVE-2024-21449", vendor="microsoft", product="sql server 2016",
              fixed_versions=["13.0.6441.1", "13.0.7037.1"], affected_ranges=[
                  rng("sql server 2016", "13.0.6441.1"),
                  rng("sql server 2016", "13.0.7037.1", "13.0.7000.253"),
                  rng("sql server 2019", "15.0.2116.2"),
                  rng("sql server 2019", "15.0.4382.1", "15.0.4375.4"),
                  rng("sql server 2022", "16.0.1121.4"),
                  rng("sql server 2022", "16.0.4131.2", "16.0.4125.3")])


def test_an_older_sql_server_cu_build_lacks_the_fix_too():
    # 48 hosts on CU 15.0.4365.2: below the CU range's start, and Rapid7 reports them.
    assert _asset_verdict(host("SQL Server 2019", "15.0.4365.2"), SQL) is True
    assert _asset_verdict(host("SQL Server 2019", "15.0.4198.2"), SQL) is True
    assert _asset_verdict(host("SQL Server 2022", "16.0.4100.1"), SQL) is True


def test_patched_sql_server_builds_on_either_line_stay_clear():
    assert _asset_verdict(host("SQL Server 2019", "15.0.4382.1"), SQL) is False
    assert _asset_verdict(host("SQL Server 2019", "15.0.4430.1"), SQL) is False
    # GDR builds above their own fix: the fix for CVE-2026-21262 stands.
    assert _asset_verdict(host("SQL Server 2019", "15.0.2210.4"), SQL) is False
    # And below it, still affected.
    assert _asset_verdict(host("SQL Server 2019", "15.0.2000.5"), SQL) is True


UBUNTU_OPENSSL = CveView(cve_id="CVE-2026-35191", vendor="Amazon", product="Openssl",
                         affected_ranges=[
                             rng("openssl", "3.0.2-0ubuntu1.30", platform="ubuntu:22.04",
                                 vendor="Ubuntu"),
                             rng("libssl3", "3.0.2-0ubuntu1.30", platform="ubuntu:22.04",
                                 vendor="Ubuntu")])
UBUNTU = "Ubuntu Linux 22.04"


def test_a_bare_upstream_version_says_nothing_about_a_distro_fix():
    bare = host("OpenSSL", "3.0.2", vendor="OpenSSL Project", os_release=UBUNTU)
    assert _asset_verdict(bare, UBUNTU_OPENSSL) is None


def test_the_distro_packages_still_decide():
    assert _asset_verdict(host("libssl3", "3.0.2-0ubuntu1.30", "Ubuntu", UBUNTU),
                          UBUNTU_OPENSSL) is False
    assert _asset_verdict(host("libssl3", "3.0.2-0ubuntu1.29", "Ubuntu", UBUNTU),
                          UBUNTU_OPENSSL) is True


def test_a_bare_version_on_rhel_is_undecided_too():
    cve = CveView(cve_id="CVE-2026-84782", vendor="Red Hat", product="Enterprise Linux",
                  affected_ranges=[rng("openssl", "1:3.5.8-2.el9_8", platform="el9",
                                       vendor="Red Hat")])
    bare = host("OpenSSL", "3.5.8", vendor="OpenSSL Project",
                os_release="Red Hat Enterprise Linux 9.8")
    assert _asset_verdict(bare, cve) is None


WIRESHARK = CveView(cve_id="CVE-2026-5299", vendor="wireshark", product="wireshark",
                    affected_ranges=[
                        rng("wireshark", start_including="4.4.0", end_including="4.4.14",
                            vendor="wireshark"),
                        rng("wireshark", start_including="4.6.0", end_including="4.6.4",
                            vendor="wireshark")])


def test_an_unchanged_debian_build_is_its_upstream_release():
    lap = host("Wireshark", "4.6.4-1", vendor="Wireshark", os_release="Ubuntu Linux 26.04")
    assert _asset_verdict(lap, WIRESHARK) is True
    newer = host("Wireshark", "4.6.5-1", vendor="Wireshark", os_release="Ubuntu Linux 26.04")
    assert _asset_verdict(newer, WIRESHARK) is False


def test_only_on_debian_and_ubuntu_and_only_a_bare_revision():
    # Windows: a hyphenated build is the vendor's own, left as it was.
    win = host("Wireshark", "4.6.4-1", vendor="Wireshark")
    assert _asset_verdict(win, WIRESHARK) == _asset_verdict(
        host("Wireshark", "4.6.4-1", vendor="Wireshark", os_release="Microsoft Windows 11"),
        WIRESHARK)
    from app.core.confidence import _debian_sync
    patched = host("Wireshark", "4.6.4-1ubuntu0.1", vendor="Wireshark",
                   os_release="Ubuntu Linux 26.04")
    assert _debian_sync(patched).version == "4.6.4-1ubuntu0.1"
    assert _debian_sync(host("Wireshark", "4.6.4-1", vendor="Wireshark",
                             os_release="Ubuntu Linux 26.04")).version == "4.6.4"


def test_the_hosts_packages_decide_over_its_bare_fingerprint():
    from app.core.confidence import _packages_decide
    bare = host("OpenSSL", "3.0.2", vendor="OpenSSL Project", os_release=UBUNTU)
    pkg = host("libssl3", "3.0.2-0ubuntu1.30", "Ubuntu", UBUNTU)
    assert _packages_decide([(bare, None), (pkg, False)]) == [(pkg, False)]
    # Alone, the fingerprint stays undecided; on Windows nothing is dropped.
    assert _packages_decide([(bare, None)]) == [(bare, None)]
    gp_old = host("GlobalProtect App", "6.3.3-711", vendor="Palo Alto Networks")
    gp_bare = host("GlobalProtect App", "6.3.3", vendor="Palo Alto Networks")
    assert len(_packages_decide([(gp_old, True), (gp_bare, None)])) == 2
