"""Ubuntu Security Notices, and Debian version ordering.

22 hosts, 21,782 package rows, and the console raising `ubuntu` checks on all
of them - with nothing on our side to answer with, because NVD does not publish
Debian package versions.

Two things had to be true before a USN could produce a verdict:

  1. An Ubuntu version does NOT say which release it was built for (15,745 of
     those 21,782 rows carry no marker), so the fix is placed by the HOST's OS
     release instead - which meant collecting the console's `os` field.

  2. parse() cannot read Debian versions. "1:0.5.0-1ubuntu22.04.1" and its fix
     "...22.04.2" both collapse to (1, 0, 5, 0), so every Ubuntu verdict came
     out undecidable and the feed answered nothing. dpkg's ordering is its own
     algorithm and is implemented in versions.debian_compare.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.collectors.ubuntu import UbuntuCollector
from app.core.confidence import AssetView, CveView, _asset_verdict, evidence_for
from app.core.versions import debian_below_fixed, debian_compare, looks_debian

NOTICE = {
    "id": "USN-8732-1",
    "title": "libbpf vulnerability",
    "published": "2026-09-07T10:31:04",
    "cves_ids": ["CVE-2026-41196"],
    "releases": [
        {"codename": "noble", "version": "24.04", "support_tag": "LTS"},
        {"codename": "jammy", "version": "22.04", "support_tag": "LTS"},
    ],
    "release_packages": {
        "jammy": [{"name": "libbpf0", "version": "1:0.5.0-1ubuntu22.04.2",
                   "is_source": True}],
        "noble": [{"name": "libbpf0", "version": "1:1.3.0-2ubuntu24.04.1",
                   "is_source": True}],
    },
}


def host(version, os_release, product="libbpf0"):
    return AssetView(
        hostname="h1", site="Demo Internal - Gateway", plane="corporate",
        vendor="Ubuntu", product=product, version=version,
        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
        credentialed_scan=True, os_release=os_release,
    )


def advisory():
    ranges = UbuntuCollector._ranges(NOTICE)
    return CveView(cve_id="CVE-2026-41196", vendor="Ubuntu", product="libbpf0",
                   fixed_versions=[], affected_ranges=ranges)


# --------------------------------------------------------- dpkg version order


@pytest.mark.parametrize("a,b,expected", [
    ("1:0.5.0-1ubuntu22.04.1", "1:0.5.0-1ubuntu22.04.2", -1),
    ("1:0.5.0-1ubuntu22.04.2", "1:0.5.0-1ubuntu22.04.2", 0),
    ("1:0.5.0-1ubuntu22.04.3", "1:0.5.0-1ubuntu22.04.2", 1),
    ("1.0~rc1", "1.0", -1),                 # ~ sorts before everything
    ("1.0", "1.0~rc1", 1),
    ("2:1.0", "1:9.9", 1),                  # epoch wins over upstream
    ("5.4.1+repack-2ubuntu0.1~esm1", "5.4.1+repack-2ubuntu0.2", -1),
    ("1.0", "1.0-1", -1),                   # a revision is newer than none
])
def test_debian_ordering(a, b, expected):
    assert debian_compare(a, b) == expected


def test_leading_zeros_do_not_change_the_order():
    assert debian_compare("1.007", "1.7") == 0


def test_a_missing_epoch_reads_as_zero():
    assert debian_compare("1.0", "0:1.0") == 0


@pytest.mark.parametrize("value,expected", [
    ("1:0.5.0-1ubuntu22.04.1", True),
    ("5.4.1+repack-2ubuntu0.1~esm1", True),
    ("5.14.0-427.42.1.el9_4", False),       # RPM, handled by parse()
    ("152.0.7977.65", False),
])
def test_debian_versions_are_recognised(value, expected):
    assert looks_debian(value) is expected


def test_below_fixed_needs_something_published():
    assert debian_below_fixed("1:0.5.0-1ubuntu22.04.1", []) is None
    assert debian_below_fixed(None, ["1:0.5.0-1ubuntu22.04.2"]) is None


# ------------------------------------------------------------ the USN parsing


def test_a_notice_becomes_one_range_per_package_per_release():
    ranges = UbuntuCollector._ranges(NOTICE)
    assert {(r["product"], r["platform"], r["end_excluding"]) for r in ranges} == {
        ("libbpf0", "ubuntu:22.04", "1:0.5.0-1ubuntu22.04.2"),
        ("libbpf0", "ubuntu:24.04", "1:1.3.0-2ubuntu24.04.1"),
    }


def test_the_codename_to_version_map_comes_from_the_notice():
    """Hardcoding "jammy is 22.04" would silently miss the next release."""
    assert UbuntuCollector._releases(NOTICE) == {"noble": "24.04", "jammy": "22.04"}


def test_a_release_the_notice_does_not_name_is_dropped():
    """Without a release number the host cannot be placed, and an unplaced
    Debian fix would be compared against the wrong distribution."""
    notice = {**NOTICE, "releases": [{"codename": "jammy", "version": "22.04"}]}
    assert {r["platform"] for r in UbuntuCollector._ranges(notice)} == {"ubuntu:22.04"}


def test_a_notice_with_no_cve_yields_no_item():
    assert UbuntuCollector._item({**NOTICE, "cves_ids": []}, None) is None


def test_a_notice_with_no_packages_yields_no_item():
    assert UbuntuCollector._item({**NOTICE, "release_packages": {}}, None) is None


# ----------------------------------------------------- placed by the host's OS


@pytest.mark.parametrize("version,os_release,expected", [
    ("1:0.5.0-1ubuntu22.04.1", "Ubuntu Linux 22.04", True),   # below its fix
    ("1:0.5.0-1ubuntu22.04.2", "Ubuntu Linux 22.04", False),  # at its fix
    ("1:0.5.0-1ubuntu22.04.3", "Ubuntu Linux 22.04", False),  # past it
    ("1:1.3.0-2ubuntu24.04.0", "Ubuntu Linux 24.04", True),
])
def test_a_host_is_judged_against_its_own_release(version, os_release, expected):
    assert _asset_verdict(host(version, os_release), advisory()) is expected


def test_a_host_sees_only_its_own_releases_fix():
    _fixed, ranges = evidence_for(host("1:0.5.0-1ubuntu22.04.1", "Ubuntu Linux 22.04"),
                                  advisory())
    assert {r["platform"] for r in ranges} == {"ubuntu:22.04"}


def test_a_host_with_no_os_recorded_is_undecidable_not_judged():
    """The load-bearing one. Without an OS we cannot place the host, and
    judging it anyway compares it against a release it may never have run."""
    assert _asset_verdict(host("1:0.5.0-1ubuntu22.04.1", None), advisory()) is None


def test_a_non_ubuntu_host_is_never_judged_by_a_usn():
    assert _asset_verdict(
        host("1:0.5.0-1ubuntu22.04.1", "Microsoft Windows Server 2019"),
        advisory()) is None


def test_the_collector_is_registered():
    import inspect

    from app.jobs import collect
    assert "UbuntuCollector" in inspect.getsource(collect.build_collectors)
    assert "ubuntu" in collect.PACKAGE_ADVISORY_ORIGINS
