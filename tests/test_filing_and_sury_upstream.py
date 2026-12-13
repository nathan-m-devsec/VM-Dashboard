"""Filing under a scoped, versionless product, and deb.sury.org's PHP builds.

1. CVE-2026-50387, a Windows GDI flaw, gained a versionless "Microsoft 365 for
   macOS" entry in NVD and was re-filed under it. The Windows
   SKUs that carry its fixes match the estate only at vendor level, so the
   phone-only rule (same relevance only) passed them by.

2. NVD published PHP2Shell (fixed in 8.2.35, 8.3.36, 8.4.27, 8.5.12; affected
   from 7.3.0 / 5.4.0). jdo-laptop runs deb.sury.org's PHP 8.2.25 - below the
   fix - but as package "php8.2", vendor "Ubuntu", which NVD's php/php
   reached nothing of. A sury build IS PHP's own release, so it is judged as
   one.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.nvd import EstateIndex, NvdCollector
from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, resolve, why_text)
from app.core.eol import RuntimeSupport, upstream_version
from app.core.matching import scoped_and_versionless
from app.db import Base
from app.jobs.collect import refile_scoped_only
from app.models import Cve
from tests.test_sibling_products import configurations, cpe_match

NOW = datetime.now(timezone.utc).replace(tzinfo=None)

# The synthetic inventory: Microsoft 365 apps and Copilot by name; Windows only as
# "Windows" builds no NVD SKU name equals, so those match at vendor level.
ESTATE = EstateIndex.from_pairs([("Microsoft", "Microsoft 365 Copilot"),
                                 ("Microsoft", "Microsoft 365"), ("Microsoft", "Teams")])


# ------------------------------------------------------------ 1. filing

def gdi(estate=ESTATE):
    return NvdCollector(estate=estate)._affected(configurations(
        cpe_match("cpe:2.3:a:microsoft:365_copilot:-:*:*:*:*:android:*:*"),
        cpe_match("cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*", end_excluding="10.0.14393.9339"),
        cpe_match("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", end_excluding="10.0.14393.9339"),
        cpe_match("cpe:2.3:a:microsoft:microsoft_365:-:*:*:*:*:macos:*:*"),
    ))


def test_a_versionless_one_os_entry_does_not_take_the_filing():
    _vendor, product, ranges, fixed, _ = gdi()
    assert "windows" in product and fixed == ["10.0.14393.9339"]
    # Both entries are kept: on a Mac, or a phone, they are the evidence.
    assert {r.get("target_sw") for r in ranges} >= {"android", "macos"}


def test_a_one_os_product_with_its_own_fix_keeps_the_filing():
    """Windows App for Windows, fixed in 2.0.1193.0, IS the vulnerable product."""
    estate = EstateIndex.from_pairs([("Microsoft", "Windows App")])
    _v, product, _r, fixed, _ = NvdCollector(estate=estate)._affected(configurations(
        cpe_match("cpe:2.3:a:microsoft:windows_app:*:*:*:*:*:windows:*:*", end_excluding="2.0.1193.0"),
        cpe_match("cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:*:*", end_excluding="10.0.14393.9339"),
    ))
    assert product == "windows app" and fixed == ["2.0.1193.0"]


def test_a_mac_only_advisory_stays_filed_under_its_product():
    estate = EstateIndex.from_pairs([("Microsoft", "Microsoft Office")])
    _v, product, _r, _f, _ = NvdCollector(estate=estate)._affected(configurations(
        cpe_match("cpe:2.3:a:microsoft:office:-:*:*:*:*:macos:*:*")))
    assert product == "office"


def test_scoped_and_versionless():
    assert scoped_and_versionless([{"target_sw": "macos"}])
    assert not scoped_and_versionless([{"target_sw": "macos", "end_excluding": "16.89"}])
    assert not scoped_and_versionless([{"target_sw": "python"}])          # not an OS
    assert not scoped_and_versionless([{"target_sw": None}])
    assert not scoped_and_versionless([])


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_stored_rows_are_refiled_and_correct_ones_left(session):
    _v, _p, ranges, _f, _ = gdi()
    session.add_all([
        Cve(cve_id="CVE-2026-50387", vendor="microsoft", product="microsoft 365",
            affected_ranges=ranges),
        Cve(cve_id="CVE-2026-42908", vendor="microsoft", product="windows app",
            fixed_versions=["2.0.1193.0"], affected_ranges=[
                {"vendor": "microsoft", "product": "windows app", "target_sw": "windows",
                 "end_excluding": "2.0.1193.0"},
                {"vendor": "microsoft", "product": "windows 10 1607",
                 "end_excluding": "10.0.14393.9339"}]),
        Cve(cve_id="CVE-2021-36941", vendor="microsoft", product="office", affected_ranges=[
            {"vendor": "microsoft", "product": "office", "target_sw": "macos"}]),
    ])
    session.flush()
    assert refile_scoped_only(session) == 1
    gdi_row = session.get(Cve, "CVE-2026-50387")
    assert "windows" in gdi_row.product and gdi_row.fixed_versions == ["10.0.14393.9339"]
    assert session.get(Cve, "CVE-2026-42908").product == "windows app"
    assert session.get(Cve, "CVE-2021-36941").product == "office"
    assert refile_scoped_only(session) == 0


# ------------------------------------------------------ 2. sury, as upstream

PHP2SHELL = CveView(
    cve_id="CVE-2026-109618", vendor="php", product="php",
    fixed_versions=["8.2.35", "8.3.36", "8.4.27", "8.5.12"], cvss_score=9.2,
    affected_ranges=[
        {"vendor": "php", "product": "php", "start_including": "7.3.0", "end_excluding": "8.2.35"},
        {"vendor": "php", "product": "php", "start_including": "8.3.0", "end_excluding": "8.3.36"},
        {"vendor": "php", "product": "php", "start_including": "8.4.0", "end_excluding": "8.4.27"},
        {"vendor": "php", "product": "php", "start_including": "8.5.0", "end_excluding": "8.5.12"},
        {"vendor": "Ubuntu", "product": "php8.3-cli", "platform": "ubuntu:24.04",
         "end_excluding": "8.3.6-0ubuntu0.24.04.13"},
    ])


def host(name, product, version, os_release="Ubuntu Linux 24.04"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor="Ubuntu", product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


def test_upstream_version():
    assert upstream_version("1:7.4.33-5+ubuntu22.04.1+deb.sury.org+1") == "7.4.33"
    assert upstream_version("8.2.25-1+ubuntu22.04.1+deb.sury.org+1") == "8.2.25"


@pytest.mark.parametrize("product,version,expected", [
    ("php8.2", "8.2.25-1+ubuntu22.04.1+deb.sury.org+1", True),          # below 8.2.35
    ("php7.4-cli", "1:7.4.33-14+ubuntu22.04.1+deb.sury.org+1", True),   # in 7.3.0 - 8.2.35
    ("php8.3-cli", "8.3.40-1+ubuntu24.04.1+deb.sury.org+1", False),     # past 8.3.36
    # Ubuntu's own build is still judged by Ubuntu's fix, never upstream's.
    ("php8.3-cli", "8.3.6-0ubuntu0.24.04.12", True),
    ("php8.3-cli", "8.3.6-0ubuntu0.24.04.13", False),
])
def test_a_sury_build_is_judged_as_the_php_release_it_is(product, version, expected):
    assert _asset_verdict(host("h", product, version), PHP2SHELL) is expected


# An advisory upstream wrote for its supported branches only.
NEWER_ONLY = CveView(
    cve_id="CVE-2025-1218", vendor="php", product="php", fixed_versions=["8.1.32", "8.2.28"],
    cvss_score=5.3, affected_ranges=[
        {"vendor": "php", "product": "php", "start_including": "8.1.0", "end_excluding": "8.1.32"},
        {"vendor": "php", "product": "php", "start_including": "8.2.0", "end_excluding": "8.2.28"},
    ])
# One fixed before 8.2 existed.
OLDER_ONLY = CveView(
    cve_id="CVE-2022-37454", vendor="php", product="php", fixed_versions=["8.0.24", "8.1.11"],
    cvss_score=9.8, affected_ranges=[
        {"vendor": "php", "product": "php", "end_excluding": "8.0.24"},
        {"vendor": "php", "product": "php", "start_including": "8.1.0", "end_excluding": "8.1.11"},
    ])


def test_an_unassessed_old_branch_is_unknown_never_clear():
    """Upstream writes advisories for the branches it supports: one listing
    8.1 and up says nothing about 7.4. demo-file-03 read "confirmed absent"."""
    old = host("demo-file-03", "php7.4", "1:7.4.33-5+ubuntu22.04.1+deb.sury.org+1",
               os_release="Ubuntu Linux 22.04")
    assert _asset_verdict(old, NEWER_ONLY) is None
    # Inside an assessed branch, past its fix: clear.
    assert _asset_verdict(host("h", "php8.2", "8.2.30-1+deb.sury.org+1"), NEWER_ONLY) is False
    # A branch newer than every affected range came after the fix: clear.
    assert _asset_verdict(host("h", "php8.2", "8.2.25-1+deb.sury.org+1"), OLDER_ONLY) is False
    # And 7.4, below the open-ended "< 8.0.24": affected.
    assert _asset_verdict(old, OLDER_ONLY) is True


def test_sury_builds_are_reached_and_their_end_of_life_said():
    estate = AssetIndex([
        host("jdo-laptop", "php8.2", "8.2.25-1+ubuntu22.04.1+deb.sury.org+1"),
        host("akm-laptop", "php7.4-cli", "1:7.4.33-14+ubuntu22.04.1+deb.sury.org+1"),
        host("ok-laptop", "php8.3-cli", "8.3.6-0ubuntu0.24.04.13"),
    ])
    assert {a.hostname for a in estate.for_cve(PHP2SHELL)} == {"jdo-laptop", "akm-laptop", "ok-laptop"}
    runtimes = RuntimeSupport({"php": {"7.4": "2022-11-28", "8.2": "2026-12-31"}},
                              today=date(2026, 10, 26))
    state, ev = resolve(PHP2SHELL, estate, CoverageIndex([]), runtimes=runtimes)
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 2
    # akm-laptop is affected AND on a release with no upstream fix to apply.
    assert ev["hosts_on_unsupported_release"] == 1
    assert "PHP 7.4" in why_text(state, PHP2SHELL, ev)
