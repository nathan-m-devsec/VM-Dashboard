"""Two KEV-accuracy fixes found checking the Overview's KEV banner.

1. A product NVD names only on a phone. CVE-2026-50387 is a Windows GDI flaw:
   twenty Windows builds, each with its own fix, plus one versionless
   cpe:2.3:a:microsoft:365_copilot:-:*:*:*:*:android entry. The collector filed
   it under 365 Copilot, so its finding called the Windows servers Rapid7 reports
   it on "Microsoft 365 Copilot hosts", and 181 Copilot desktops sat in "version
   unknown" for a flaw that does not touch them.

2. PHP2Shell (CVE-2026-109618/109619): critical, exploited, in the news - and
   described on the board as "Red Hat published RHSA-2026:87414 ... covering 2
   CVE(s) across 84 package build(s)", which reads like routine patching. With
   no NVD record yet, the KEV catalogue's account of the flaw is the better text.
"""
from __future__ import annotations

from datetime import date, datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.nvd import EstateIndex, NvdCollector
from app.core.confidence import AssetView, CveView, _asset_verdict, _named_only_on_phones
from app.core.matching import mobile_only
from app.jobs.collect import prefer_kev_text, refile_scoped_only
from app.models import Base, Cve, KevEntry
from tests.test_sibling_products import configurations, cpe_match

ESTATE = [("Microsoft", "Microsoft 365 Copilot"), ("Microsoft", "Windows"),
          ("Microsoft", "Windows Server 2016 Datacenter Edition")]
ANDROID_COPILOT = "cpe:2.3:a:microsoft:365_copilot:-:*:*:*:*:android:*:*"


def gdi_advisory():
    """CVE-2026-50387 as NVD lists it, cut down: the phone entry FIRST."""
    collector = NvdCollector(estate=EstateIndex.from_pairs(ESTATE))
    return collector._affected(configurations(
        cpe_match(ANDROID_COPILOT),
        cpe_match("cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*", end_excluding="10.0.14393.9339"),
        cpe_match("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", end_excluding="10.0.14393.9339"),
    ))


def host(product, version, os_release="Microsoft Windows 11 Enterprise"):
    return AssetView(hostname="h1", site="Rapid7 Insight Agents", plane="corporate",
                     vendor="Microsoft", product=product, version=version,
                     last_scanned_at=datetime(2026, 10, 23), agent_present=True,
                     credentialed_scan=True, os_release=os_release)


# ------------------------------------------------------------ 1. filing

def test_a_cve_is_not_filed_under_a_product_nvd_names_only_on_a_phone():
    vendor, product, ranges, fixed, _ = gdi_advisory()
    assert product != "365 copilot"
    assert "windows" in product
    assert fixed == ["10.0.14393.9339"]
    # The phone entry is still stored: on a phone it would be the evidence.
    assert any(r.get("target_sw") == "android" for r in ranges)


def test_a_desktop_install_is_not_the_phone_app():
    """Even a record filed the old way: the Copilot desktop is not affected by an
    Android-only entry, and is not compared against the Windows builds."""
    _, _, ranges, _, _ = gdi_advisory()
    old = CveView(cve_id="CVE-2026-50387", vendor="microsoft", product="365 copilot",
                  fixed_versions=["10.0.14393.9339"], affected_ranges=ranges, cvss_score=7.8)
    desktop = host("Microsoft 365 Copilot", "1.25092.104.0")
    assert _named_only_on_phones(desktop, old)
    assert _asset_verdict(desktop, old) is False


def test_a_host_we_cannot_place_is_not_cleared():
    _, _, ranges, _, _ = gdi_advisory()
    old = CveView(cve_id="CVE-2026-50387", vendor="microsoft", product="365 copilot",
                  fixed_versions=None, affected_ranges=ranges, cvss_score=7.8)
    assert not _named_only_on_phones(host("Microsoft 365 Copilot", "1.0", os_release=None), old)
    assert not _named_only_on_phones(host("Microsoft 365 Copilot", "1.0", os_release="Android 14"), old)


def test_a_mac_scoped_entry_does_not_clear_the_windows_install():
    """Phones only: an Office-for-Mac entry on a CVE that also hits Office on
    Windows under other names must not turn into a false negative."""
    ranges = [{"vendor": "microsoft", "product": "office", "target_sw": "macos", "end_excluding": None},
              {"vendor": "microsoft", "product": "word", "target_sw": None, "end_excluding": "16.0.5378.1000"}]
    cve = CveView(cve_id="CVE-2023-21716", vendor="microsoft", product="office",
                  fixed_versions=None, affected_ranges=ranges, cvss_score=9.8)
    assert not mobile_only([ranges[0]])
    assert not _named_only_on_phones(host("Microsoft Office", "16.0.5300.1000"), cve)


# ------------------------------------------------------- stored records

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_a_stored_record_is_refiled_off_the_phone_product(session):
    _, _, ranges, _, _ = gdi_advisory()
    session.add(Cve(cve_id="CVE-2026-50387", vendor="microsoft", product="365 copilot",
                    fixed_versions=None, affected_ranges=ranges))
    session.add(Cve(cve_id="CVE-2026-00001", vendor="microsoft", product="edge",
                    affected_ranges=[{"vendor": "microsoft", "product": "edge", "target_sw": "android"}]))
    session.flush()
    assert refile_scoped_only(session) == 1
    gdi = session.get(Cve, "CVE-2026-50387")
    assert "windows" in gdi.product and gdi.fixed_versions == ["10.0.14393.9339"]
    # A phone-only CVE with nothing else to file under is left as it is.
    assert session.get(Cve, "CVE-2026-00001").product == "edge"
    assert refile_scoped_only(session) == 0          # idempotent


def test_kev_text_replaces_a_distribution_stub_only(session):
    stub = ("Red Hat published RHSA-2026:87414 (Important) covering 2 CVE(s) across "
            "84 package build(s): Enterprise Linux.")
    flaw = "PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context..."
    session.add_all([
        Cve(cve_id="CVE-2026-109618", vendor="PHP", product="PHP", description=stub),
        KevEntry(cve_id="CVE-2026-109618", name=flaw, date_added=date(2026, 10, 21), source="vulncheck"),
        # A real description is never replaced.
        Cve(cve_id="CVE-2026-00002", vendor="x", product="y", description="NVD's own account of it."),
        KevEntry(cve_id="CVE-2026-00002", name="Catalogue title", source="cisa"),
    ])
    session.flush()
    assert prefer_kev_text(session) == 1
    assert session.get(Cve, "CVE-2026-109618").description == flaw
    assert session.get(Cve, "CVE-2026-00002").description == "NVD's own account of it."
    assert prefer_kev_text(session) == 0
