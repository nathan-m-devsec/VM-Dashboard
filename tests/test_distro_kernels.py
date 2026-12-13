"""A distribution's build is judged by that distribution's own advisory.

The Analyst page had 4,726 Linux kernel CVEs as VULNERABLE; Rapid7 reported
1,632 of them. Asked about RHSA-2026:85773, the dashboard said 97 hosts were
vulnerable to CVE-2026-52935 while Rapid7's three checks found it on none.
Three faults, all in how a distro package was compared:
  - Ubuntu's and Red Hat's kernels against UPSTREAM fixed versions. Ubuntu's
    22.04 kernel is 5.15.0-198 for the life of the release and Red Hat's el9
    kernel is 5.14.0-687.x, both with fixes backported: every one of them
    reads "below 5.15.210";
  - linux-generic (the 6.8 kernel, fixed in 6.8.0-146) also judged against
    linux-generic-hwe-24.04 (the 7.0 kernel, fixed in 7.0.0-31), so a patched
    6.8.0-147 host was "below a fix";
  - linux-base, util-linux and pptp-linux judged against the kernel's "linux".
And the CVE record carried an Ubuntu advisory's summary and date instead of
NVD's, so the drawer and the AI quoted "Ubuntu published USN-8728-1 covering
1417 CVE(s)" as the description of one kernel bug.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.confidence import AssetView, CveView, _asset_verdict

UPSTREAM = [
    {"vendor": "linux", "product": "linux kernel", "start_including": "5.11", "end_excluding": "5.15.210"},
    {"vendor": "linux", "product": "linux kernel", "start_including": "6.7", "end_excluding": "6.12.94"},
]
CVE = CveView(
    cve_id="CVE-2026-52935", vendor="linux", product="linux kernel",
    fixed_versions=["5.15.210", "6.12.94"],
    affected_ranges=UPSTREAM + [
        {"vendor": "Ubuntu", "product": "linux-generic", "platform": "ubuntu:24.04",
         "end_excluding": "6.8.0-146.146"},
        {"vendor": "Ubuntu", "product": "linux-generic-hwe-24.04", "platform": "ubuntu:24.04",
         "end_excluding": "7.0.0-31.31~24.04.1"},
        {"vendor": "Ubuntu", "product": "linux", "platform": "ubuntu:24.04",
         "end_excluding": "6.8.0-146.146"},
        {"vendor": "Red Hat", "product": "Kernel Modules", "platform": "el10",
         "end_excluding": "6.12.0-211.67.1.el10_2"},
    ])


def host(vendor, product, version, os_release):
    return AssetView(hostname="h", site="s", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=None, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


def test_ubuntu_22_04_kernel_is_not_judged_by_upstream_versions():
    # No Ubuntu 22.04 range in this advisory: an unknown, not "below 5.15.210".
    assert _asset_verdict(host("Ubuntu", "linux-generic", "5.15.0.198.171",
                               "Ubuntu Linux 22.04"), CVE) is None


def test_red_hat_9_kernel_is_not_judged_by_upstream_versions():
    assert _asset_verdict(host("Linux", "Kernel", "5.14.0-687.12.1.el9_8",
                               "Red Hat Enterprise Linux 9.8"), CVE) is None


def test_a_patched_ubuntu_kernel_is_not_held_to_another_kernels_fix():
    assert _asset_verdict(host("Ubuntu", "linux-generic", "6.8.0-147.147",
                               "Ubuntu Linux 24.04"), CVE) is False


def test_an_unpatched_ubuntu_kernel_is_still_found():
    assert _asset_verdict(host("Ubuntu", "linux-generic", "6.8.0-140.140",
                               "Ubuntu Linux 24.04"), CVE) is True


def test_packages_that_only_contain_linux_in_their_name_are_not_the_kernel():
    for product, version in (("linux-base", "4.5ubuntu9+24.04.2"),
                             ("util-linux", "2.39.3-9ubuntu6.6")):
        assert _asset_verdict(host("Ubuntu", product, version, "Ubuntu Linux 24.04"), CVE) is None


def test_red_hats_own_fix_still_decides_a_red_hat_build():
    assert _asset_verdict(host("Linux", "kernel-modules", "6.12.0-211.46.1.el10_2",
                               "Red Hat Enterprise Linux 10.2"), CVE) is True
    assert _asset_verdict(host("Linux", "kernel-modules", "6.12.0-211.70.1.el10_2",
                               "Red Hat Enterprise Linux 10.2"), CVE) is False


def test_software_that_is_not_a_distro_build_is_compared_as_before():
    chrome = CveView(cve_id="CVE-X", vendor="google", product="chrome",
                     fixed_versions=["141.0.7390.65"], affected_ranges=[])
    assert _asset_verdict(host("Google", "Chrome", "141.0.7390.54", "Ubuntu Linux 24.04"),
                          chrome) is True


@pytest.fixture
def db(tmp_path):
    from app.db import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'n.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    yield s
    s.close()


def test_a_cve_record_carries_nvds_text_and_date_not_an_advisorys(db):
    from app.jobs.collect import prefer_nvd_text
    from app.models import Cve, Item, Source

    nvd = Source(name="NVD CVE API", lane="vendor_advisory", kind="api",
                 url="https://services.nvd.nist.gov/rest/json/cves/2.0")
    db.add(nvd)
    db.flush()
    db.add(Item(source_id=nvd.id, external_id="CVE-2026-52935", content_hash="h",
                title="Linux Kernel: In the Linux kernel, xfrm",
                summary="In the Linux kernel, the following vulnerability has been resolved: xfrm",
                cve_id="CVE-2026-52935", published_at=datetime(2026, 6, 24)))
    db.add(Cve(cve_id="CVE-2026-52935", published_at=datetime(2026, 9, 7),
               description="Ubuntu published USN-8728-1 covering 1417 CVE(s)."))
    db.commit()

    assert prefer_nvd_text(db) == 1
    row = db.get(Cve, "CVE-2026-52935")
    assert row.description.startswith("In the Linux kernel")
    assert row.published_at == datetime(2026, 6, 24)
    assert prefer_nvd_text(db) == 0                    # already right: nothing to do


def test_a_red_hat_advisory_finds_rhel_hosts_whatever_vendor_the_scanner_names():
    """RHSA-2026:85773 was dropped as "no host runs this product": the advisory
    says Red Hat / Kernel, the inventory says Linux / Kernel."""
    from app.collectors.base import RawItem
    from app.core.confidence import AssetIndex
    from app.jobs.collect import _asset_matches

    from dataclasses import replace

    estate = AssetIndex([
        replace(host("Linux", "Kernel", "6.12.0-211.46.1.el10_2", "Red Hat Enterprise Linux 10.2"), hostname="rhel1"),
        replace(host("Linux", "Kernel", "5.14.0-687.57.1.el9_8", "Rocky Linux 9.7"), hostname="rocky1"),
        replace(host("Linux", "Kernel", "6.1.134-150.224.amzn2023", "Amazon Linux 2023"), hostname="amzn1"),
    ])

    def rhsa(product):
        return RawItem(external_id="RHSA-1", title="RHSA-1", extra={
            "vendor": "Red Hat", "product": product, "products": [product], "origin": "redhat"})

    assert _asset_matches(estate, rhsa("Kernel")) == 2          # RHEL and Rocky, not Amazon
    assert _asset_matches(estate, rhsa("Thunderbird")) == 0     # nobody runs it: still dropped


def test_the_why_and_the_action_name_the_fix_that_decided():
    """CVE-2026-52935 was found on RHEL 10.2 hosts by Red Hat's el10 fix, while
    the drawer and the AI said "below the fixed release (5.10.259, 5.15.210...)"
    and "upgrade to" those - versions no RHEL host will ever carry."""
    from app.core.confidence import (AssetIndex, CoverageIndex, recommended_action, resolve,
                                     why_text)

    estate = AssetIndex([host("Linux", "kernel-modules", "6.12.0-211.46.1.el10_2",
                              "Red Hat Enterprise Linux 10.2")])
    state, evidence = resolve(CVE, estate, CoverageIndex([]))
    assert state.value == "vulnerable" and evidence["fix_source"] == "distribution"
    why = why_text(state, CVE, evidence)
    assert "the fix their distribution published (Red Hat el10: 6.12.0-211.67.1.el10_2)" in why
    assert "5.15.210" not in why
    assert recommended_action(state, CVE, evidence).startswith("Apply the distribution's update")


def test_an_upstream_verdict_still_reads_as_before():
    from app.core.confidence import AssetIndex, CoverageIndex, resolve, why_text

    estate = AssetIndex([host("Google", "Chrome", "141.0.7390.54", "Microsoft Windows 11")])
    chrome = CveView(cve_id="CVE-X", vendor="google", product="chrome",
                     fixed_versions=["141.0.7390.65"], affected_ranges=[])
    state, evidence = resolve(chrome, estate, CoverageIndex([]))
    assert evidence["fix_source"] == "upstream"
    assert "below the fixed release (141.0.7390.65)" in why_text(state, chrome, evidence)


def test_a_linux_hosts_os_entry_decides_nothing():
    """"Ubuntu / Linux / 22.04" is the OS release, not a build. "22.04" sorts
    below Ubuntu's kernel fix "112.2", so every 22.04 host read vulnerable to
    CVE-2022-0995; and above "5.15.0-71", so it read patched for others."""
    from app.core.confidence import AssetIndex, CoverageIndex, is_linux_os_entry, resolve

    os_entry = host("Ubuntu", "Linux", "22.04", "Ubuntu Linux 22.04")
    assert is_linux_os_entry(os_entry)
    assert is_linux_os_entry(host("Red Hat", "Enterprise Linux", "9.8", "Red Hat Enterprise Linux 9.8"))
    assert not is_linux_os_entry(host("Ubuntu", "linux-generic", "6.8.0-147.147", "Ubuntu Linux 24.04"))
    assert not is_linux_os_entry(host("Apple", "macOS", "15.7.7", "Apple Mac OS X 15.7.7"))   # macOS is judged

    cve = CveView(cve_id="CVE-2022-0995", vendor="linux", product="linux kernel", affected_ranges=[
        {"vendor": "Ubuntu", "product": "linux", "platform": "ubuntu:22.04", "end_excluding": "112.2"}])
    alone = AssetIndex([os_entry])
    assert resolve(cve, alone, CoverageIndex([]))[0].value == "present_version_unknown"


def test_an_unknown_from_a_distro_build_does_not_ask_for_a_build_string_it_has():
    """CVE-2026-64118: the AI quoted "the build string ... was not captured" and
    advised enabling software inventory, for kernels whose versions were known."""
    from app.core.confidence import (AssetIndex, CoverageIndex, recommended_action, resolve,
                                     why_text)

    estate = AssetIndex([host("Linux", "Kernel", "5.14.0-687.12.1.el9_8",
                              "Red Hat Enterprise Linux 9.8")])
    state, evidence = resolve(CVE, estate, CoverageIndex([]))
    assert state.value == "present_version_unknown"
    assert evidence["distro_builds_without_advisory"] == 1
    why = why_text(state, CVE, evidence)
    assert "builds are known" in why and "not captured" not in why
    assert "distribution's own advisory" in recommended_action(state, CVE, evidence)
