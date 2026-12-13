"""Two gaps the first live run of the Red Hat records showed.

1. Module builds. Red Hat's CSAF index writes them with the module stream
   after the arch: "ipa-0:4.9.13-21.module+el8.10.0+25041+701625f4.3.src::idm:DL1".
   The NVR parser wanted the arch at the very end, so 151 of the 169 advisories
   the records listed as "not returned by the index" were in fact returned - and
   unread. 58 of the first 400 records read incomplete and cleared nothing.
   Another 18 shipped container images, not RPMs: nothing a host installs.

2. Apache's companion packages. Ubuntu's USN for CVE-2026-119618 (mod_http2)
   lists every binary built from the apache2 source, apache2-utils among them,
   and akm-laptop read vulnerable for holding ab and htpasswd - no web server.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from app.collectors.redhat import RHEL_CPE, RedHatCollector, cve_record
from app.core.confidence import AssetIndex, AssetView, CoverageIndex, CveView, resolve
from app.models import Confidence

NOW = datetime(2026, 11, 13, 9, 0)


# ------------------------------------------------------------ module builds

MODULE = "ipa-client-0:4.9.13-21.module+el8.10.0+25041+701625f4.3.x86_64::idm:DL1"


def test_a_module_build_with_its_stream_suffix_parses():
    [m] = RedHatCollector._parsed([MODULE])
    assert m.group("name") == "ipa-client" and m.group("arch") == "x86_64"


def test_an_advisory_of_module_builds_is_read_not_counted_missing():
    cve = {"affected_release": [{"advisory": "RHSA-2026:83460", "cpe": "cpe:/a:redhat:enterprise_linux:8",
                                 "package": "idm:DL1-8100020261008120000.abcdef01"}]}
    index = [{"RHSA": "RHSA-2026:83460", "released_packages": [
        MODULE, "ipa-0:4.9.13-21.module+el8.10.0+25041+701625f4.3.src::idm:DL1",
        "ipa-client-debuginfo-0:4.9.13-21.module+el8.10.0+25041+701625f4.3.x86_64::idm:DL1"]}]
    rec = cve_record(cve, index, NOW)
    assert rec["incomplete"] == [] and rec["packages"] == ["ipa-client"]


def test_a_module_build_never_becomes_a_range():
    """"+el8.10.0" is not an ".el8" stream tag: a host's module package is
    not comparable with a plain el8 build, so no range is made of it."""
    assert RedHatCollector._ranges([MODULE]) == []


def test_an_advisory_that_shipped_only_container_images_is_read():
    cve = {"affected_release": [{"advisory": "RHSA-2025:19421", "cpe": "cpe:/a:redhat:enterprise_linux:9",
                                 "package": "rhelai1/instructlab-intel-rhel9"}]}
    index = [{"RHSA": "RHSA-2025:19421", "released_packages": [
        "registry.redhat.io/rhelai1/instructlab-intel-rhel9@sha256:cf0ec4ad1520ff2ce834_amd64"]}]
    rec = cve_record(cve, index, NOW)
    assert rec["incomplete"] == [] and rec["packages"] == []


def test_rhel_ai_is_not_a_rhel_release():
    assert RHEL_CPE.match("cpe:/a:redhat:enterprise_linux_ai:1") is None
    assert RHEL_CPE.match("cpe:/a:redhat:enterprise_linux:9").group(1) == "9"
    assert RHEL_CPE.match("cpe:/a:redhat:rhel_eus:9.8").group(1) == "9"


# ------------------------------------------------------- Apache's companions

def ubuntu(host, packages, release="22.04"):
    rows = [AssetView(hostname=host, site="UK", plane="product", vendor="Ubuntu", product="Linux",
                      version=release, last_scanned_at=NOW - timedelta(hours=6), agent_present=True,
                      credentialed_scan=True, os_release=f"Ubuntu Linux {release}")]
    rows += [AssetView(hostname=host, site="UK", plane="product", vendor="Ubuntu", product=name,
                       version=version, last_scanned_at=NOW - timedelta(hours=6), agent_present=True,
                       credentialed_scan=True, os_release=f"Ubuntu Linux {release}")
             for name, version in packages]
    return rows


FIX = "2.4.52-1ubuntu4.27"
BELOW = "2.4.52-1ubuntu4.26"
APACHE = CveView(cve_id="CVE-2026-119618", vendor="Ubuntu", product="apache2", fixed_versions=[],
                 cvss_score=9.8, affected_ranges=[
                     {"vendor": "Ubuntu", "product": p, "platform": "ubuntu:22.04", "end_excluding": FIX}
                     for p in ("apache2", "apache2-bin", "apache2-data", "apache2-utils")])


def test_a_host_with_only_apache_tools_is_not_counted():
    hosts = AssetIndex(ubuntu("akm-laptop", [("apache2-utils", BELOW)]), now=NOW)
    assert hosts.for_cve(APACHE) == []


def test_a_host_running_the_server_below_the_fix_is_still_vulnerable():
    server = [("apache2", BELOW), ("apache2-bin", BELOW), ("apache2-data", BELOW), ("apache2-utils", BELOW)]
    hosts = AssetIndex(ubuntu("demo-file-05", server) + ubuntu("akm-laptop", [("apache2-utils", BELOW)]), now=NOW)
    state, ev = resolve(APACHE, hosts, CoverageIndex([]))
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 1
    assert {a.hostname for a in hosts.for_cve(APACHE)} == {"demo-file-05"}


def test_the_rhel_and_amazon_companions_follow_the_same_rule():
    view = CveView(cve_id="CVE-X", vendor="Amazon", product="httpd", fixed_versions=[], affected_ranges=[
        {"vendor": "Amazon", "product": "Httpd Filesystem", "platform": "amzn2", "end_excluding": "2.4.71-1.amzn2.0.1"},
        {"vendor": "Amazon", "product": "Httpd Tools", "platform": "amzn2", "end_excluding": "2.4.71-1.amzn2.0.1"}])
    row = lambda h, p: AssetView(hostname=h, site="UK", plane="product", vendor="Linux", product=p,  # noqa: E731
                                 version="2.4.62-1.amzn2.0.1", last_scanned_at=NOW, agent_present=True,
                                 credentialed_scan=True, os_release="Amazon Linux 2")
    hosts = AssetIndex([row("tools-only", "httpd-tools"), row("tools-only", "httpd-filesystem"),
                        row("web", "httpd"), row("web", "httpd-filesystem")], now=NOW)
    assert {a.hostname for a in hosts.for_cve(view)} == {"web"}


def test_a_module_streams_fix_is_named_by_its_module():
    """The row read "idm:DL1-8040020261027121355.5b01ab7e, ..." for the ipa fix."""
    cve = {"affected_release": [
        {"advisory": "RHSA-2026:83460", "cpe": "cpe:/a:redhat:enterprise_linux:8",
         "package": "idm:DL1-8100020261007070536.823393f5"},
        {"advisory": "RHSA-2026:92376", "cpe": "cpe:/a:redhat:enterprise_linux:8",
         "package": "nodejs:24-8100020261027151919.6d880403"}]}
    rec = cve_record(cve, [], NOW)
    assert {s["package"] for s in rec["states"]} == {"idm", "nodejs"}
