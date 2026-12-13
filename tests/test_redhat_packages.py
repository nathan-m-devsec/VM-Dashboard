"""RHEL hosts judged by their packages, not by their operating-system entry.

An advisory filed under "Red Hat Enterprise Linux" - an RHSA for a package
outside NOTABLE, an NVD record naming RHEL as a platform - matched every RHEL
host's own OS entry ("Enterprise Linux 9.8") and, with none of its packages on
the host, held the row at "present, version unknown" for good: 1,295 board
rows on 730 CVEs. RHSA-2026:98982 (Apache mod_http2, CVE-2026-119618) showed
34 RHEL hosts, none of which has mod_http2 installed.

Red Hat's per-CVE record (collectors/redhat.cve_record) names every package of
RHEL's the CVE is in. A host whose package list holds none of them is cleared
- only where every part of that is evidenced, and never past Rapid7's own
report. These tests hold each of those conditions."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.base import RawItem
from app.collectors.redhat import (RedHatCollector, RedHatCveRecords, cve_record,
                                   released_packages)
from app.core.confidence import (AssetIndex, AssetView, CoverageIndex, CveView, resolve,
                                 recommended_action, why_text)
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.models import Confidence, Cve, Finding

NOW = datetime(2026, 11, 12, 8, 0)
CVE_ID = "CVE-2026-119618"
NO_COVERAGE = CoverageIndex([])

# Trimmed from Red Hat's real answers for CVE-2026-119618.
RECORD_JSON = {
    "details": ["A flaw was found in the mod_http2 module of the Apache HTTP Server (httpd)."],
    "affected_release": [
        {"product_name": "Red Hat Enterprise Linux 10", "advisory": "RHSA-2026:98978",
         "cpe": "cpe:/o:redhat:enterprise_linux:10.3", "package": "mod_http2-0:2.0.29-5.el10_3.1"},
        {"product_name": "Red Hat Enterprise Linux 9", "advisory": "RHSA-2026:98981",
         "cpe": "cpe:/a:redhat:enterprise_linux:9", "package": "mod_http2-0:2.0.26-7.el9_9.1"},
        {"product_name": "Red Hat Enterprise Linux 9.8 Extended Update Support",
         "advisory": "RHSA-2026:98982", "cpe": "cpe:/a:redhat:rhel_eus:9.8",
         "package": "mod_http2-0:2.0.26-6.el9_8.3"},
    ],
    "package_state": [
        {"product_name": "Red Hat Enterprise Linux 7", "fix_state": "Not affected",
         "package_name": "httpd", "cpe": "cpe:/o:redhat:rhel_els:7"},
        {"product_name": "Red Hat Enterprise Linux 8", "fix_state": "Not affected",
         "package_name": "httpd:2.4/mod_http2", "cpe": "cpe:/a:redhat:enterprise_linux:8"},
        {"product_name": "Red Hat JBoss Core Services", "fix_state": "Affected",
         "package_name": "jbcs-httpd24-mod_http2", "cpe": "cpe:/a:redhat:jboss_core_services:1"},
    ],
}


def builds(nvr):
    name, rest = nvr.split("-0:", 1)
    return [f"{name}-0:{rest}.src", f"{name}-0:{rest}.x86_64",
            f"{name}-debuginfo-0:{rest}.x86_64", f"{name}-debugsource-0:{rest}.x86_64"]


INDEX_JSON = [
    {"RHSA": "RHSA-2026:98978", "released_packages": builds("mod_http2-0:2.0.29-5.el10_3.1")},
    {"RHSA": "RHSA-2026:98981", "released_packages": builds("mod_http2-0:2.0.26-7.el9_9.1")},
    {"RHSA": "RHSA-2026:98982", "released_packages": builds("mod_http2-0:2.0.26-6.el9_8.3")},
]


def record(**changes):
    rec = cve_record(RECORD_JSON, INDEX_JSON, NOW)
    rec.update(changes)
    return rec


def rhel(host, release="9.8", packages=150, extra=(), agent=True):
    """A RHEL host as the inventory holds one: its OS entry and its RPMs."""
    tag = "el" + release.split(".")[0]
    rows = [AssetView(hostname=host, site="UK", plane="product", vendor="Red Hat",
                      product="Enterprise Linux", version=release,
                      last_scanned_at=NOW - timedelta(hours=6), agent_present=agent,
                      credentialed_scan=agent, os_release=f"Red Hat Enterprise Linux {release}")]
    rows += [AssetView(hostname=host, site="UK", plane="product", vendor="Linux",
                       product=f"pkg{i}", version=f"1.0-1.{tag}",
                       last_scanned_at=NOW - timedelta(hours=6), agent_present=agent,
                       credentialed_scan=agent, os_release=f"Red Hat Enterprise Linux {release}")
             for i in range(packages)]
    rows += [AssetView(hostname=host, site="UK", plane="product", vendor="Linux",
                       product=name, version=version, last_scanned_at=NOW - timedelta(hours=6),
                       agent_present=agent, credentialed_scan=agent,
                       os_release=f"Red Hat Enterprise Linux {release}")
             for name, version in extra]
    return rows


def view(rec=None, ranges=None):
    """As a live row can read: filed under the platform, no ranges kept
    (no host here runs mod_http2, so the RHSA's builds were filtered out)."""
    return CveView(cve_id=CVE_ID, vendor="Red Hat", product="Enterprise Linux",
                   fixed_versions=[], cvss_score=9.8, affected_ranges=ranges or [],
                   redhat=rec)


def estate(*hosts):
    return AssetIndex([a for h in hosts for a in h], now=NOW)


# ------------------------------------------------------------ Red Hat's record


def test_the_record_holds_the_binaries_the_fixes_shipped_and_each_releases_state():
    rec = record()
    assert rec["found"] and rec["rhel"] and not rec["incomplete"]
    assert rec["packages"] == ["mod_http2"]          # no -debuginfo / -debugsource / src
    states = {(s["major"], s["package"], s["state"]) for s in rec["states"]}
    assert ("9", "mod_http2", "Fixed") in states and ("10", "mod_http2", "Fixed") in states
    assert ("8", "mod_http2", "Not affected") in states and ("7", "httpd", "Not affected") in states
    assert not any(s["package"].startswith("jbcs") for s in rec["states"])   # JBoss is not RHEL
    assert rec["advisories"] == ["RHSA-2026:98978", "RHSA-2026:98981", "RHSA-2026:98982"]
    assert rec["details"].startswith("A flaw was found in the mod_http2 module")


def test_an_advisory_the_index_did_not_return_makes_the_record_incomplete():
    rec = cve_record(RECORD_JSON, INDEX_JSON[:2], NOW)
    assert rec["incomplete"] == ["RHSA-2026:98982"]


def test_a_module_build_counts_as_shipped_and_names_its_package():
    """nodejs from a module stream carries "+el8.10.0", not ".el8": the
    advisory was counted missing and nodejs left off the list."""
    module = {"affected_release": [{"advisory": "RHSA-2026:92376", "cpe": "cpe:/a:redhat:enterprise_linux:8",
                                    "package": "nodejs:24-8100020261027151919.6d880403"}]}
    index = [{"RHSA": "RHSA-2026:92376", "released_packages": [
        "nodejs-1:24.11.1-1.module+el8.10.0+23456+abcdef01.x86_64",
        "nodejs-libs-1:24.11.1-1.module+el8.10.0+23456+abcdef01.x86_64",
        "nodejs-debuginfo-1:24.11.1-1.module+el8.10.0+23456+abcdef01.x86_64"]}]
    rec = cve_record(module, index, NOW)
    assert rec["incomplete"] == [] and rec["packages"] == ["nodejs", "nodejs-libs"]


def test_a_host_with_a_module_package_is_not_cleared():
    rec = record(packages=["nodejs"], states=[{"major": "8", "package": "nodejs", "state": "Fixed"}])
    hosts = estate(rhel("a", extra=[("nodejs", "22.12.0-1.module+el9.5.0+22919+0f2a1b3c")]))
    assert resolve(view(rec), hosts, NO_COVERAGE)[0] is not Confidence.CONFIRMED_ABSENT


def test_a_lone_entry_written_as_an_object_is_read_as_a_list_of_one():
    """Red Hat writes a single affected_release as the object itself; reading
    it as a list walked its keys and killed the whole lookup."""
    lone = {"affected_release": RECORD_JSON["affected_release"][1],
            "package_state": RECORD_JSON["package_state"][0]}
    rec = cve_record(lone, {"RHSA": "RHSA-2026:98981",
                            "released_packages": "mod_http2-0:2.0.26-7.el9_9.1.x86_64"}, NOW)
    assert rec["packages"] == ["mod_http2"] and not rec["incomplete"]
    assert {s["state"] for s in rec["states"]} == {"Fixed", "Not affected"}
    client = FakeClient({f"{CVE_ID}.json": (200, lone), "index": (200, "oops")})
    c = RedHatCveRecords(cve_ids=[CVE_ID, "CVE-2000-0001"], client=client)
    c.fetch()                      # a malformed answer is one CVE, not the run
    assert c.records[CVE_ID][0]["incomplete"] == ["RHSA-2026:98981"]
    # The record sent as a JSON string holding the JSON (CVE-2026-119618's own).
    import json
    client = FakeClient({f"{CVE_ID}.json": (200, json.dumps(RECORD_JSON)), "index": (200, INDEX_JSON)})
    c = RedHatCveRecords(cve_ids=[CVE_ID], client=client)
    c.fetch()
    assert c.records[CVE_ID][0]["packages"] == ["mod_http2"]
    client = FakeClient({f"{CVE_ID}.json": (200, ["not", "a", "record"])})
    c = RedHatCveRecords(cve_ids=[CVE_ID, "CVE-2000-0001"], client=client)
    c.fetch()
    assert CVE_ID not in c.records and "CVE-2000-0001" in c.records


def test_no_record_at_red_hat_is_kept_as_such():
    rec = cve_record(None, None, NOW)
    assert rec == {"checked": "2026-11-12T08:00:00", "found": False}


def test_only_rhel_built_packages_become_ranges():
    nvrs = released_packages(INDEX_JSON + [{"RHSA": "RHSA-x", "released_packages": ["foo-1.0-1.x86_64"]}])
    assert nvrs and all(".el" in n for n in nvrs)


# ------------------------------------------------------------ the resolver


def test_rhel_hosts_without_the_package_read_not_affected():
    """The live case: 3 RHEL hosts, none with mod_http2."""
    hosts = estate(rhel("a"), rhel("b", "9.6"), rhel("c", "10.2"))
    state, ev = resolve(view(record()), hosts, NO_COVERAGE)
    assert state is Confidence.CONFIRMED_ABSENT
    assert ev["decided_by"] == "redhat_packages" and ev["hosts_with_coverage"] == 3
    assert ev["redhat_packages"] == "mod_http2"
    why = why_text(state, view(record()), ev)
    assert "None of the 3 RHEL host(s)" in why and "mod_http2" in why
    assert recommended_action(state, view(record()), ev).startswith("No action")


def test_without_a_record_nothing_changes():
    hosts = estate(rhel("a"), rhel("b"))
    state, ev = resolve(view(None), hosts, NO_COVERAGE)
    assert state is Confidence.PRESENT_VERSION_UNKNOWN and ev["os_entry_only"]


def test_a_host_running_the_package_below_the_fix_is_vulnerable_and_the_rest_are_cleared():
    ranges = RedHatCollector._ranges(INDEX_JSON[2]["released_packages"])
    hosts = estate(rhel("web", extra=[("mod_http2", "2.0.26-6.el9_8.2")]), rhel("b"), rhel("c"))
    state, ev = resolve(view(record(), ranges), hosts, NO_COVERAGE)
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 1
    assert ev["hosts_cleared_by_redhat"] == 2
    assert "2 other RHEL host(s) hold none of the packages" in why_text(state, view(record(), ranges), ev)


def test_a_host_holding_the_package_is_never_cleared_even_with_no_range_for_its_stream():
    """mod_http2 on an el9 host, with only the el10 fix stored: not comparable,
    and not clear either - it HAS the package."""
    ranges = RedHatCollector._ranges(INDEX_JSON[0]["released_packages"])
    hosts = estate(rhel("web", extra=[("mod_http2", "2.0.26-6.el9_8.2")]))
    state, _ev = resolve(view(record(), ranges), hosts, NO_COVERAGE)
    assert state is Confidence.PRESENT_VERSION_UNKNOWN


def test_a_package_red_hat_has_not_fixed_on_the_hosts_release_blocks_clearing():
    rec = record()
    rec["states"] = rec["states"] + [{"major": "9", "package": "kernel", "state": "Fix deferred"}]
    hosts = estate(rhel("a"), rhel("b"))
    state, ev = resolve(view(rec), hosts, NO_COVERAGE)
    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    assert ev["redhat_unfixed"] == "kernel (Fix deferred) on RHEL 9"
    assert "Red Hat lists kernel (Fix deferred) on RHEL 9" in why_text(state, view(rec), ev)
    # Another release's unfixed package says nothing about these hosts.
    rec["states"][-1] = {"major": "8", "package": "kernel", "state": "Fix deferred"}
    assert resolve(view(rec), hosts, NO_COVERAGE)[0] is Confidence.CONFIRMED_ABSENT


def test_a_host_named_like_a_listed_source_package_is_not_cleared():
    rec = record()
    rec["states"] = rec["states"] + [{"major": "8", "package": "nghttp2", "state": "Affected"}]
    hosts = estate(rhel("a", extra=[("nghttp2", "1.43.0-6.el9")]))
    assert resolve(view(rec), hosts, NO_COVERAGE)[0] is Confidence.PRESENT_VERSION_UNKNOWN


@pytest.mark.parametrize("change", [{"incomplete": ["RHSA-2026:98982"]}, {"stale": True},
                                    {"rhel": False}, {"found": False}])
def test_an_incomplete_out_of_date_or_silent_record_clears_nothing(change):
    hosts = estate(rhel("a"))
    assert resolve(view(record(**change)), hosts, NO_COVERAGE)[0] is Confidence.PRESENT_VERSION_UNKNOWN


def test_a_host_whose_package_list_was_not_captured_is_not_cleared():
    hosts = estate(rhel("thin", packages=20))
    assert resolve(view(record()), hosts, NO_COVERAGE)[0] is Confidence.PRESENT_VERSION_UNKNOWN


def test_an_unassessed_host_is_not_cleared():
    hosts = estate(rhel("a", agent=False))
    assert resolve(view(record()), hosts, NO_COVERAGE)[0] is Confidence.PRESENT_VERSION_UNKNOWN


def test_rapid7s_report_still_makes_a_cleared_host_vulnerable():
    reports = ScannerReports({("a", CVE_ID): {"redhat_linux"}}, NOW)
    hosts = estate(rhel("a"), rhel("b"))
    state, ev = resolve(view(record()), hosts, NO_COVERAGE, reports=reports)
    assert state is Confidence.VULNERABLE and ev["decided_by"] == "rapid7"


def test_the_drawer_and_audits_see_the_same_hosts():
    """for_cve is what the host drawer, reconcile and the audits ask."""
    hosts = estate(rhel("a"), rhel("b"))
    assert hosts.for_cve(view(record())) == []
    assert len(hosts.for_cve(view(None))) == 2


def test_rapid7s_capitalised_package_names_still_count():
    """The inventory writes the kernel package as "Kernel", openssl "OpenSSL"."""
    rec = record(packages=["kernel"], states=[{"major": "9", "package": "kernel", "state": "Fixed"}])
    hosts = estate(rhel("a", extra=[("Kernel", "5.14.0-687.60.1.el9_8")]))
    assert resolve(view(rec), hosts, NO_COVERAGE)[0] is not Confidence.CONFIRMED_ABSENT


# ------------------------------------------------------------ collect


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        yield s


STUB = ("Red Hat published RHSA-2026:98982 (Important) covering 2 CVE(s) across 13 package "
        "build(s): Enterprise Linux. Arrived from the Red Hat Security Data API, not from a news feed.")


def test_storing_a_record_merges_estate_ranges_and_replaces_the_stub(session):
    from app.jobs.collect import _store_redhat_records

    session.add(Cve(cve_id=CVE_ID, vendor="Red Hat", product="Enterprise Linux",
                    description=STUB, affected_ranges=[]))
    session.flush()
    packages = released_packages(INDEX_JSON)
    assert _store_redhat_records(session, {CVE_ID: (record(), packages)}, {"modhttp2"}) == 1
    row = session.get(Cve, CVE_ID)
    assert row.redhat_record["packages"] == ["mod_http2"]
    assert {r["platform"] for r in row.affected_ranges} == {"el9", "el10"}
    assert all(r["product"] == "Mod_http2" or "http2" in r["product"].lower() for r in row.affected_ranges)
    assert row.description.startswith("A flaw was found in the mod_http2 module")
    # A package nobody runs keeps no range, as for an RHSA.
    session.get(Cve, CVE_ID).affected_ranges = []
    _store_redhat_records(session, {CVE_ID: (record(), packages)}, {"kernel"})
    assert session.get(Cve, CVE_ID).affected_ranges == []


def test_an_rhsa_the_record_does_not_list_sends_it_back_to_red_hat(session):
    from app.jobs.collect import _upsert_cve_from_extra

    session.add(Cve(cve_id=CVE_ID, vendor="Red Hat", product="Enterprise Linux",
                    redhat_record=record()))
    session.flush()
    raw = RawItem(external_id="RHSA-2026:99999", title="t", url="https://access.redhat.com/errata/x",
                  summary=STUB, published_at=NOW,
                  extra={"origin": "redhat", "cves": [CVE_ID], "product": "Enterprise Linux",
                         "advisory_id": "RHSA-2026:99999", "fixed_by_product": {}})
    _upsert_cve_from_extra(session, raw, "vendor_advisory")
    assert session.get(Cve, CVE_ID).redhat_record["stale"] is True
    # One it already lists does not.
    session.get(Cve, CVE_ID).redhat_record = record()
    raw.extra["advisory_id"] = "RHSA-2026:98982"
    _upsert_cve_from_extra(session, raw, "vendor_advisory")
    assert not session.get(Cve, CVE_ID).redhat_record.get("stale")


def test_the_queue_puts_the_os_entry_rows_first_then_rechecks_by_age(session):
    from app.jobs.collect import _rhel_cves_to_record

    old = (NOW - timedelta(days=40)).isoformat()
    session.add_all([
        Cve(cve_id="CVE-1", vendor="artifex", product="ghostscript"),
        Cve(cve_id="CVE-2", vendor="Red Hat", product="Enterprise Linux"),
        Cve(cve_id="CVE-3", vendor="Red Hat", product="Enterprise Linux",
            redhat_record={**record(), "checked": old}),
        Cve(cve_id="CVE-4", vendor="Red Hat", product="Enterprise Linux", redhat_record=record()),
        Cve(cve_id="CVE-5", vendor="Red Hat", product="Enterprise Linux", published_at=NOW),
        Cve(cve_id="CVE-6", vendor="Red Hat", product="Enterprise Linux",
            redhat_record=record(stale=True)),
    ])
    session.add_all([
        Finding(cve_id="CVE-1", plane="product", confidence="present_version_unknown",
                asset_count=28, evidence={"os_entry_only": "Red Hat Enterprise Linux 9.8"}),
        Finding(cve_id="CVE-2", plane="product", confidence="vulnerable", asset_count=3, evidence={}),
        Finding(cve_id="CVE-3", plane="product", confidence="confirmed_absent", asset_count=0, evidence={}),
        Finding(cve_id="CVE-4", plane="product", confidence="confirmed_absent", asset_count=0, evidence={}),
        Finding(cve_id="CVE-6", plane="product", confidence="confirmed_absent", asset_count=0, evidence={}),
    ])
    session.flush()
    assert _rhel_cves_to_record(session, now=NOW) == ["CVE-1", "CVE-2", "CVE-5", "CVE-6", "CVE-3"]


# ------------------------------------------------------------ the collectors


class FakeClient:
    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def get(self, url, params=None):
        import httpx

        self.asked.append((url, (params or {}).get("cve")))
        key = (params or {}).get("cve") and "index" or url.rsplit("/", 1)[-1]
        status, body = self.answers.get(key, (404, None))
        return httpx.Response(status, json=body, request=httpx.Request("GET", url))


def test_the_lookup_reads_a_record_and_its_advisories_and_a_404_as_none():
    client = FakeClient({f"{CVE_ID}.json": (200, RECORD_JSON), "index": (200, INDEX_JSON)})
    c = RedHatCveRecords(cve_ids=[CVE_ID, "CVE-2000-0001"], client=client)
    assert c.fetch() == []
    rec, packages = c.records[CVE_ID]
    assert rec["packages"] == ["mod_http2"] and packages
    assert c.records["CVE-2000-0001"][0]["found"] is False
    # A record with no RHEL fix needs no index call.
    client = FakeClient({f"{CVE_ID}.json": (200, {"package_state": RECORD_JSON["package_state"]})})
    RedHatCveRecords(cve_ids=[CVE_ID], client=client).fetch()
    assert [a for a in client.asked if a[1]] == []


def test_the_lookup_reads_its_queue_when_it_runs():
    client = FakeClient({})
    c = RedHatCveRecords(pick=lambda: ["CVE-2000-0001"], client=client)
    c.fetch()
    assert list(c.records) == ["CVE-2000-0001"]


def test_an_rhsa_outside_notable_names_its_package_not_the_platform():
    items_extra = RedHatCollector._named({"Enterprise Linux"}, INDEX_JSON[2]["released_packages"])
    assert items_extra == "mod_http2"
    assert RedHatCollector._headline({"Enterprise Linux"}, INDEX_JSON[2]["released_packages"]) \
        == "mod_http2 security update"


# ------------------------------------------------------------ OpenShift builds


def test_an_openshift_build_is_not_a_rhel_platform():
    """conmon-2.1.12-7.rhaos4.18.el9 ends in .el9 but is OpenShift's: a RHEL
    host's conmon 2.1.12-1.el9 read "below the fix" on 13 hosts (CVE-2024-9341)."""
    from app.collectors import rpm

    assert rpm.platform_of("7.rhaos4.18.el9") is None
    assert rpm.platform_of("427.42.1.el9_4") == "el9"
    assert RedHatCollector._ranges(["conmon-2:2.1.12-7.rhaos4.18.el9.x86_64"]) == []


def test_only_the_rhel_advisories_builds_become_ranges():
    rec = record()
    assert rec["rhel_advisories"] == ["RHSA-2026:98978", "RHSA-2026:98981", "RHSA-2026:98982"]
    openshift = {"RHSA": "RHSA-2026:11111", "released_packages": ["mod_http2-0:2.0.26-9.el9.x86_64"]}
    nvrs = released_packages(INDEX_JSON + [openshift], set(rec["rhel_advisories"]))
    assert nvrs and "mod_http2-0:2.0.26-9.el9.x86_64" not in nvrs
    assert "mod_http2-0:2.0.26-9.el9.x86_64" in released_packages(INDEX_JSON + [openshift])


def test_stored_openshift_ranges_are_dropped(session):
    from app.jobs.collect import drop_layered_product_ranges

    rhel_range = {"product": "conmon", "platform": "el9", "end_excluding": "2:2.1.12-2.el9"}
    layered = {"product": "conmon", "platform": "el9", "end_excluding": "2:2.1.12-7.rhaos4.18.el9"}
    session.add_all([Cve(cve_id="CVE-2024-9341", affected_ranges=[rhel_range, layered]),
                     Cve(cve_id="CVE-2", affected_ranges=[rhel_range])])
    session.flush()
    assert drop_layered_product_ranges(session) == 1
    assert session.get(Cve, "CVE-2024-9341").affected_ranges == [rhel_range]
    assert drop_layered_product_ranges(session) == 0
