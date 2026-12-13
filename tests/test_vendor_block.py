"""Vendor advisories for kit we run, where people look.

Cisco advisories often go under the radar: Nexus / NX-OS / APIC advisories
filed on Intake are seen by nobody, and Cisco's RSS has
no severity, so even a 9.8 could only ever be FILED. Pinned:

  - Cisco's CSAF file supplies every CVE and its CVSS; the highest decides;
    a missing file leaves the item as the RSS described it;
  - the Intel page has a block for the vendors' own feeds; Microsoft and the
    distros stay out;
  - EXPLOITATION FIRST: flagged only when one of an
    advisory's CVEs is on CISA or VulnCheck KEV -- any of a bundle's CVEs,
    not just the one the item is keyed by -- exploited first, then newest; the
    vendor's own rating is shown as theirs, never ranked on;
  - Chrome's "Stable Channel Update for Desktop" says what it is;
  - "Acme only" never hides them -- the gate kept them because we run it.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.base import RawItem
from app.collectors.psirt_rss import FEEDS, VENDOR_PSIRT_SOURCES, RssCollector
from app.db import Base
from app.models import Cve, Disposition, Item, ItemDisposition, KevEntry, Source
from app.routes.intel import intel

NOW = datetime.now(timezone.utc).replace(tzinfo=None)

CSAF = {"vulnerabilities": [
    {"cve": "CVE-2026-76453", "scores": [{"cvss_v3": {"baseScore": 8.8, "baseSeverity": "HIGH"}}]},
    {"cve": "CVE-2026-76455", "scores": [{"cvss_v3": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
    {"cve": "CVE-2026-76456", "scores": [{"cvss_v3": {"baseScore": 8.6, "baseSeverity": "HIGH"}}]},
]}


def cisco():
    return RssCollector(**next(f for f in FEEDS if f["name"] == "Cisco Security Advisories"))


def advisory(url="https://sec.cloudapps.cisco.com/security/center/content/"
                 "CiscoSecurityAdvisory/cisco-sa-hardening-nxosw1-cWzSbtR"):
    return RawItem(external_id="x", title="Cisco NX-OS Software Security Hardening Release",
                   url=url, extra={"vendor": "Cisco", "product": "NX-OS"})


# ------------------------------------------------------------ Cisco severity

def test_the_highest_cvss_in_the_csaf_decides_and_its_cve_becomes_the_items(monkeypatch):
    c, it = cisco(), advisory()
    seen = []
    monkeypatch.setattr(c, "get", lambda url, **k: (seen.append(url), CSAF)[1])
    c._add_cisco_csaf(it)
    assert seen[0].endswith("/cisco-sa-hardening-nxosw1-cWzSbtR/csaf/cisco-sa-hardening-nxosw1-cWzSbtR.json")
    assert it.cve_id == "CVE-2026-76455"
    assert it.extra["cvss_score"] == 9.8 and it.extra["severity"] == "critical"
    assert it.extra["cves"] == ["CVE-2026-76455", "CVE-2026-76453", "CVE-2026-76456"]
    assert it.extra["cve_scores"]["CVE-2026-76453"] == 8.8


def test_a_csaf_that_will_not_load_leaves_the_item_as_the_rss_said(monkeypatch):
    c, it = cisco(), advisory()

    def boom(*a, **k):
        raise OSError("timeout")
    monkeypatch.setattr(c, "get", boom)
    c._add_cisco_csaf(it)
    assert it.cve_id is None and "severity" not in it.extra


def test_only_cisco_asks_for_csaf():
    assert cisco().cisco_csaf is True
    assert not any(RssCollector(**f).cisco_csaf for f in FEEDS if f["name"] != "Cisco Security Advisories")


def test_the_block_reads_the_vendors_own_feeds_only():
    assert "Cisco Security Advisories" in VENDOR_PSIRT_SOURCES
    assert "Oracle security alerts" in VENDOR_PSIRT_SOURCES
    for loud in ("Microsoft MSRC", "NVD CVE API", "Red Hat Security Data", "Ubuntu Security Notices"):
        assert loud not in VENDOR_PSIRT_SOURCES


# ------------------------------------------------------------ the Intel block

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'v.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for i, name in ((1, "Cisco Security Advisories"), (2, "Microsoft MSRC"),
                        (3, "Palo Alto Networks security advisories"), (4, "Chrome Releases")):
            s.add(Source(id=i, name=name, lane="vendor_advisory", kind="rss",
                         url=f"https://src/{i}", auth_kind="none", enabled=True))
        # A Cisco bundle keyed by its 9.8, with a SECOND CVE on VulnCheck KEV
        # that is linked to it only through advisory_url.
        s.add(Cve(cve_id="CVE-2026-76455", cvss_score=9.8, advisory_url="https://u/2"))
        s.add(Cve(cve_id="CVE-2026-76453", cvss_score=8.8, advisory_url="https://u/2"))
        s.add(Cve(cve_id="CVE-2026-20173", cvss_score=5.8, advisory_url="https://u/1"))
        s.add(KevEntry(cve_id="CVE-2026-76453", source="vulncheck"))
        s.flush()
        rows = [
            (1, 1, "Cisco NX-OS Control Plane DoS", "", "CVE-2026-20173", Disposition.FILED,
             "Names Cisco NX-OS (Nexus 3000 and 9000), which Acme has declared it runs", 0),
            (2, 1, "Cisco NX-OS Hardening Release", "", "CVE-2026-76455", Disposition.ACTIONED,
             "Names Cisco NX-OS (Nexus 3000 and 9000), which Acme has declared it runs", 3),
            (3, 2, "Windows Kernel EoP", "", None, Disposition.FILED, "Matches 900 host(s)", 1),
            (4, 3, "CVE-2026-0250 GlobalProtect App: Overflow (Severity: HIGH)", "", None,
             Disposition.FILED, "Matches 36 host(s) but is not severe enough", 1),
            (5, 4, "Stable Channel Update for Desktop",
             "The Stable channel has been updated to 155.0.8059.39/.40 for Windows. "
             "[$N][1] Critical CVE-2026-106382: Use after free. [$N][2] High CVE-2026-106383",
             None, Disposition.FILED, "Matches 1976 host(s) but is not severe enough", 2),
        ]
        for i, src, title, summary, cve, disp, reason, days in rows:
            s.add(Item(id=i, source_id=src, external_id=f"e{i}", title=title, summary=summary,
                       url=f"https://u/{i}", published_at=NOW - timedelta(days=days),
                       collected_at=NOW, content_hash=f"h{i}", cve_id=cve))
            s.add(ItemDisposition(item_id=i, lane="vendor_advisory", disposition=disp.value,
                                  reason=reason, score=0.5, decided_at=NOW))
        s.flush()
        yield s


def block(session, **kw):
    return intel(session, since="7d", org=kw.get("org"), limit=None)


def test_exploited_first_then_newest_never_by_rating(session):
    titles = [r["title"] for r in block(session)["vendor"]]
    assert titles == [
        "Cisco NX-OS Hardening Release",                      # exploited, though oldest
        "Cisco NX-OS Control Plane DoS",                      # newest
        "CVE-2026-0250 GlobalProtect App: Overflow (Severity: HIGH)",
        "Google Chrome 155.0.8059.39: 2 security fixes"]


def test_any_cve_of_a_bundle_on_kev_flags_it(session):
    top = block(session)["vendor"][0]
    assert top["exploited"] == [{"cve": "CVE-2026-76453", "list": "VulnCheck KEV"}]
    assert top["cve_count"] == 2
    d = block(session)
    assert d["counts"]["vendor"] == 4 and d["counts"]["vendor_exploited"] == 1


def test_the_vendors_own_rating_is_credited_to_the_vendor(session):
    rows = {r["vendor_title"]: r for r in block(session)["vendor"]}
    assert rows["Cisco NX-OS Hardening Release"]["vendor_rating"] == "Cisco rates: Critical (CVSS 9.8)"
    assert rows["CVE-2026-0250 GlobalProtect App: Overflow (Severity: HIGH)"]["vendor_rating"] == \
        "Palo Alto rates: High"
    assert rows["Stable Channel Update for Desktop"]["vendor_rating"] == \
        "Google rates its worst fix: Critical"


def test_chrome_releases_say_what_they_are(session):
    chrome = next(r for r in block(session)["vendor"] if r["vendor_title"] == "Stable Channel Update for Desktop")
    assert chrome["title"] == "Google Chrome 155.0.8059.39: 2 security fixes"
    assert chrome["why"] == ["1,976 of our hosts"]


def test_exposure_is_the_evidence_chip(session):
    rows = {r["vendor_title"]: r for r in block(session)["vendor"]}
    assert rows["Cisco NX-OS Control Plane DoS"]["why"] == ["declared kit: Cisco NX-OS"]
    assert rows["CVE-2026-0250 GlobalProtect App: Overflow (Severity: HIGH)"]["why"] == ["36 of our hosts"]


def test_microsoft_and_the_distros_stay_off_the_block(session):
    assert "Windows Kernel EoP" not in [r["title"] for r in block(session)["vendor"]]


def test_org_only_never_hides_them(session):
    assert len(block(session, org="only")["vendor"]) == 4


def test_every_cve_of_a_cisco_bundle_is_linked_to_the_advisory():
    """Collected bundles keep all their CVEs (collect._upsert_cve_from_extra),
    so a KEV entry on any of them reaches the block."""
    from sqlalchemy import select

    from app.jobs.collect import _upsert_cve_from_extra

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        raw = RawItem(external_id="x", title="Cisco NX-OS Hardening", url="https://cisco/adv",
                      cve_id="CVE-2026-76455",
                      extra={"vendor": "Cisco", "product": "NX-OS", "origin": "Cisco Security Advisories",
                             "cvss_score": 9.8, "cves": ["CVE-2026-76455", "CVE-2026-76453"],
                             "cve_scores": {"CVE-2026-76455": 9.8, "CVE-2026-76453": 8.8}})
        _upsert_cve_from_extra(s, raw, "vendor_advisory")
        got = dict(s.execute(select(Cve.cve_id, Cve.advisory_url)).all())
        assert got == {"CVE-2026-76455": "https://cisco/adv", "CVE-2026-76453": "https://cisco/adv"}
        assert s.get(Cve, "CVE-2026-76453").cvss_score == 8.8


def test_the_page_has_the_block_and_no_severity_colouring():
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "app" / "templates" / "intel.html").read_text("utf-8")
    assert 'id="vendor"' in html and "Vendor advisories for kit we run" in html
    assert "d.vendor.map(vendorRow)" in html and "not known exploited" in html
    # kit we run carries the same red org tag as the other blocks
    assert re.search(r"row\.org \? '<span class=\"chip c-bad\">[^<]+</span>", html)
    assert "SEV_CHIP" not in html


def test_the_rating_is_the_worst_of_every_linked_cve_not_just_the_keyed_one(session):
    """Items collected before the CSAF lookup were keyed by no CVE, or by the
    first one their text named: a 9.8 bundle read "High 8.8"."""
    item = session.get(Item, 1)
    item.cve_id = None                      # as collected before the lookup
    session.add(Cve(cve_id="CVE-2026-99999", cvss_score=9.1, advisory_url="https://u/1"))
    session.flush()
    row = next(r for r in block(session)["vendor"] if r["vendor_title"] == "Cisco NX-OS Control Plane DoS")
    assert row["vendor_rating"] == "Cisco rates: Critical (CVSS 9.1)"
