"""Check advisory filtering for MSRC and VulnCheck."""
from __future__ import annotations

from datetime import date, datetime

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.collectors.msrc import (MsrcCollector, _affected_products, _cvss,
                                 _exploitability, _fixed_builds,
                                 _product_names, _severity)
from app.collectors.nvd import EstateIndex
from app.collectors.vulncheck import VulnCheckKevCollector
from app.db import Base
from app.jobs.collect import _store_kev
from app.models import KevEntry

# The shapes below are trimmed from real API responses.
TREE = {
    "FullProductName": [{"ProductID": "1", "Value": "Windows Server 2019"}],
    "Branch": [{
        "FullProductName": [
            {"ProductID": "2", "Value": "Windows Server 2025"},
            {"ProductID": "3", "Value": "Windows 11 Version 25H2 for x64-based Systems"},
        ],
        "Branch": [{"FullProductName": [
            {"ProductID": "4", "Value": "Mariner"}]}],
    }],
}


def vuln(cve="CVE-2026-1", exploited="No", disclosed="No", products=("1",),
         severity="Important", scores=(7.8,), builds=(("1", "10.0.17763.9245"),)):
    remediations = [
        {"Type": 2, "FixedBuild": build, "ProductID": [pid]} for pid, build in builds
    ]
    return {
        "CVE": cve,
        "Title": {"Value": "Windows Update Stack Elevation of Privilege Vulnerability"},
        "Threats": [
            {"Type": 0, "Description": {"Value": "Elevation of Privilege"}},
            {"Type": 1, "Description": {"Value":
                f"Publicly Disclosed:{disclosed};Exploited:{exploited};"
                "Latest Software Release:Exploitation Less Likely"}},
            {"Type": 3, "Description": {"Value": severity}},
        ],
        "ProductStatuses": [{"Type": 3, "ProductID": list(products)}],
        "CVSSScoreSets": [{"BaseScore": s} for s in scores],
        "Remediations": remediations,
    }


# ------------------------------------------------------ the exploitation flag

def test_exploited_yes_is_read_as_exploited():
    assert _exploitability(vuln(exploited="Yes"))["exploited"] is True


def test_exploited_no_is_not():
    """Parsed by FIELD, not by substring. "Exploited:No" contains the word
    "Exploited", and reading it loosely would raise all 1,187 CVEs in a Patch
    Tuesday document as actively exploited."""
    assert _exploitability(vuln(exploited="No"))["exploited"] is False


def test_publicly_disclosed_is_a_separate_claim():
    flags = _exploitability(vuln(exploited="No", disclosed="Yes"))
    assert flags["publicly_disclosed"] is True and flags["exploited"] is False


def test_a_vuln_with_no_index_asserts_nothing():
    bare = {"CVE": "CVE-2026-2", "Threats": []}
    flags = _exploitability(bare)
    assert flags == {"exploited": False, "publicly_disclosed": False, "label": None}


def test_the_summary_says_it_in_the_words_the_gates_look_for():
    """The exploitation gates key on phrases like "actively exploited". A feed
    asserting exploitation in its own vocabulary would be raised by nothing."""
    estate = EstateIndex.from_pairs([("Microsoft", "Windows Server 2019")])
    items = MsrcCollector(estate=estate)._from_document(
        {"ProductTree": TREE, "Vulnerability": [vuln(exploited="Yes")]}, "2026-Sep")
    assert "actively exploited" in items[0].summary.lower()


# ------------------------------------------------------------- what is kept

def test_a_cve_touching_the_estate_is_kept():
    estate = EstateIndex.from_pairs([("Microsoft", "Windows Server 2019")])
    c = MsrcCollector(estate=estate)
    items = c._from_document({"ProductTree": TREE, "Vulnerability": [vuln()]}, "d")
    assert len(items) == 1
    assert c.stats["estate_match"] == 1


def test_a_cve_touching_nothing_we_run_is_dropped():
    """A Patch Tuesday document carries ~1,187 CVEs including third-party ones
    Microsoft ships - libpcap on Mariner, Tcpdump. Emitting all of it buries
    the board."""
    estate = EstateIndex.from_pairs([("Microsoft", "Windows Server 2019")])
    c = MsrcCollector(estate=estate)
    items = c._from_document(
        {"ProductTree": TREE, "Vulnerability": [vuln(products=("4",))]}, "d")
    assert items == [] and c.stats["skipped"] == 1


def test_an_exploited_cve_is_kept_even_when_we_run_nothing_it_affects():
    """Exploited right now is worth knowing about even when it lands on
    nothing here."""
    c = MsrcCollector(estate=EstateIndex())
    items = c._from_document(
        {"ProductTree": TREE, "Vulnerability": [vuln(products=("4",), exploited="Yes")]},
        "d")
    assert len(items) == 1 and items[0].extra["exploited"] is True


def test_a_cve_is_emitted_once_however_many_times_it_appears():
    c = MsrcCollector(estate=EstateIndex.from_pairs([("Microsoft", "Windows Server 2019")]))
    doc = {"ProductTree": TREE, "Vulnerability": [vuln(), vuln()]}
    assert len(c._from_document(doc, "d")) == 1


# ------------------------------------------------- fixed builds, per product

def test_fixed_builds_are_bucketed_by_product():
    """One CVE ships a different build per Windows release. Pooling them would
    compare a Server 2019 host against a Windows 11 fix - the same trap
    NvdCollector._affected documents, in a different feed."""
    v = vuln(products=("1", "3"),
             builds=(("1", "10.0.17763.9245"), ("3", "10.0.26200.9445")))
    buckets = _fixed_builds(v, _product_names(TREE))
    assert buckets["Windows Server 2019"] == ["10.0.17763.9245"]
    assert buckets["Windows 11 Version 25H2 for x64-based Systems"] == ["10.0.26200.9445"]


def test_only_the_matched_products_builds_are_carried():
    estate = EstateIndex.from_pairs([("Microsoft", "Windows Server 2019")])
    v = vuln(products=("1", "3"),
             builds=(("1", "10.0.17763.9245"), ("3", "10.0.26200.9445")))
    item = MsrcCollector(estate=estate)._from_document(
        {"ProductTree": TREE, "Vulnerability": [v]}, "d")[0]
    assert item.extra["product"] == "Windows Server 2019"
    assert item.extra["fixed_versions"] == ["10.0.17763.9245"]


def test_a_cve_with_no_published_build_carries_none():
    """Absent is honest. A wrong one is not."""
    estate = EstateIndex.from_pairs([("Microsoft", "Windows Server 2019")])
    item = MsrcCollector(estate=estate)._from_document(
        {"ProductTree": TREE, "Vulnerability": [vuln(builds=())]}, "d")[0]
    assert item.extra["fixed_versions"] == []


# --------------------------------------------------------------- other fields

def test_the_worst_cvss_is_the_one_reported():
    """A CVE scores differently per product; the worst case is what an analyst
    should be shown first."""
    assert _cvss(vuln(scores=(4.3, 8.8, 7.1))) == 8.8


def test_severity_comes_from_the_severity_threat_not_the_impact_one():
    assert _severity(vuln(severity="Critical")) == "Critical"


def test_only_known_affected_products_are_read():
    """ProductStatuses carries a Type; 3 is "Known Affected". Reading any other
    status as exposure would invent affected products."""
    v = vuln()
    v["ProductStatuses"] = [{"Type": 1, "ProductID": ["1"]}]
    assert _affected_products(v, _product_names(TREE)) == []


def test_the_product_tree_is_flattened_through_every_branch():
    names = _product_names(TREE)
    assert names["4"] == "Mariner", "a deeply nested product was missed"
    assert len(names) == 4


# ============================================================ VulnCheck KEV

def test_it_disables_itself_without_a_key():
    """A feed nobody configured is not a feed that broke. Showing it red every
    run is how a real failure gets ignored."""
    c = VulnCheckKevCollector(api_key="")
    assert c.enabled is False
    assert c.fetch() == [] and c.entries == []


def test_a_key_enables_it():
    assert VulnCheckKevCollector(api_key="tok").enabled is True


def test_the_key_can_come_from_the_credential_store(monkeypatch):
    """Preferred over .env: held like the OpenAI key (vm/set_vulncheck_key.py)."""
    from app.collectors import vulncheck

    monkeypatch.setattr(vulncheck.settings, "vulncheck_api_key", "")
    monkeypatch.setattr(vulncheck, "_stored_key", lambda: "from-keyring")
    assert VulnCheckKevCollector().api_key == "from-keyring"

    monkeypatch.setattr(vulncheck.settings, "vulncheck_api_key", "from-env")
    assert VulnCheckKevCollector().api_key == "from-env", ".env still wins when set"

    # An explicit "" means none: tests rely on it never reaching a real token.
    assert VulnCheckKevCollector(api_key="").enabled is False


def test_an_unreadable_credential_store_means_disabled_not_broken(monkeypatch):
    from app.collectors import vulncheck

    import builtins
    real_import = builtins.__import__

    def no_store(name, *a, **k):
        if name == "secrets_store":
            raise ImportError("no keyring backend")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_store)
    assert vulncheck._stored_key() == ""


def test_one_row_naming_several_cves_becomes_several_entries():
    """VulnCheck groups by advisory; CISA is one row per CVE. Both have to land
    in the same shape or the KEV table holds two grammars."""
    c = VulnCheckKevCollector(api_key="tok")
    rows = c._entries({"cve": ["CVE-1", "CVE-2"], "vendorProject": "Acme",
                       "product": "Thing", "date_added": "2026-09-01"})
    assert [r["cve_id"] for r in rows] == ["CVE-1", "CVE-2"]
    assert all(r["date_added"] == date(2026, 9, 1) for r in rows)


def test_a_row_with_no_cve_yields_nothing():
    assert VulnCheckKevCollector(api_key="tok")._entries({"cve": []}) == []


def test_the_item_says_which_catalogue_raised_it():
    c = VulnCheckKevCollector(api_key="tok")
    entry = c._entries({"cve": ["CVE-9"], "vendorProject": "Acme",
                        "product": "Thing", "date_added": "2026-09-01"})[0]
    item = c._item(entry, {})
    assert item.extra["kev_source"] == "vulncheck"
    assert "Not necessarily on the CISA KEV catalogue" in item.summary


def test_its_external_id_cannot_collide_with_the_cisa_item():
    """Both catalogues carry the same CVE ids. Items are keyed on
    (source, external_id), but a bare CVE id in both would still be confusing
    to read in the table."""
    c = VulnCheckKevCollector(api_key="tok")
    entry = c._entries({"cve": ["CVE-9"], "date_added": "2026-09-01"})[0]
    assert c._item(entry, {}).external_id.startswith("vulncheck:")


# ------------------------------------------------- the two catalogues coexist

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'k.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def entry(cve="CVE-1", vendor="Acme", product="Thing"):
    return {"cve_id": cve, "vendor": vendor, "product": product, "name": "n",
            "date_added": date(2026, 9, 1), "due_date": None,
            "known_ransomware": False}


def stored(s, cve="CVE-1"):
    return s.execute(select(KevEntry).where(KevEntry.cve_id == cve)).scalar_one()


def test_cisa_entries_record_their_source(session):
    _store_kev(session, [entry()], source="cisa")
    session.flush()
    assert stored(session).source == "cisa"


def test_vulncheck_entries_record_theirs(session):
    _store_kev(session, [entry()], source="vulncheck")
    session.flush()
    assert stored(session).source == "vulncheck"


def test_vulncheck_never_overwrites_a_cisa_entry(session):
    """The regression this guards: an analyst defending a ticket would be left
    holding a third-party report where a government confirmation had been."""
    _store_kev(session, [entry(vendor="Real")], source="cisa")
    session.flush()
    _store_kev(session, [entry(vendor="Overwritten")], source="vulncheck")
    session.flush()
    row = stored(session)
    assert row.source == "cisa" and row.vendor == "Real"


def test_cisa_may_upgrade_a_vulncheck_entry(session):
    """The other direction is a confirmation arriving, and must land."""
    _store_kev(session, [entry(vendor="Reported")], source="vulncheck")
    session.flush()
    _store_kev(session, [entry(vendor="Confirmed")], source="cisa")
    session.flush()
    row = stored(session)
    assert row.source == "cisa" and row.vendor == "Confirmed"


def test_both_catalogues_still_make_on_kev_true(session):
    """Widening KEV is the point of adding the second source."""
    _store_kev(session, [entry("CVE-A")], source="cisa")
    _store_kev(session, [entry("CVE-B")], source="vulncheck")
    session.flush()
    ids = set(session.execute(select(KevEntry.cve_id)).scalars())
    assert ids == {"CVE-A", "CVE-B"}


# ============================================================ CISA vs VulnCheck, said apart
#
# Switching VulnCheck on put ~3,700 CVEs CISA does not list into
# the KEV set. Gating on them is the point; LABELLING them "CISA KEV" was not -
# Text4Shell on 199 hosts read as CISA-confirmed. These pin the difference.

from app.core.lanes import GateContext, apply_gate  # noqa: E402


def _ctx(cve, **kw):
    return GateContext(title="t", summary="", cve_id=cve,
                       kev_ids={"CVE-CISA", "CVE-VC"}, cisa_kev_ids={"CVE-CISA"}, **kw)


def test_a_vulncheck_only_cve_is_never_called_cisa():
    r = apply_gate("kev_epss", _ctx("CVE-VC"))
    assert r.disposition.value == "actioned", "still counts as exploited"
    assert "VulnCheck" in r.reason and "not on CISA" in r.reason
    assert "CISA KEV catalogue - known" not in r.reason

    r = apply_gate("vendor_advisory", _ctx("CVE-VC", asset_match_count=3))
    assert "VulnCheck KEV" in r.reason

    r = apply_gate("vendor_advisory", _ctx("CVE-VC"))
    assert "VulnCheck lists the CVE" in r.reason


def test_a_cisa_cve_still_says_cisa():
    assert "CISA KEV catalogue" in apply_gate("kev_epss", _ctx("CVE-CISA")).reason
    assert "on CISA KEV" in apply_gate("vendor_advisory", _ctx("CVE-CISA", asset_match_count=3)).reason


def test_an_older_caller_without_the_split_keeps_its_meaning():
    ctx = GateContext(title="t", summary="", cve_id="CVE-X", kev_ids={"CVE-X"})
    assert ctx.on_cisa_kev and ctx.kev_label == "CISA KEV"


def test_the_ai_facts_say_which_catalogue():
    from app.core import brief_facts as bf

    f = {"cves": ["CVE-VC"], "exploit": False, "severity": "Critical", "title": "x",
         "cvss": 9.8, "oldest": 10, "hosts": {"h"}, "vid": "v"}
    kev = {"CVE-VC": "vulncheck", "CVE-CISA": "cisa"}
    assert bf._kev_rank(kev, ["CVE-VC"]) == 1
    assert bf._kev_rank(kev, ["CVE-VC", "CVE-CISA"]) == 2
    assert bf._kev_rank({"CVE-VC"}, ["CVE-VC"]) == 2, "a plain set still means CISA"
    (item,) = bf._finding_items([(f, 1, False, 1)])
    assert item["why"][0] == "on VulnCheck's exploited list (not on CISA KEV)"
