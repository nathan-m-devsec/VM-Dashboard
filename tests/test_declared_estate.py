"""Declared examples cover products that an agent inventory can miss.

  - whole-word matching ("x2apic" and "Apicurio" are not APIC);
  - the more specific product wins (a 9000 in ACI mode is ACI, not NX-OS);
  - Cisco's feed keeps those titles, and the gate files them as DECLARED --
    with no invented host count;
  - the AI's software search knows the kit exists.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.collectors.psirt_rss import FEEDS, RssCollector
from app.core import declared_estate
from app.core.lanes import GateContext, apply_gate
from app.jobs.collect import _declared_label

CISCO = RssCollector(**next(f for f in FEEDS if f["name"] == "Cisco Security Advisories"))


@pytest.mark.parametrize("title, product", [
    ("Cisco NX-OS Software NX-API Remote Code Execution Vulnerability", "NX-OS"),
    ("Cisco Nexus 3000 and 9000 Series Switches NGOAM Remote Code Execution Vulnerabilities", "NX-OS"),
    ("Cisco NX-OS Software Security Hardening Release: October 2026", "NX-OS"),
    ("Cisco Nexus 9000 Series Fabric Switches in ACI Mode Endpoint Group Contract Bypass", "ACI"),
    ("Cisco Application Policy Infrastructure Controller API Command Injection Vulnerability", "ACI"),
])
def test_cisco_keeps_the_declared_switches_under_the_right_product(title, product):
    assert CISCO._product_for(title) == product


@pytest.mark.parametrize("title", [
    "Cisco Nexus 7000 Series Switches Denial of Service",         # not kit Acme runs
    "Cisco Nexus Dashboard Software Security Hardening Release",
    "Cisco IOS XE Software Security Hardening Release",
])
def test_nexus_kit_org_does_not_run_is_still_skipped(title):
    assert CISCO._product_for(title) is None


@pytest.mark.parametrize("text", [
    "KVM: improper check in svm_set_x2apic_msr_interception()",
    "Red Hat Build Of Apicurio Registry: a flaw was found",
    "Sonatype Nexus Repository 3 script execution endpoint",
])
def test_matching_is_on_whole_words_only(text):
    assert declared_estate.match_text(text) is None


def test_an_advisory_naming_declared_kit_is_filed_with_no_invented_host_count():
    label = _declared_label(SimpleNamespace(extra={"vendor": "Cisco", "product": "NX-OS"}),
                            SimpleNamespace(title="x", summary=""))
    r = apply_gate("vendor_advisory", GateContext(title="x", summary="", declared=label))
    assert r.disposition.value == "filed"
    assert "declared it runs" in r.reason and "host" not in r.reason.split("(")[0]


def test_a_critical_one_is_actioned():
    r = apply_gate("vendor_advisory", GateContext(title="x", summary="", severity="critical",
                                                  declared="Cisco NX-OS (Nexus 3000)"))
    assert r.disposition.value == "actioned" and "severity critical" in r.reason


def test_without_a_declaration_it_is_still_dropped():
    r = apply_gate("vendor_advisory", GateContext(title="Cisco Nexus 7000 flaw", summary=""))
    assert r.disposition.value == "dropped"


def test_other_feeds_naming_the_kit_are_caught_too():
    """A GitHub advisory or a news item that names NX-OS, whatever product its
    collector attached."""
    label = _declared_label(SimpleNamespace(extra={"vendor": None, "product": None}),
                            SimpleNamespace(title="GHSA-x: As part of Cisco's ... the Cisco NX-OS Software",
                                            summary=""))
    assert label and label.startswith("Cisco NX-OS")


def test_the_file_is_reread_when_edited(tmp_path):
    f = tmp_path / "declared.json"
    f.write_text(json.dumps({"products": [{"vendor": "Fortinet", "product": "FortiGate",
                                           "match": ["fortigate"]}]}), encoding="utf-8")
    assert declared_estate.match_text("FortiGate SSL-VPN flaw", f)["product"] == "FortiGate"
    import os, time
    f.write_text(json.dumps({"products": []}), encoding="utf-8")
    os.utime(f, (time.time() + 5, time.time() + 5))
    assert declared_estate.match_text("FortiGate SSL-VPN flaw", f) is None


def test_a_broken_file_means_nothing_declared_not_a_crash(tmp_path):
    f = tmp_path / "declared.json"
    f.write_text("{not json", encoding="utf-8")
    assert declared_estate.entries(f) == ()


def test_the_ai_knows_the_kit_exists(monkeypatch):
    from app.core import ask_tools, brief_facts as bf
    from app.routes import software

    monkeypatch.setattr(bf, "_vm", lambda: (None, None))
    monkeypatch.setattr(software, "_aggregate", lambda session, include_os: ({}, 0))
    box = ask_tools.Toolbox(session=None, pack=bf.Pack(False))
    box.run("search_software", {"text": "nexus"})
    found = box.pack.sections["declared_estate"]["items"]
    assert {i["product"] for i in found} == {"NX-OS", "ACI"}
    assert "No host counts" in box.pack.sections["declared_estate"]["about"]
