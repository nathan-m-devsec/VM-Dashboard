"""Two matching causes: Copilot read as Microsoft 365, and host names.

1. "microsoft 365" matched the Copilot app by prefix. 43 Office flaws filed
   under Office Online Server that also name Microsoft 365 compared Copilot
   installs (19.x) with Office Online Server's fix and called them patched,
   leaving out 17 hosts Rapid7 reports them on.
2. Hostnames were shortened at the first dot: four machines known by their
   address were one host, "203"; a name the inventory split by address,
   "ACMEUK-LAP-DEMO-258 (198.51.100.100)", never met the console sweeps' "ACMEUK-LAP-DEMO-258";
   and a laptop on two networks was two hosts, "(10" and "(192".
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 hosts, resolve)
from app.core.hostnames import short_host
from app.core.matching import products_match
from app.core.scanner_reports import ScannerReports

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def at(name, product="Microsoft 365 Copilot", version="19.2610.35011.0"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor="Microsoft", product=product,
                     version=version, last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                     os_release="Microsoft Windows 11 25H2")


# ------------------------------------------------------------ 1. Copilot

def test_microsoft_365_is_not_the_copilot_app():
    assert products_match("microsoft 365", "Microsoft 365 Copilot") is False
    assert products_match("Microsoft 365 Copilot", "microsoft 365") is False


@pytest.mark.parametrize("advisory_name, installed", [
    ("365 copilot", "Microsoft 365 Copilot"),
    ("365 copilot", "Copilot"),
    ("office 365", "Office 365"),
])
def test_copilots_own_advisories_still_reach_it(advisory_name, installed):
    assert products_match(advisory_name, installed) is True


def test_an_office_flaw_naming_microsoft_365_is_left_to_rapid7_on_copilot_hosts():
    """CVE-2026-100210: Excel, every Microsoft 365 for Mac, Office Online Server
    below 16.0.10417.20228. Rapid7 reports it on both hosts; one has a Copilot
    row, which used to decide it "patched"."""
    cve = CveView(cve_id="CVE-2026-100210", vendor="microsoft", product="office online server",
                  fixed_versions=["16.0.10417.20228"], cvss_score=8.8, affected_ranges=[
                      {"vendor": "microsoft", "product": "microsoft 365", "target_sw": "macos"},
                      {"vendor": "microsoft", "product": "office online server",
                       "end_excluding": "16.0.10417.20228"}])
    estate = AssetIndex([at("lap353"), at("pbot-05", "Microsoft Edge", "141.0")])
    reports = ScannerReports({(h, cve.cve_id): {"microsoft-office"} for h in ("lap353", "pbot-05")}, NOW)

    assert estate.for_cve(cve) == []
    state, ev = resolve(cve, estate, CoverageIndex([]), reports=reports)
    assert state is Confidence.VULNERABLE
    assert ev["decided_by"] == "rapid7" and ev["rapid7_reported_hosts"] == 2


# ------------------------------------------------------------ 2. host names

@pytest.mark.parametrize("name, short", [
    ("ACMEUK-LAP-DEMO-258", "acmeuk-lap-demo-258"),
    ("acmeuk-lap-demo-258.acme.test", "acmeuk-lap-demo-258"),
    ("ACMEUK-LAP-DEMO-258 (198.51.100.100)", "acmeuk-lap-demo-258"),
    ("DEMO-CLOUD-WEB.demo.invalid (192.0.2.213)", "demo-cloud-web"),
    ("203.0.113.68", "203.0.113.68"),
    (" 203.0.113.220 ", "203.0.113.220"),
    (None, ""),
])
def test_a_host_name_is_shortened_without_breaking_it(name, short):
    assert short_host(name) == short


def test_machines_known_by_their_address_are_not_one_host():
    assert hosts([at("203.0.113.68"), at("203.0.113.77"), at("203.0.113.209")]) == 3


def test_a_laptop_on_two_networks_is_one_host():
    assert hosts([at("ACMEUK-LAP-DEMO-596 (192.0.2.55)"), at("ACMEUK-LAP-DEMO-596 (198.51.100.12)")]) == 1


def test_a_sweep_report_reaches_a_host_the_inventory_split_by_address():
    cve = CveView(cve_id="CVE-2026-1", vendor="google", product="chrome", fixed_versions=["150.0"],
                  cvss_score=8.8, affected_ranges=[])
    reports = ScannerReports({("acmeuk-lap-demo-258", cve.cve_id): {"google-chrome"}}, NOW)
    assert reports.reported("ACMEUK-LAP-DEMO-258 (198.51.100.100)", cve)
    only_one = ScannerReports({("203.0.113.68", cve.cve_id): {"google-chrome"}}, NOW)
    assert only_one.reported("203.0.113.68", cve) and not only_one.reported("203.0.113.77", cve)


def test_every_join_on_the_board_uses_the_one_rule():
    from app.core import brief_facts, confidence, fix_groups, scanner_reports
    from app.routes import software, threats

    for helper in (confidence._short_host, scanner_reports._short, brief_facts._short,
                   threats._short_name, software._short):
        assert helper is short_host
    assert fix_groups.short("acmeuk-lap-demo-258 (10.0.0.1)") == "ACMEUK-LAP-DEMO-258"
    assert fix_groups.short("203.0.113.68") == "203.0.113.68"
