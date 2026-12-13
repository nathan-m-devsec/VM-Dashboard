"""Chrome 157 (CVE-2026-121030), three causes:

1. Text: "706 of 731 Google Chrome hosts" counted Edge and Brave hosts too.
2. Accuracy check: taking Edge's count off the host total took off the Chrome
   hosts that also run Edge, so the board read 266 against Rapid7's 690
   ("possible misses") when every one of the 690 was on it.
3. Stale records: an old console record of a laptop kept an old Chrome beside
   the current record's patched one, and the host read vulnerable.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

from app.core.confidence import (CHROMIUM_HOSTS, AssetIndex, AssetView, Confidence, CveView,
                                 _matched_product, _why_state, latest_records)
from app.jobs import accuracy_check as ac

NOW = datetime(2026, 11, 6, 9, 0)

# As the live record holds it: NVD's range ending at the fix.
CHROME = CveView(cve_id="CVE-2026-121030", vendor="google", product="chrome",
                 fixed_versions=["157.0.8103.38"], cvss_score=8.8,
                 affected_ranges=[{"vendor": "google", "product": "chrome",
                                   "end_excluding": "157.0.8103.38"}])


def row(name, product, version, vendor=None, scanned=NOW, plane="corporate"):
    vendor = vendor or {"Chrome": "Google", "Edge": "Microsoft", "Brave": "Brave Software Inc"}[product]
    return AssetView(hostname=name, site="UK", plane=plane, vendor=vendor, product=product,
                     version=version, last_scanned_at=scanned, agent_present=True,
                     credentialed_scan=True, os_release="Microsoft Windows 11 25H2")


# ------------------------------------------------------------ 1. the text

def test_chrome_and_edge_hosts_are_named_as_the_family():
    affected = [row("a", "Chrome", "156.0.8078.80"), row("a", "Edge", "156.0.3000.1"),
                row("b", "Edge", "155.0.2000.1")]
    matches = affected + [row("c", "Edge", "157.0.3100.1")]
    extra = _matched_product(affected, matches, CHROME)
    assert extra == {"affected_product": CHROMIUM_HOSTS, "affected_product_hosts": 3}
    text = _why_state(Confidence.VULNERABLE, CHROME,
                      {"version_resolved_below_fixed": 2, "product_family_matches": 3,
                       "fixed_versions": "157.0.8103.38", **extra})
    assert "2 of 3 Chromium-based browser hosts" in text
    assert "Google Chrome hosts" not in text
    assert "Edge and Brave by their Chromium release" in text


def test_chrome_alone_keeps_its_own_name():
    affected = [row("a", "Chrome", "156.0.8078.80")]
    assert _matched_product(affected, affected + [row("c", "Edge", "157.0.3100.1")], CHROME) == {}
    text = _why_state(Confidence.VULNERABLE, CHROME,
                      {"version_resolved_below_fixed": 1, "product_family_matches": 2,
                       "fixed_versions": "157.0.8103.38"})
    assert "Edge and Brave" not in text


# ------------------------------------------------------------ 2. the accuracy check

class _Reports:
    def __init__(self, by_host):
        self.by_host = by_host
        self.feeds = {"verdicts": (None, {}), "sweep": (None, {})}
        self.pairs = {}

    def products_by_host(self, view):
        return dict(self.by_host)

    def products_for(self, view):
        return {p for ps in self.by_host.values() for p in ps}

    def hosts_reporting(self, view):
        return set(self.by_host)

    def elsewhere(self, view):
        return {}


def _finding(count, line):
    return SimpleNamespace(confidence="vulnerable", asset_count=count, plane="corporate",
                           evidence={"affected_hosts_by_product": line})


def test_a_host_running_chrome_and_edge_stays_on_the_board_side():
    # Four hosts: three run both browsers, one runs Edge alone. All affected.
    assets = [row(h, "Chrome", "156.0.8078.80") for h in ("a", "b", "c")]
    assets += [row(h, "Edge", "155.0.2000.1") for h in ("a", "b", "c", "d")]
    rows = [_finding(4, "Microsoft Edge 4, Google Chrome 3")]
    reports = _Reports({h: {"google-chrome"} for h in ("a", "b", "c")})
    estate = {"a", "b", "c", "d"}
    # Counted from the line, Edge's 4 came off a total of 4.
    assert ac._comparison(CHROME, rows, reports, estate) == (0, 3, ["microsoft edge 4"])
    # Host by host, only "d" runs Edge alone.
    indexes = {"corporate": AssetIndex(assets)}
    assert ac._comparison(CHROME, rows, reports, estate, indexes) == (3, 3, ["microsoft edge 4"])


def test_a_plane_without_an_index_falls_back_to_the_line():
    rows = [_finding(318, "Microsoft Edge 184, Google Chrome 134")]
    reports = _Reports({f"h{i}": {"google-chrome"} for i in range(139)})
    estate = {f"h{i}" for i in range(400)}
    assert ac._comparison(CHROME, rows, reports, estate, {"product": AssetIndex([])})[0] == 134


# ------------------------------------------------------------ 3. stale records

def test_an_older_record_of_the_same_machine_gives_way():
    old = row("ACMEUK-LAP-DEMO-717 (10.0.230.116)", "Chrome", "150.0.7871.115",
              scanned=NOW - timedelta(days=16))
    new = row("ACMEUK-LAP-DEMO-717 (198.51.100.119)", "Chrome", "156.0.8078.81")
    kept = latest_records([old, new])
    assert kept == [new]
    assert [a.version for a in AssetIndex([old, new]).by_product("google", "chrome")] == \
        ["156.0.8078.81"]


def test_records_scanned_close_together_are_both_kept():
    # DEMO-CLOUD-WEB: six EC2 instances under one name, scanned within two days.
    a = row("DEMO-CLOUD-WEB (192.0.2.213)", "Chrome", "150.0.1.1", scanned=NOW - timedelta(days=2))
    b = row("DEMO-CLOUD-WEB (192.0.2.241)", "Chrome", "157.0.8103.38")
    assert latest_records([a, b]) == [a, b]


def test_a_product_the_newer_record_does_not_list_is_kept():
    old = row("ACME0790", "Edge", "150.0.1.1", scanned=NOW - timedelta(days=10))
    new = row("ACME0790", "Chrome", "157.0.8103.38")
    assert latest_records([old, new]) == [old, new]


def test_two_installs_on_one_record_are_both_kept():
    a = row("h1", "Chrome", "150.0.1.1")
    b = row("h1", "Chrome", "157.0.8103.38")
    unscanned = row("h1", "Chrome", "149.0.1.1", scanned=None)
    assert latest_records([a, b, unscanned]) == [a, b, unscanned]
