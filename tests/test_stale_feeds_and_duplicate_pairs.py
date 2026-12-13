"""Two figures the pre-go-live data audit found wrong.

  1. Freshness called the advisory feeds stale because a feed that runs only
     when it has work had not run for two days.
  2. Sweeps counted 695,420 host pairs on Patch Tuesday where Solutions and
     the Overview counted 636,296: 58,902 rows were a host listed again under
     the same finding.
"""
from __future__ import annotations

from datetime import datetime, timedelta

import app.main  # noqa: F401  (puts vm/ on sys.path)
from app.routes import health


def test_feeds_that_run_on_demand_are_known():
    names = health.on_demand_sources()
    assert "NVD history for newly matched products" in names
    assert "NVD records for KEV CVEs" in names
    assert "NVD records for Rapid7-reported CVEs" in names
    assert "NVD" not in names


class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def scalars(self):
        return self.rows


class _Session:
    def __init__(self, rows):
        self.rows = rows

    def execute(self, _q):
        return _Rows(self.rows)


def _source(name, days, status="ok"):
    from types import SimpleNamespace

    return SimpleNamespace(name=name, lane="a", kind="api", url="", auth_kind=None, enabled=True,
                           last_run_at=datetime.utcnow() - timedelta(days=days),
                           last_status=status, last_error=None, last_item_count=1)


def test_an_unrun_on_demand_feed_is_not_stale_but_a_failed_one_is():
    rows = [_source("NVD history for newly matched products", 2),
            _source("NVD records for KEV CVEs", 2, status="error"),
            _source("CISA KEV", 2)]
    stale = {r["name"]: r["stale"] for r in health.source_health(_Session(rows))}
    assert stale == {"NVD history for newly matched products": False,
                     "NVD records for KEV CVEs": True, "CISA KEV": True}


def test_a_host_listed_twice_under_a_finding_counts_once():
    import uk_scope

    sweep = {"vulns": [{"vid": "a", "device_count": 5, "devices": [
        {"host": "ACME1", "since": "x"}, {"host": "acme1", "since": "y"},
        {"host": "ACME2", "path": "C:\\a"}, {"host": "ACME2", "path": "C:\\b"},
        {"host": "ACME3.one.local"}]}]}
    v = uk_scope.one_row_per_host(sweep)["vulns"][0]
    assert [d["host"] for d in v["devices"]] == ["ACME1", "ACME2", "ACME2", "ACME3.one.local"]
    assert v["device_count"] == 3


def test_beyond_the_stored_hosts_the_true_total_is_kept():
    import uk_scope

    sweep = {"vulns": [{"vid": "a", "device_count": 1500,
                        "devices": [{"host": "ACME1"}, {"host": "ACME1"}, {"host": "ACME2"}]}]}
    assert uk_scope.one_row_per_host(sweep)["vulns"][0]["device_count"] == 1499


def test_a_host_is_its_short_name_as_solutions_counts_it_but_an_address_stays_whole():
    import uk_scope

    sweep = {"vulns": [{"vid": "a", "device_count": 4, "devices": [
        {"host": "LAP711"}, {"host": "lap711.local"}, {"host": "10.1.2.3"}, {"host": "10.1.2.4"}]}]}
    assert uk_scope.one_row_per_host(sweep)["vulns"][0]["device_count"] == 3


def test_an_advisory_counts_hosts_not_installs():
    """Chrome's advisory read "1,921 of our hosts" from 1,325: one row per install."""
    from app.collectors.base import RawItem
    from app.core.confidence import AssetIndex, AssetView
    from app.jobs.collect import _asset_matches

    def row(host, version):
        return AssetView(hostname=host, site="UK", plane="corporate", vendor="Google",
                         product="Chrome", version=version, last_scanned_at=None,
                         agent_present=True, credentialed_scan=True, os_release="Windows 11")

    estate = AssetIndex([row("ACME1", "140.0"), row("ACME1", "141.0"), row("ACME2.acme.test", "141.0")])
    raw = RawItem(external_id="c", title="Chrome", extra={"vendor": "Google", "product": "Chrome"})
    assert _asset_matches(estate, raw) == 2
