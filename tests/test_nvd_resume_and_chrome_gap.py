"""NVD resuming a failed pull, and the gap in Rapid7's Chrome check.

1. NVD. When one page of the daily pull times out three times, the whole pull -
   about 23 pages - must not be thrown away. The by-id steps can take
   36 minutes against about 5, NVD timing out on id after id.
2. Rapid7's Chrome check. CVE-2026-125350 (fixed in 157.0.8103.50) read 413
   board hosts against Rapid7's 10: 298 hosts on early 157 builds, none of them
   flagged, every Rapid7 report on Chrome 156 or older. KEV amber every day.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.collectors import base
from app.collectors import nvd
from app.collectors.base import CollectorError
from app.core.confidence import AssetIndex, AssetView, CveView
from app.db import Base
from app.jobs import accuracy_check as ac
from app.jobs import collect
from app.models import Source

NOW = datetime(2026, 11, 13, 9, 0)


def _cve(cve_id):
    return {"cve": {"id": cve_id, "descriptions": [{"lang": "en", "value": "x"}],
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "157.0.8103.50"}]}]}]}}


def _collector(cls=nvd.NvdCollector, **kw):
    c = cls(estate=nvd.EstateIndex.from_pairs([("Google", "Chrome")]), **kw)
    c._pace = lambda: None
    return c


# ------------------------------------------------------- 1. the daily pull

def test_a_page_that_fails_keeps_the_pages_already_read(monkeypatch):
    c = _collector()
    pages = iter([{"totalResults": 6000, "vulnerabilities": [_cve("CVE-A"), _cve("CVE-B")]},
                  {"totalResults": 6000, "vulnerabilities": [_cve("CVE-C")]}])

    def get(url, params=None, headers=None, **_):
        try:
            return next(pages)
        except StopIteration:
            raise CollectorError("NVD CVE API: giving up after 5 attempts: ReadTimeout")
    monkeypatch.setattr(c, "get", get)
    items = c.fetch()
    assert [i.cve_id for i in items] == ["CVE-A", "CVE-B", "CVE-C"]
    assert c.partial and "3 of 6,000" in c.partial


def test_a_first_page_that_fails_is_still_the_feed_failing(monkeypatch):
    c = _collector()

    def get(*a, **k):
        raise CollectorError("ReadTimeout")
    monkeypatch.setattr(c, "get", get)
    with pytest.raises(CollectorError):
        c.fetch()


def test_nvd_waits_longer_for_a_page_than_other_feeds(monkeypatch):
    seen = []

    class Client:
        def __init__(self, timeout=None, **_):
            seen.append(timeout)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(base.httpx, "Client", Client)
    monkeypatch.setattr(base, "_fetch", lambda *a, **k: httpx.Response(
        200, json={"totalResults": 0, "vulnerabilities": []}, request=httpx.Request("GET", nvd.API)))
    _collector().fetch()
    assert seen == [nvd.NvdCollector.timeout] and nvd.NvdCollector.timeout > 30


# ------------------------------------------------------- 1b. asking by id

def test_asking_by_id_stops_after_a_run_of_failures(monkeypatch):
    c = _collector(nvd.NvdKevRecords, cve_ids=[f"CVE-{n}" for n in range(10)])
    asked = []

    def get(url, params=None, headers=None, **_):
        asked.append(params["cveId"])
        if params["cveId"] == "CVE-0":
            return {"vulnerabilities": [_cve("CVE-0")]}
        raise CollectorError("ReadTimeout")
    monkeypatch.setattr(c, "get", get)
    items = c.fetch()
    assert [i.cve_id for i in items] == ["CVE-0"]
    assert asked == ["CVE-0", "CVE-1", "CVE-2", "CVE-3"]
    assert c.partial.startswith("asked 4 of 10")
    assert (c.timeout, c.retries) == (nvd.NvdKevRecords.ID_TIMEOUT, nvd.NvdKevRecords.ID_RETRIES)


def test_asking_by_id_stops_when_the_time_budget_is_spent(monkeypatch):
    c = _collector(nvd.NvdRapid7Records, cve_ids=[f"CVE-{n}" for n in range(10)])
    clock = iter(range(0, 10_000, 100))       # 100 s pass between checks
    monkeypatch.setattr(nvd.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(c, "get", lambda url, params=None, **_: {
        "vulnerabilities": [_cve(params["cveId"])]})
    items = c.fetch()
    # Checked at 100 and 200 s, asked; at 300 s the 240 s budget is spent.
    assert len(items) == 2 and c.partial.startswith("asked 2 of 10") and "budget" in c.partial


def test_nothing_read_at_all_is_still_the_feed_failing(monkeypatch):
    c = _collector(nvd.NvdKevRecords, cve_ids=["CVE-1", "CVE-2", "CVE-3", "CVE-4"])

    def get(*a, **k):
        raise CollectorError("ReadTimeout")
    monkeypatch.setattr(c, "get", get)
    with pytest.raises(CollectorError):
        c.fetch()


def test_a_partial_feed_is_stored_and_reads_partial_on_the_health_view(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    for name in ("regate_dropped", "prefer_nvd_text", "prefer_kev_text", "refile_scoped_only",
                 "unescape_stored_names", "restore_kev_filings", "merge_bundled_copies",
                 "drop_layered_product_ranges", "relabel_java_packages", "_collect_epss"):
        monkeypatch.setattr(collect, name, lambda *a, **k: 0)
    c = _collector()

    def fetch():
        c.partial = "NVD stopped answering after 2,000 of 46,000 records"
        return []
    monkeypatch.setattr(c, "fetch", fetch)
    monkeypatch.setattr(collect, "build_collectors", lambda s: [c])
    with Session(engine, autoflush=False, expire_on_commit=False) as s:
        summary = collect.run(s)
        src = s.execute(select(Source)).scalar_one()
    assert summary["ok"] == 1 and summary["partial"] == 1 and summary["errors"] == 0
    assert src.last_status == "partial" and "2,000 of 46,000" in src.last_error


# ------------------------------------------------------- 2. Rapid7's Chrome gap

CHROME = CveView(cve_id="CVE-2026-125350", vendor="google", product="chrome",
                 fixed_versions=["157.0.8103.50"], cvss_score=8.8, affected_ranges=[
                     {"vendor": "google", "product": "chrome", "end_excluding": "157.0.8103.50"}])


def _chrome(host, version, product="Chrome", vendor="Google"):
    return AssetView(hostname=host, site="UK", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW - timedelta(hours=6), agent_present=True,
                     credentialed_scan=True, os_release="Microsoft Windows 11")


class _Reports:
    def __init__(self, hosts):
        self.hosts = set(hosts)

    def hosts_reporting(self, view):
        return set(self.hosts)

    def elsewhere(self, view):
        return {}

    def products_for(self, view):
        return {"google-chrome"}

    def products_by_host(self, view):
        return {h: {"google-chrome"} for h in self.hosts}


def _finding(count):
    return SimpleNamespace(confidence="vulnerable", asset_count=count, plane="corporate", evidence={})


def _estate(early=20, old=5, extra=()):
    assets = [_chrome(f"lap{n}", "157.0.8103.39") for n in range(early)]
    assets += [_chrome(f"old{n}", "156.0.8078.80") for n in range(old)]
    return assets + list(extra)


def test_early_builds_of_the_fixed_major_rapid7_never_flags_are_explained():
    assets = _estate()
    reports = _Reports({f"old{n}" for n in range(5)})
    estate = {a.hostname for a in assets}
    indexes = {"corporate": AssetIndex(assets, now=NOW)}
    assert len(ac._rapid7_chrome_gap(CHROME, [_finding(25)], reports, indexes)) == 20
    board, rapid7, _, aside = ac._compare(CHROME, [_finding(25)], reports, estate, indexes)
    assert (board, rapid7, aside) == (25, 5, 20)
    assert not ac._disagrees(board - aside, rapid7)


def test_where_rapid7_flags_a_host_on_the_fixed_major_nothing_is_set_aside():
    """Then Rapid7's check does cover the early builds, and the board's other
    hosts on them are a real disagreement."""
    assets = _estate()
    reports = _Reports({f"old{n}" for n in range(5)} | {"lap0"})
    estate = {a.hostname for a in assets}
    indexes = {"corporate": AssetIndex(assets, now=NOW)}
    assert ac._rapid7_chrome_gap(CHROME, [_finding(25)], reports, indexes) == set()
    board, rapid7, _, aside = ac._compare(CHROME, [_finding(25)], reports, estate, indexes)
    assert aside == 0 and ac._disagrees(board, rapid7)


def test_hosts_on_an_older_major_rapid7_misses_are_not_excused():
    """Only the fixed major's early builds are the known gap."""
    assets = _estate(early=0, old=20)
    reports = _Reports({"old0", "old1"})
    indexes = {"corporate": AssetIndex(assets, now=NOW)}
    assert ac._rapid7_chrome_gap(CHROME, [_finding(20)], reports, indexes) == set()


def test_edge_on_the_same_major_is_not_chrome():
    edge = [_chrome(f"edge{n}", "157.0.3400.10", product="Edge", vendor="Microsoft") for n in range(5)]
    assets = _estate(extra=edge)
    reports = _Reports({f"old{n}" for n in range(5)})
    indexes = {"corporate": AssetIndex(assets, now=NOW)}
    gap = ac._rapid7_chrome_gap(CHROME, [_finding(30)], reports, indexes)
    assert gap and not any(h.startswith("edge") for h in gap)


def test_a_cve_outside_the_chromium_family_has_no_chrome_gap():
    view = CveView(cve_id="CVE-X", vendor="mozilla", product="firefox", fixed_versions=["150.0"])
    assert ac._rapid7_chrome_gap(view, [_finding(5)], _Reports({"a"}), {"corporate": AssetIndex([], now=NOW)}) == set()


def test_the_explained_row_says_which_hosts_were_the_chrome_gap():
    cve = SimpleNamespace(cve_id="CVE-2026-125350", product="chrome", vendor="google", fixed_versions=[],
                          cvss_score=None, affected_ranges=[], redhat_record=None)
    row = ac._explained_row(cve, 413, 10, 298, None, chrome_gap=298)
    assert row["rapid7_chrome_gap_hosts"] == 298


def test_a_reported_host_since_updated_past_the_fix_does_not_cancel_the_gap():
    """ACMEUK-LAP-DEMO-606: Rapid7 still reports it, the inventory now has 157.0.8103.51."""
    assets = _estate(extra=[_chrome("lap606", "157.0.8103.51")])
    reports = _Reports({f"old{n}" for n in range(5)} | {"lap606"})
    indexes = {"corporate": AssetIndex(assets, now=NOW)}
    assert len(ac._rapid7_chrome_gap(CHROME, [_finding(25)], reports, indexes)) == 20


# ------------------------------------------------------- 3. not scanned since

def test_hosts_rapid7_has_not_scanned_since_the_cve_are_set_aside():
    stale = [AssetView(hostname=f"away{n}", site="UK", plane="corporate", vendor="Google",
                       product="Chrome", version="156.0.8078.48", last_scanned_at=datetime(2026, 10, 30, 9),
                       agent_present=True, credentialed_scan=True, os_release="Microsoft Windows 11")
             for n in range(15)]
    assets = _estate(early=0, old=5, extra=stale)
    reports = _Reports({f"old{n}" for n in range(5)})
    estate = {a.hostname for a in assets}
    indexes = {"corporate": AssetIndex(assets, now=NOW)}
    published = datetime(2026, 11, 10, 18)
    assert len(ac._scanned_before(CHROME, [_finding(20)], reports, indexes, published)) == 15
    board, rapid7, _, aside = ac._compare(CHROME, [_finding(20)], reports, estate, indexes,
                                          published=published)
    assert (board, rapid7, aside) == (20, 5, 15)
    # Scanned after the CVE and still not reported: a real disagreement.
    assert ac._scanned_before(CHROME, [_finding(20)], reports, indexes, datetime(2026, 10, 1)) == set()
    assert ac._scanned_before(CHROME, [_finding(20)], reports, indexes, None) == set()
