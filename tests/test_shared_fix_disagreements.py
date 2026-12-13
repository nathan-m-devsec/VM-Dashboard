"""The biggest beyond-KEV disagreements with Rapid7: where Rapid7 reports, on
a host, a CVE fixed by the same update as the one it does not report there,
the board's reading is Rapid7's own: SQL Server's
CVE-2026-54117 and -54118 share every fix, and Rapid7 reports only -54118
on 196 SQL Server 2019 and 2022 hosts.
"""
from __future__ import annotations

from types import SimpleNamespace

from app.core.confidence import AssetIndex, AssetView, CveView
from app.jobs import accuracy_check as ac


def _asset(host, product, version, vendor="Microsoft", plane="corporate"):
    return AssetView(hostname=host, site="UK", plane=plane, vendor=vendor, product=product,
                     version=version, last_scanned_at=None, agent_present=True,
                     credentialed_scan=True, os_release="Microsoft Windows 11 25H2")


# ------------------------------------------------------------ the same update

def _sql(cve_id, end="15.0.4480.2"):
    return CveView(cve_id=cve_id, vendor="microsoft", product="sql server 2016",
                   fixed_versions=["13.0.6500.1", "13.0.7095.1"], cvss_score=8.8, affected_ranges=[
                       {"vendor": "microsoft", "product": "sql server 2016", "start_including": "13.0.6300.2",
                        "end_excluding": "13.0.6500.1"},
                       {"vendor": "microsoft", "product": "sql server 2019", "start_including": "15.0.4003.23",
                        "end_excluding": end}])


A, B = _sql("CVE-2026-54117"), _sql("CVE-2026-54118")


class _Reports:
    def __init__(self, hosts):
        self.hosts = set(hosts)

    def hosts_reporting(self, view):
        return set(self.hosts)

    def elsewhere(self, view):
        return {}

    def products_for(self, view):
        return {"microsoft-sql_server"}


def _finding(count):
    return SimpleNamespace(confidence="vulnerable", asset_count=count, plane="product", evidence={})


def _setup(sibling_on_hosts=True, sibling=B):
    sql = [_asset(f"db{i}", "SQL Server 2019", "15.0.4365.2", plane="product") for i in range(12)]
    reports = _Reports({f"r{i}" for i in range(8)})
    estate = {a.hostname for a in sql} | reports.hosts
    by_key = {}
    for view in (A, sibling):
        by_key.setdefault(ac._update_key(view), set()).add(view.cve_id)
    by_host = {a.hostname: {sibling.cve_id} for a in sql} if sibling_on_hosts else {}
    return sql, reports, estate, (by_key, by_host)


def test_hosts_rapid7_reports_a_same_update_cve_on_are_set_aside():
    sql, reports, estate, updates = _setup()
    assert ac._compare(A, [_finding(20)], reports, estate, {"product": AssetIndex(sql)},
                       updates) == (20, 8, [], 12)


def test_without_the_sibling_reported_there_nothing_is_set_aside():
    sql, reports, estate, updates = _setup(sibling_on_hosts=False)
    assert ac._compare(A, [_finding(20)], reports, estate, {"product": AssetIndex(sql)}, updates)[3] == 0


def test_a_cve_with_another_fix_is_not_a_sibling():
    other = _sql("CVE-2026-54118", end="15.0.4490.9")
    assert ac._update_key(other) != ac._update_key(A)
    sql, reports, estate, updates = _setup(sibling=other)
    assert ac._compare(A, [_finding(20)], reports, estate, {"product": AssetIndex(sql)}, updates)[3] == 0


def test_a_record_naming_no_fix_has_no_siblings():
    bare = CveView(cve_id="CVE-2026-9", vendor="microsoft", product="sql server 2016",
                   fixed_versions=[], cvss_score=5.0)
    assert ac._update_key(bare) is None
    assert ac._siblings(bare, ({}, {})) == set()


def test_the_explained_row_names_the_sibling():
    _sql_rows, _r, _e, updates = _setup()
    cve = SimpleNamespace(cve_id=A.cve_id, vendor=A.vendor, product=A.product, fixed_versions=A.fixed_versions,
                          cvss_score=A.cvss_score, affected_ranges=A.affected_ranges)
    assert ac._explained_row(cve, 20, 8, 12, updates)["same_update_as"] == ["CVE-2026-54118"]


# ------------------------------------------- products Rapid7 has no check for

def test_a_product_rapid7_does_not_check_is_left_out():
    """Node2Shell (CVE-2026-111497): Node, .NET and brotli on the board;
    Rapid7's checks are Node's, Visual Studio's and a Red Hat package's."""
    by = {"node.js": 132, "microsoft .net": 111, "linux libbrotli": 44, "ubuntu libbrotli1": 2}
    named = {"nodejs", "microsoft-visual_studio", "redhat_linux"}
    assert ac._unchecked("node.js", by, named) == {"microsoft .net": 111}


def test_bulletin_names_leave_nothing_out():
    """Rapid7 often names a bulletin, not a product: "msft" says nothing about
    which SQL Server it checks."""
    by = {"microsoft sql server 2022": 27, "microsoft sql server 2019": 28}
    assert ac._unchecked("sql server 2019", by, {"msft", "microsoft-visual_studio"}) == {}


def test_an_operating_system_spelt_otherwise_is_still_checked():
    by = {"safari": 2, "apple mac os x": 5}
    assert ac._unchecked("safari", by, {"apple-safari", "apple-osx-webkit"}) == {}
