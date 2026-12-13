"""The Sweeps page's Solutions view: findings grouped by the fix each host needs
(app/core/fix_groups.py, /api/fix-groups).

Rapid7 lists every variant of a fix against a finding: a Windows CVE carries
the cumulative update of every edition it affects, a Linux CVE one upgrade per
package. Grouped naively, October's Server 2022 update claimed every Windows
host. Pinned here: a host gets its own edition's update; a distro's package
upgrades are one job; "upgrade to latest" wins; what cannot be decided is said,
not guessed; every finding-host pair lands in exactly one fix; counts are
floors where the sweep capped a device list; and a target version is named
only when every CVE states its fix.
"""
from __future__ import annotations

import json
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import fix_groups as fg

W11 = "microsoft-windows-windows_11-25h2-kb5127648"
W11_23 = "microsoft-windows-windows_11-23h2-kb5126653"
S2022 = "microsoft-windows-windows_server_2022-21h2-kb5126655"
S2019 = "microsoft-windows-windows_server_2019-1809-kb5126651"
NET2019 = "microsoft-dot_net_framework-windows_server_2019-1809-kb5127666"


def test_editions_are_read_from_the_inventorys_os():
    assert fg.windows_edition("Microsoft Windows 11 25H2") == ("windows_11", "25h2")
    assert fg.windows_edition("Microsoft Windows Server 2019 Standard Edition 1809") == \
        ("windows_server_2019", "1809")
    assert fg.windows_edition("Microsoft Windows Server 2012 R2") == ("windows_server_2012_r2", None)
    assert fg.windows_edition("Windows 11") == ("windows_11", None)
    assert fg.windows_edition("Ubuntu Linux 22.04") is None
    assert fg.rollup_edition(S2022) == ("windows_server_2022", "21h2")
    assert fg.rollup_edition(NET2019) == ("windows_server_2019", "1809")
    assert fg.rollup_edition("google-chrome-upgrade-latest") is None


def on(edition=None, products=None, dotnet=None):
    return {"edition": edition, "products": products or [], "dotnet": dotnet}


def test_a_windows_host_gets_its_own_editions_update():
    every = [W11, W11_23, S2022, S2019]
    assert fg.fix_for_host(every, on(("windows_11", "25h2"))) == W11
    assert fg.fix_for_host(every, on(("windows_server_2019", "1809"))) == S2019
    # Listed for other editions only: said, not reassigned.
    assert fg.fix_for_host([S2022], on(("windows_11", "25h2"))) == "edition-missing:windows_11:25h2"
    # Windows 11 with no release fits 23H2's and 25H2's update: not guessed.
    assert fg.fix_for_host(every, on(("windows_11", None))) == "windows-release-unknown:windows_11"
    assert fg.fix_for_host(every, None) == "windows-edition-unknown"
    # The cumulative update, not the .NET rollup, when both fit.
    assert fg.fix_for_host([NET2019, S2019], on(("windows_server_2019", "1809"))) == S2019


def test_the_newest_cumulative_update_supersedes_older_ones():
    """Three Server 2025 hosts were sent to January's, May's, June's and
    October's updates as four jobs; October's closes them all."""
    old = "microsoft-windows-windows_server_2025-24h2-kb5073379"
    new = "microsoft-windows-windows_server_2025-24h2-kb5126646"
    rollups = {old: {"summary": "2026-01 Cumulative Update for Windows Server 2025 (KB5073379)"},
               new: {"summary": "2026-10 Cumulative Update for Windows Server 2025 (KB5126646)"}}
    newest = fg.newest_cumulative_updates(rollups)
    assert newest[("windows_server_2025", "24h2")] == new
    assert fg.fix_for_host([old], on(("windows_server_2025", "24h2")), newest_cu=newest) == new


def test_the_dotnet_kb_follows_the_installed_framework():
    """26% of .NET picks were wrong: one KB per framework version on an edition."""
    kb472 = "microsoft-dot_net_framework-windows_server_2019-1809-kb5127666"
    kb48 = "microsoft-dot_net_framework-windows_server_2019-1809-kb5127685"
    rollups = {kb472: {"summary": r"Apply update KB5127666 for Microsoft .NET Framework 3.5\4.7.2"},
               kb48: {"summary": r"Apply update KB5127685 for Microsoft .NET Framework 3.5\4.8"}}
    srv = ("windows_server_2019", "1809")
    assert fg.fix_for_host([kb472, kb48], on(srv, dotnet="4.8"), rollups=rollups) == kb48
    assert fg.fix_for_host([kb472, kb48], on(srv, dotnet="4.7.2"), rollups=rollups) == kb472
    assert fg.fix_for_host([kb472, kb48], on(srv), rollups=rollups).startswith("several:")


def test_an_application_branch_comes_from_what_the_host_runs():
    """195 Tomcat 8.5 and 9.0 hosts were told "upgrade Tomcat 10.1" because
    10_1 sorts first."""
    tomcat = ["apache-tomcat-10_1_x-upgrade-latest", "apache-tomcat-8_5_x-upgrade-latest",
              "apache-tomcat-9_0_x-upgrade-latest"]
    assert fg.fix_for_host(tomcat, on(products=[("tomcat", "9.0.43")])) ==         "apache-tomcat-9_0_x-upgrade-latest"
    assert fg.fix_for_host(tomcat, on(products=[("tomcat", "9.0.43"), ("tomcat", "8.5.72")]))         .startswith("each:")                                     # it runs both: both are jobs
    assert fg.fix_for_host(tomcat, on()).startswith("several:")  # not in the inventory: not guessed
    office = ["microsoft-office_online_server-upgrade_latest", "office-click-to-run-upgrade-latest"]
    assert fg.fix_for_host(office, on(products=[("office 365", "16.0.1")])) ==         "office-click-to-run-upgrade-latest"
    sql = ["microsoft-sql_server_2019-upgrade-latest-cu32", "microsoft-sql_server_2019-upgrade-latest-gdr",
           "microsoft-sql_server_2022-upgrade-latest-cu27"]
    assert fg.fix_for_host(sql, on(products=[("sql server 2019", "15.0.4430.1")])) ==         "line:microsoft-sql_server_2019"
    mongo = ["mongodb-upgrade-4_4_30", "mongodb-upgrade-5_0_32", "mongodb-obsolete-version"]
    assert fg.fix_for_host(mongo, on(products=[("mongodb", "4.0.28")])) == "mongodb-obsolete-version"


def test_inventory_names_with_an_address_keep_their_host():
    assert fg.short("ACMEUK-LAP-DEMO-596 (192.0.2.55)") == "ACMEUK-LAP-DEMO-596"
    assert fg.short("acmeuk-lap-demo-596.acme.test") == "ACMEUK-LAP-DEMO-596"
    assert fg.short("203.0.113.77") == "203.0.113.77"


def test_a_distros_package_upgrades_are_one_job():
    ids = ["rocky-upgrade-kernel", "rocky-upgrade-kernel-core", "rocky-upgrade-bpftool"]
    assert fg.fix_for_host(ids, None) == "distro:rocky"
    assert fg.distro_package("amazon-linux-ami-2-upgrade-kernel") == ("amazon-linux-ami-2", "kernel")
    assert fg.distro_package("google-chrome-upgrade-latest") is None


def test_upgrade_latest_wins_and_the_rest_is_said_not_guessed():
    ff = ["mozilla-firefox-upgrade-140_3", "mozilla-firefox-upgrade-latest"]
    assert fg.fix_for_host(ff, None) == "mozilla-firefox-upgrade-latest"
    sql = ["microsoft-sql_server_2019-kb1", "microsoft-sql_server_2022-kb2"]
    assert fg.fix_for_host(sql, None).startswith("several:")
    assert fg.fix_for_host([], None) == "none"


def sweep():
    def vuln(vid, devices, count=None, sev="Severe", exploited=False, published="2026-10-14",
             cve="CVE-2026-1"):
        return {"vid": vid, "title": vid, "product": "p", "cve": [cve], "severity": sev,
                "cvss": 7.5, "exploited": exploited, "malware": False, "published": published,
                "device_count": count or len(devices), "devices": [{"host": h} for h in devices]}
    return {"pt_dates": ["2026-10-13", "2026-09-08"], "vulns": [
        vuln("win-cve-1", ["LAP1", "LAP2", "SRV1"], count=250, sev="Critical", exploited=True),
        vuln("chrome-cve-2", ["LAP1"], cve="CVE-2026-2"),
        vuln("rocky-cve-3", ["RKY1"]),
        vuln("old-cve-4", ["LAP1"], published="2026-09-10"),
    ]}


SOLUTIONS = {
    "vid_rollups": {"win-cve-1": [W11, S2019], "chrome-cve-2": ["google-chrome-upgrade-latest"],
                    "rocky-cve-3": ["rocky-upgrade-kernel", "rocky-upgrade-perf"],
                    "old-cve-4": ["google-chrome-upgrade-latest"]},
    "rollups": {W11: {"summary": "2026-10 CU for Windows 11, version 25H2 (KB5127648)"},
                S2019: {"summary": "2026-10 CU for Windows Server 2019, version 1809 (KB5126651)"},
                "google-chrome-upgrade-latest": {"summary": "Upgrade to the latest Chrome"}},
}
EDITIONS = {"LAP1": on(("windows_11", "25h2")), "LAP2": on(("windows_11", "25h2")),
            "SRV1": on(("windows_server_2019", "1809"))}
KINDS = {"LAP1": "endpoint", "LAP2": "endpoint", "SRV1": "server", "RKY1": "server"}


def groups_by_key(result):
    return {g["key"]: g for g in result["groups"]}


def test_every_finding_host_pair_lands_in_exactly_one_fix():
    r = fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                 filters={"cycle": "2026-10-13"})
    g = groups_by_key(r)
    assert r["findings"] == 3                                    # the September one is out
    assert sum(x["instances"] for x in r["groups"]) == r["instances"] == 5
    assert g[W11]["host_list"] == ["LAP1", "LAP2"] and g[S2019]["host_list"] == ["SRV1"]
    assert g["distro:rocky"]["packages"] == ["kernel", "perf"]
    # The Windows finding listed 250 devices and stored 3: a floor, said so.
    assert g[W11]["hosts_is_floor"] and not g["google-chrome-upgrade-latest"]["hosts_is_floor"]
    # Worst first: the exploited Windows updates lead.
    assert r["groups"][0]["key"] in (W11, S2019)


def test_a_kb_search_finds_the_findings_it_fixes_and_only_its_row():
    """A KB number is only in the fix, never the finding."""
    r = fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                 filters={"cycle": "2026-10-13", "q": "kb5126651"})
    assert set(groups_by_key(r)) == {S2019}
    assert groups_by_key(r)[S2019]["host_list"] == ["SRV1"]
    assert r["findings"] == 1 and r["instances"] == 1
    # The rollup id carries it too, and a search names nothing it does not fix.
    assert set(groups_by_key(fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                                      filters={"q": "windows_11"}))) == {W11}
    assert fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                    filters={"q": "kb9999999"})["groups"] == []


def test_a_search_the_finding_itself_matches_keeps_every_fix():
    r = fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                 filters={"cycle": "2026-10-13", "q": "win-cve-1"})
    assert set(groups_by_key(r)) == {W11, S2019} and r["instances"] == 3


def test_the_estate_scope_counts_only_its_hosts():
    r = fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                 filters={"cycle": "2026-10-13", "scope": "server"})
    assert set(groups_by_key(r)) == {S2019, "distro:rocky"}
    assert r["instances"] == 2


def test_a_target_version_only_when_every_cve_states_one():
    two = sweep()
    two["vulns"][1]["cve"] = ["CVE-2026-2", "CVE-2026-3"]
    fixes = {"CVE-2026-2": ("google", "chrome", ["141.0.7390.65"]),
             "CVE-2026-3": ("google", "chrome", [])}
    r = fg.group(two, SOLUTIONS, hosts=EDITIONS, kinds=KINDS, cve_fixes=fixes,
                 filters={"cycle": "2026-10-13"})
    chrome = groups_by_key(r)["google-chrome-upgrade-latest"]
    assert chrome["target_version"] is None                      # one CVE states no fix
    assert chrome["target_version_coverage"] == {"cves_stating_a_fix": 1, "cves": 2}
    fixes["CVE-2026-3"] = ("google", "chrome", ["141.0.7390.122"])
    r = fg.group(two, SOLUTIONS, hosts=EDITIONS, kinds=KINDS, cve_fixes=fixes,
                 filters={"cycle": "2026-10-13"})
    assert groups_by_key(r)["google-chrome-upgrade-latest"]["target_version"] == "141.0.7390.122"


def test_a_net_rollup_names_its_edition_so_rows_differ():
    rollups = {NET2019: {"summary": "Apply update KB5127666 for Microsoft .NET Framework 4.7.2"},
               S2019: SOLUTIONS["rollups"][S2019]}
    assert fg._new_group(NET2019, rollups)["title"].endswith("(Windows Server 2019 1809)")
    assert "(Windows" not in fg._new_group(S2019, rollups)["title"]


# ---------------------------------------------------------------- the endpoint


@pytest.fixture
def live(tmp_path, monkeypatch):
    from app.config import settings
    from app.db import Base
    from app.models import Asset
    from app.routes import fixes

    cache = tmp_path / "vm"
    cache.mkdir()

    def put(name, data):
        (cache / f"{name}.json").write_text(json.dumps({"fetched_at": "2026-10-23T07:00:00+00:00",
                                                        "data": data}), encoding="utf-8")
    put("rapid7_pt_eu", sweep())
    put("rapid7_solutions_eu", SOLUTIONS)
    put("rapid7_assets", [{"host_name": "LAP1", "os": "Windows 11"},
                          {"host_name": "SRV1", "os": "Windows Server 2019 Standard Edition"}])
    put("ninja_out_of_region", [])
    monkeypatch.setattr(settings, "vm_cache_dir", str(cache))
    fixes._BASE.clear()
    fixes._ANSWERS.clear()

    engine = create_engine(f"sqlite:///{tmp_path / 'f.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    s.add(Asset(hostname="LAP2", site="UK", plane="corporate", vendor="Microsoft",
                product="Windows", version="25H2", source_system="rapid7",
                last_scanned_at=datetime(2026, 10, 22), os_release="Microsoft Windows 11 25H2"))
    s.commit()
    yield s
    s.close()


def test_the_endpoint_reads_the_cached_sweep_and_the_inventorys_release(live):
    from fastapi import HTTPException

    from app.routes.fixes import fix_groups_view

    r = fix_groups_view(lens="pt", cycle="2026-10-13", sev="", flag="", scope="", q="",
                        session=live)
    g = groups_by_key(r)
    # LAP2's release came from the inventory; LAP1's console OS says only
    # "Windows 11", so its update cannot be chosen and is said to be unknown.
    assert g[W11]["host_list"] == ["LAP2"]
    assert g["windows-release-unknown:windows_11"]["host_list"] == ["LAP1"]
    assert r["has_solutions"] and r["fetched_at"]
    with pytest.raises(HTTPException):
        fix_groups_view(lens="nope", cycle="", sev="", flag="", scope="", q="", session=live)


def test_the_tiles_count_each_finding_once():
    """The Windows finding needs 11 25H2's update on two laptops and Server
    2019's on one server: two groups, one finding."""
    r = fg.group(sweep(), SOLUTIONS, hosts=EDITIONS, kinds=KINDS,
                 filters={"cycle": "2026-10-13"})
    assert (r["critical_findings"], r["exploited_findings"]) == (1, 1)
    assert sum(g["critical"] for g in r["groups"]) == 2


def test_checkpoint_two_refinements():
    """From the second accuracy pass."""
    # .NET Runtime and ASP.NET Core are in the inventory as ".NET" / "ASP.NET".
    net = ["microsoft-dot_net_10_0-upgrade-latest", "microsoft-dot_net_8_0-upgrade-latest",
           "microsoft-dot_net_9_0-upgrade-latest"]
    assert fg.fix_for_host(net, on(products=[(".net", "9.0.17")])) == "microsoft-dot_net_9_0-upgrade-latest"
    # Office 2019 is Click-to-Run; one listed fix is the job.
    c2r = ["office-click-to-run-upgrade-latest", "microsoft-office_online_server-upgrade_latest"]
    assert fg.fix_for_host(c2r, on(products=[("office 2019", "16.0.1")])) == c2r[0]
    assert fg.fix_for_host(["office-click-to-run-upgrade-latest"], on(products=[("office 2016", "16")]))         == "office-click-to-run-upgrade-latest"
    # SQL Server's lone GDR rollup is the same job as its CU+GDR pair.
    gdr = ["microsoft-sql_server_2022-upgrade-latest-gdr", "microsoft-sql_server_2019-upgrade-latest-gdr"]
    assert fg.fix_for_host(gdr, on(products=[("sql server 2022", "16.0")])) == "line:microsoft-sql_server_2022"
    # Office 2016's suite and its apps are one job.
    o16 = ["microsoft-excel_2016-upgrade_latest", "microsoft-office_2016-upgrade_latest"]
    assert fg.fix_for_host(o16, on(products=[("excel 2016", "16"), ("office 2016", "16")]))         == "line:microsoft-office_2016"
    # A second record's edition is used only when the newest fits nothing listed.
    w11 = {"edition": ("windows_11", "26h2"), "editions": [("windows_11", "26h2"), ("windows_11", "25h2")],
           "products": [], "dotnet": None}
    assert fg.fix_for_host([W11], w11) == W11


def test_a_lone_line_rollup_shares_its_lines_row():
    assert fg.fix_for_host(["microsoft-sql_server_2022-upgrade-latest-gdr"], on()) ==         "line:microsoft-sql_server_2022"


# ------------------------------------------------- one asset (the Exposure drawer)

def test_one_assets_findings_group_by_the_fix_its_own_release_needs(live):
    """The drawer's Solutions view. LAP2's release is the
    inventory's, so its Windows finding gets 25H2's update, not Server 2019's;
    a finding with no rollup is said to have no fix; what the page sends is
    data, cut to size, never trusted for a host it does not name."""
    from fastapi import HTTPException

    from app.routes.fixes import asset_fix_groups

    body = {"host": "lap2.acme.test", "os": "Windows 11",
            "vulns": [{"id": "win-cve-1", "title": "Windows flaw", "cves": ["CVE-2026-1"],
                       "severity": "Critical", "cvss": 9.8, "exploited": True},
                      {"id": "odd-cfg-9", "title": "Weak cipher", "severity": "<b>x</b>", "cvss": "9"},
                      {"title": "no id"}],
            **SOLUTIONS}
    r = asset_fix_groups(body=body, session=live)
    g = groups_by_key(r)
    assert r["host"] == "LAP2" and r["edition"] == "Windows 11 25H2"
    assert g[W11]["host_list"] == ["LAP2"] and g[W11]["exploited"] == 1
    assert S2019 not in g
    assert g["none"]["findings"] == 1 and r["findings"] == 2 and r["with_a_fix"] == 1
    assert g["none"]["sample_findings"][0]["severity"] == ""      # not echoed back
    for bad in ({"vulns": []}, {"host": "x", "vulns": "no"}, {"host": "x", "vid_rollups": []}):
        with pytest.raises(HTTPException):
            asset_fix_groups(body=bad, session=live)


def test_the_drawers_post_needs_the_pages_header(live, monkeypatch):
    from fastapi.testclient import TestClient

    from app.db import get_session
    from app.main import app

    app.dependency_overrides[get_session] = lambda: live
    try:
        c = TestClient(app)
        body = {"host": "LAP2", "vulns": [{"id": "win-cve-1"}], **SOLUTIONS}
        assert c.post("/api/fix-groups/asset", json=body).status_code == 403
        r = c.post("/api/fix-groups/asset", json=body, headers={"X-Requested-With": "fetch"})
        assert r.status_code == 200 and r.json()["host"] == "LAP2"
    finally:
        app.dependency_overrides.clear()
