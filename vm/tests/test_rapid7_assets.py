"""
rapid7_assets.py -- console asset records in the cache's shape, and
pagination that must not silently truncate when the API omits page metadata.
"""
import rapid7_assets


# --- filter sanitisation (was: unescaped interpolation into asset.name = '...') ---

# ---------------------------------------------------------------------------
# UK scope -- the exclusion roster
#
# The NinjaOne cache is itself filtered to UK/IE, so it cannot be the source of
# "this host is American": the evidence has already been removed from it. The
# roster recorded at collection time is. Getting this wrong does not merely let
# US assets through -- it relabels them "UK & Ireland", so the board asserts they
# are in scope.
# ---------------------------------------------------------------------------

def test_out_of_region_assets_are_dropped_via_the_roster():
    assets = [
        {"host_name": "ACMEUK-LAP-DEMO-001", "region": "UK & Ireland"},
        {"host_name": "ACME0758", "region": "UK & Ireland"},        # US, per the roster
        {"host_name": "UNKNOWN-BOX", "region": "UK & Ireland"},
    ]
    # A UK-filtered device cache: it knows nothing about the US machine.
    ninja = [{"org": "Acme Corporate UK - Workstations", "match_names": ["acmeuk-lap-demo-001"]}]
    kept, dropped = rapid7_assets.drop_out_of_region(assets, ninja, ["acme0758"])

    assert dropped == 1
    names = [a["host_name"] for a in kept]
    assert "ACME0758" not in names, "a rostered US host was kept"
    assert "ACMEUK-LAP-DEMO-001" in names
    assert "UNKNOWN-BOX" in names, "a host nobody can place must be kept, not dropped"


def test_a_filtered_ninja_cache_alone_cannot_scope():
    """Without the roster there is nothing to exclude on -- and crucially the US
    host must NOT come back labelled as in-scope."""
    assets = [{"host_name": "ACME0758", "region": "UK & Ireland"}]
    ninja = [{"org": "Acme Corporate UK - Workstations", "match_names": ["acmeuk-lap-demo-001"]}]

    kept, dropped = rapid7_assets.drop_out_of_region(assets, ninja, [])
    assert dropped == 0 and len(kept) == 1        # nothing to go on

    kept, dropped = rapid7_assets.drop_out_of_region(assets, ninja, ["acme0758"])
    assert dropped == 1 and kept == []            # the roster is what makes it work


# ---------------------------------------------------------------------------
# One record per machine. Reinstalling the Rapid7 agent leaves the old asset
# behind, so one laptop can stand in Riskiest hosts three times. The hardware
# UUID (identifier source CSPRODUCT) is what ties the records to one machine;
# a shared name alone does not (the AWS servers below share one).
# ---------------------------------------------------------------------------

def _r7(asset_id, host, uuid=None, **kw):
    ids = [{"source": "R7 Agent", "id": f"agent-{asset_id}"}]
    if uuid:
        ids.append({"source": "CSPRODUCT", "id": uuid})
    return {"rapid7_id": asset_id, "host_name": host, "identifiers": ids,
            "last_assessed": "2026-10-20T08:00:00Z", "critical_vulns": 10,
            "total_vulns": 100, "risk_score": 1000, **kw}


def test_a_reinstalled_agent_is_one_machine():
    assets = [_r7("a1", "ACMEUK-LAP-DEMO-731.acme.test", "00000000-0031"),
              _r7("a2", "acmeuk-lap-demo-731", "00000000-0031 "),
              _r7("a3", "ACMEUK-LAP-DEMO-731", "00000000-0031")]
    out, merged = rapid7_assets.one_per_machine(assets)
    assert merged == 2 and len(out) == 1
    assert out[0]["rapid7_id"] in {"a1", "a2", "a3"}
    assert out[0]["older_records"] == 2


def test_one_name_on_different_hardware_stays_apart():
    """demo-cloud-web: six servers, six UUIDs, one name."""
    assets = [_r7(f"aws{i}", "demo-cloud-web", f"EC2-{i}") for i in range(6)]
    out, merged = rapid7_assets.one_per_machine(assets)
    assert merged == 0 and [a["rapid7_id"] for a in out] == [f"aws{i}" for i in range(6)]
    assert not any("older_records" in a for a in out)


def test_records_without_a_hardware_id_are_never_merged():
    """No UUID means no evidence they are one machine, so all are kept."""
    assets = [_r7("n1", "SCANNED-ONLY"), _r7("n2", "SCANNED-ONLY"), _r7("n3", None, "X")]
    out, merged = rapid7_assets.one_per_machine(assets)
    assert merged == 0 and [a["rapid7_id"] for a in out] == ["n1", "n2", "n3"]


def test_a_merged_machine_keeps_its_place():
    assets = [_r7("first", "HOST-A", "U-A"), _r7("b", "HOST-B", "U-B"),
              _r7("again", "HOST-A", "U-A"), _r7("c", "HOST-C")]
    out, _ = rapid7_assets.one_per_machine(assets)
    assert [a["host_name"] for a in out] == ["HOST-A", "HOST-B", "HOST-C"]


def test_merging_twice_changes_nothing():
    """The API merges a cache the refresh already merged; the count must hold."""
    assets = [_r7(f"v{i}", "demo-vdi-02", "VDI-UUID") for i in range(31)]
    once, merged = rapid7_assets.one_per_machine(assets)
    twice, again = rapid7_assets.one_per_machine(once)
    assert merged == 30 and again == 0
    assert twice == once and twice[0]["older_records"] == 30


def test_a_new_agents_partial_first_scan_does_not_hide_the_machine():
    """A partial first scan keeps the worst current assessment visible."""
    old = _r7("old", "ACMEUK-LAP-DEMO-717", "U-717", last_assessed="2026-01-10T09:00:00.000Z",
              risk_score=900_000, critical_vulns=600, total_vulns=124)
    new = _r7("new", "ACMEUK-LAP-DEMO-717", "U-717", last_assessed="2026-01-12T12:00:00.000Z",
              risk_score=40, critical_vulns=0, total_vulns=1)
    out, _ = rapid7_assets.one_per_machine([new, old])
    assert out[0]["rapid7_id"] == "old" and out[0]["total_vulns"] == 124


def test_a_dead_agents_leftover_cannot_outlive_the_stale_window():
    """Past the window the old record says nothing about the machine now: a
    patched laptop must not carry its old findings until Rapid7 purges them."""
    ghost = _r7("ghost", "ACMEUK-LAP-DEMO-429", "U-429", last_assessed="2026-10-01T08:00:00.000Z",
                risk_score=900_000, total_vulns=4000)
    live = _r7("live", "ACMEUK-LAP-DEMO-429", "U-429", last_assessed="2026-10-25T08:00:00.000Z",
               risk_score=500, total_vulns=12)
    out, _ = rapid7_assets.one_per_machine([ghost, live])
    assert out[0]["rapid7_id"] == "live"


def test_equal_records_go_to_the_agent_still_reporting():
    """Equal current scans prefer the newest assessment."""
    recs = [_r7(f"r{d}", "ACMEUK-LAP-DEMO-731", "U-731", last_assessed=f"2026-10-2{d}T08:00:00.000Z",
                critical_vulns=42) for d in (1, 4, 2)]
    out, _ = rapid7_assets.one_per_machine(recs)
    assert out[0]["rapid7_id"] == "r4" and out[0]["older_records"] == 2


# ---------------------------------------------------------------------------
# From the console: the Insight cloud key's account was
# deactivated, and the estate sweep now writes these records from the
# console's own asset records, in the shape every view already reads.
# ---------------------------------------------------------------------------

CONSOLE_RECORD = {
    "id": 81001, "hostName": "acmeuk-lap-demo-731.acme.test", "ip": "192.0.2.20",
    "os": "Microsoft Windows 11 Enterprise",
    "osFingerprint": {"family": "Windows", "type": "Workstation",
                      "product": "Windows 11 Enterprise Edition"},
    "vulnerabilities": {"critical": 97, "severe": 410, "moderate": 6, "total": 513,
                        "exploits": 1, "malwareKits": 0},
    "riskScore": 296468.4,
    "ids": [{"id": "00000000-0042", "source": "CSPRODUCT"}, {"id": "abc", "source": "R7 Agent"}],
    "history": [{"type": "SCAN", "date": "2026-11-09T23:13:01.267Z"},
                {"type": "AGENT-IMPORT", "date": "2026-11-12T09:39:50.585Z"},
                {"type": "VULNERABILITY_EXCEPTION_APPLIED", "date": "2026-11-13T10:00:00.000Z"}],
}


def test_a_console_record_reads_as_the_cloud_one_did():
    a = rapid7_assets.from_console(CONSOLE_RECORD, site="Rapid7 Insight Agents",
                                   tags={"owner": ["Billing"], "criticality": ["High"],
                                         "location": ["DATACENTRE"]})
    assert (a["host_name"], a["rapid7_id"], a["instance"], a["region"]) == (
        "acmeuk-lap-demo-731.acme.test", 81001, "eu", "UK & Ireland")
    assert (a["os_family"], a["os_type"], a["os_name"]) == ("Windows", "Workstation",
                                                           "Windows 11 Enterprise Edition")
    assert (a["critical_vulns"], a["severe_vulns"], a["moderate_vulns"], a["total_vulns"],
            a["exploits"], a["malware_kits"], a["risk_score"]) == (97, 410, 6, 513, 1, 0, 296468)
    assert (a["owner"], a["criticality"], a["location"], a["site"]) == (
        "Billing", "High", ["DATACENTRE"], "Rapid7 Insight Agents")
    assert a["has_agent"] and a["id_sources"] == ["CSPRODUCT", "R7 Agent"]
    # An exception being applied is not an assessment.
    assert a["last_assessed"] == "2026-11-12T09:39:50.585Z"
    # The hardware id is where one_per_machine expects it.
    assert rapid7_assets._hardware_id(a) == "00000000-0042"


def test_without_location_tags_the_site_stands_in():
    a = rapid7_assets.from_console({**CONSOLE_RECORD, "ids": [], "history": []}, site="Demo Internal - Gateway")
    assert a["location"] == ["Demo Internal - Gateway"] and a["owner"] is None
    assert a["has_agent"] is False and a["last_assessed"] is None


def test_publish_scopes_merges_saves_and_records_the_trend():
    us = {**CONSOLE_RECORD, "id": 1, "hostName": "acme0758"}
    again = {**CONSOLE_RECORD, "id": 2, "history": [{"type": "SCAN", "date": "2026-11-12T08:00:00Z"}]}
    records = [rapid7_assets.from_console(r) for r in (CONSOLE_RECORD, again, us)]
    saved, trend = {}, []
    out = rapid7_assets.publish(records, [], ["acme0758"], lambda k, v: saved.update({k: v}),
                                trend.append)
    assert out == {"count": 1, "out_of_region_dropped": 1, "repeat_records_merged": 1}
    assert [a["host_name"] for a in saved["rapid7_assets"]] == ["acmeuk-lap-demo-731.acme.test"]
    assert trend == [saved["rapid7_assets"]]


def test_no_cloud_key_is_read_any_more():
    """One Rapid7 credential: the console's."""
    import inspect

    src = inspect.getsource(rapid7_assets)
    assert "secrets_store" not in src and "api_key" not in src and "insight.rapid7" not in src


def test_nothing_to_write_keeps_the_previous_cache():
    import pytest

    saved = {}
    with pytest.raises(ValueError):
        rapid7_assets.publish([], [], [], lambda k, v: saved.update({k: v}))
    assert saved == {}


def test_two_criticality_tags_read_as_the_higher():
    a = rapid7_assets.from_console(CONSOLE_RECORD, tags={"criticality": ["Medium", "High"]})
    b = rapid7_assets.from_console(CONSOLE_RECORD, tags={"criticality": ["Very High", "Low"]})
    assert (a["criticality"], b["criticality"]) == ("High", "Very High")
