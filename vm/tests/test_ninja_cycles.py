"""NinjaOne patch cycles: the schedule from the policy's name,
the cycle from the install history, and a failed read never costing the pull.
Shapes are the real API's, with made-up names."""
import datetime as dt

import pytest

import cache
import ninja_cycles as nc
import ninja_patches
import server

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 11, 17, 12, tzinfo=UTC)          # Patch Tuesday was 10 Nov


def _at(y, m, d, h=10):
    return dt.datetime(y, m, d, h, tzinfo=UTC).timestamp()


POLICIES = [
    {"id": 2, "name": "UK - Windows Workstations Policy", "nodeClass": "WINDOWS_WORKSTATION", "parentPolicyId": None},
    {"id": 51, "name": "UK - Windows Servers (Sunday Night & Reboot) (Child)", "nodeClass": "WINDOWS_SERVER",
     "parentPolicyId": 37},
    {"id": 58, "name": "UK - Windows Workstations Policy Patching Disabled", "nodeClass": "WINDOWS_WORKSTATION"},
    {"id": 1, "name": "UK - Windows Server Policy (Offline)", "nodeClass": "WINDOWS_SERVER"},
]


def _dev(i, name, cls="WINDOWS_WORKSTATION", role=2, policy=None, seen=NOW.timestamp(), offline=False):
    return {"id": i, "systemName": name, "nodeClass": cls, "rolePolicyId": role, "policyId": policy,
            "lastContact": seen, "offline": offline}


DEVICES = [
    _dev(1, "WS-THIS"),                                    # patched this cycle
    _dev(2, "WS-LAST"),                                    # last cycle only
    _dev(3, "WS-NONE"),                                    # neither, seen today -> flagged
    _dev(4, "WS-GONE", seen=_at(2026, 9, 1)),              # neither, not seen lately -> counted, not flagged
    _dev(5, "WS-OFF", role=58),                            # patching disabled
    _dev(6, "SRV-SUN", cls="WINDOWS_SERVER", role=1, policy=51),
    _dev(7, "SRV-PARK", cls="WINDOWS_SERVER", role=1),     # offline policy
    _dev(8, "SRV-ON-WS", cls="WINDOWS_SERVER", role=1, policy=2),
]

INSTALLS = [
    {"deviceId": 1, "status": "INSTALLED", "installedAt": _at(2026, 11, 11, 9)},
    {"deviceId": 1, "status": "INSTALLED", "installedAt": _at(2026, 11, 11, 9)},
    {"deviceId": 2, "status": "INSTALLED", "installedAt": _at(2026, 10, 21, 9)},
    {"deviceId": 6, "status": "INSTALLED", "installedAt": _at(2026, 11, 16, 2)},
    {"deviceId": 8, "status": "INSTALLED", "installedAt": _at(2026, 11, 12, 9)},
    {"deviceId": 99, "status": "INSTALLED", "installedAt": _at(2026, 11, 11, 9)},   # out of scope
    {"deviceId": 3, "status": "FAILED", "installedAt": _at(2026, 11, 11, 9)},       # not an install
]
for _r in INSTALLS:
    _r.update(type="SECURITY_UPDATES", name="2026-11 Cumulative Update (KB5130001)", kbNumber="KB5130001")
# Daily Defender definitions and the removal tool are not the cycle.
NOISE = [
    {"deviceId": 3, "status": "INSTALLED", "installedAt": _at(2026, 11, 14, 3), "type": "DEFINITION_UPDATES",
     "name": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", "kbNumber": "KB2267602"},
    {"deviceId": 3, "status": "INSTALLED", "installedAt": _at(2026, 11, 12, 3), "type": "UNKNOWN",
     "name": "Windows Malicious Software Removal Tool x64 (KB890830)", "kbNumber": "KB890830"},
]


class Fake:
    def __init__(self):
        self.calls = []

    def get(self, path, params):
        self.calls.append((path, params))
        assert path == "/v2/policies"
        return POLICIES

    def all_query(self, path, params, cap):
        self.calls.append((path, params))
        assert path == "/v2/queries/os-patch-installs" and cap == nc.INSTALL_PAGES
        return INSTALLS + NOISE


@pytest.mark.parametrize("today, this, prev", [
    (dt.date(2026, 11, 17), dt.date(2026, 11, 10), dt.date(2026, 10, 13)),
    (dt.date(2026, 11, 10), dt.date(2026, 11, 10), dt.date(2026, 10, 13)),   # the day itself starts it
    (dt.date(2026, 11, 9), dt.date(2026, 10, 13), dt.date(2026, 9, 8)),
    (dt.date(2027, 1, 5), dt.date(2026, 12, 8), dt.date(2026, 11, 10)),     # across the year
    (dt.date(2027, 2, 10), dt.date(2027, 2, 9), dt.date(2027, 1, 12)),
])
def test_a_cycle_runs_from_one_patch_tuesday_to_the_next(today, this, prev):
    assert nc.cycle_starts(today) == (this, prev)


@pytest.mark.parametrize("name, kind, sched", [
    ("UK - Windows Servers (Sunday Night & Reboot) (Child)", "live", "Sunday night, reboots"),
    ("UK - Windows Server Policy (Daily & Reboot) (Parent)", "live", "Daily, reboots"),
    ("UK - Windows Workstations Policy", "live", None),
    ("UK - Windows Workstations Policy Patching Disabled", "disabled", None),
    ("UK - Windows Server Policy (Offline)", "offline", None),
    ("Linux Patch Test", "test", None),
    ("UK - Apple Policy Test", "test", None),
])
def test_the_schedule_and_kind_come_from_the_name(name, kind, sched):
    assert nc.kind(name) == kind and nc.schedule(name) == sched


def test_the_read_asks_for_two_cycles_of_installs_for_in_scope_devices():
    f = Fake()
    out = nc.read(f.get, f.all_query, DEVICES, now=NOW, counts=ninja_patches._is_os_update)
    assert ("/v2/queries/os-patch-installs", {"status": "INSTALLED", "installedAfter": "2026-10-13"}) in f.calls
    assert out["since"] == "2026-10-13" and out["read"] == len(INSTALLS) + 2 and out["short"] is False
    assert out["counted"] == 5
    d = {x["name"]: x for x in out["devices"]}
    assert d["WS-THIS"]["days"] == ["2026-11-11"]
    assert d["WS-NONE"]["days"] == []          # a failure, a definition update and the removal tool: not patched
    assert d["SRV-SUN"]["policy_id"] == 51 and d["SRV-SUN"]["override"] is True
    assert d["WS-THIS"]["policy_id"] == 2 and d["WS-THIS"]["override"] is False
    pols = {p["id"]: p for p in out["policies"]}
    assert pols[51]["schedule"] == "Sunday night, reboots"
    assert pols[51]["usual"] == {"day": "Mon", "hour": 2}                    # Sunday night = Monday 02:00
    assert pols[2]["usual"] == {"day": "Wed", "hour": 9}                     # 2 of 3 on a Wednesday, all at 09:00
    assert pols[58]["usual"] is None


def test_a_usual_day_or_hour_needs_most_installs_behind_it():
    spread = {(i, dt.date(2026, 11, 10 + i), wd, 2) for i, wd in enumerate(["Tue", "Wed", "Thu", "Fri"])}
    assert nc._usual(spread) == {"hour": 2}                                  # any night, always 02:00
    many = {(1, dt.date(2026, 11, 11), "Wed", h) for h in range(8, 20)}       # one device, one day
    assert nc._usual(many)["day"] == "Wed" and "hour" not in nc._usual(many)
    dated = {(i, dt.date(2026, 11, 11), "Wed", None) for i in range(5)} | {(9, dt.date(2026, 11, 11), "Wed", 10)}
    assert nc._usual(dated) == {"day": "Wed", "hour": 10}                    # dated-only records do not make it midnight


def test_the_summary_counts_each_cycle_and_flags_what_needs_a_look():
    f = Fake()
    s = nc.summary(nc.read(f.get, f.all_query, DEVICES, now=NOW, counts=ninja_patches._is_os_update), now=NOW)
    assert (s["patch_tuesday"], s["previous"]) == ("2026-11-10", "2026-10-13")
    ws = next(p for p in s["policies"] if p["id"] == 2)
    assert (ws["members"], ws["this"], ws["last"], ws["neither"]) == (5, 2, 1, 1)    # WS-GONE is not seen lately
    assert ws["classes"] == {"Windows workstation": 4, "Windows server": 1}
    assert ws["waves"] == [{"date": "2026-11-11", "devices": 1}, {"date": "2026-11-12", "devices": 1}]
    why = {f["name"]: f["reason"] for f in s["flags"]}
    assert why == {
        "WS-OFF": "Patching disabled",
        "SRV-PARK": "Offline policy: not patched",
        "SRV-ON-WS": "Windows server on a Windows workstation policy",
        "WS-NONE": "No installs since 13 Oct",
    }
    assert [p["kind"] for p in s["policies"]][:2] == ["live", "live"]          # live first, held back last
    assert s["policies"][-1]["kind"] in ("offline", "disabled")
    assert s["flags"][-1]["name"] == "WS-NONE"                                  # policy problems before quiet devices


def test_a_failed_cycle_read_keeps_the_patch_pull(monkeypatch):
    monkeypatch.setattr(ninja_patches, "_orgs", lambda h: {})
    monkeypatch.setattr(ninja_patches, "_all_devices", lambda h: DEVICES[:1])
    monkeypatch.setattr(ninja_patches, "_all_query", lambda h, path, params=None, page=1000, cap=100: [])

    def boom(*a, **k):
        raise RuntimeError("policies 503")
    monkeypatch.setattr(nc, "read", boom)
    records, identities, out_of_region, cycles = ninja_patches._build({})
    assert len(identities) == 1 and cycles["devices"] == [] and "policies 503" in cycles["problem"]


def test_the_refresh_keeps_the_last_good_cycles_and_the_route_serves_them(monkeypatch, client):
    assert client.get("/api/ninja-cycles").get_json()["cycles"] is None           # empty before a pull
    f = Fake()
    good = nc.read(f.get, f.all_query, DEVICES, now=NOW, counts=ninja_patches._is_os_update)
    monkeypatch.setattr(server, "fetch_ninja_inventory", lambda: ([], [], [], good))
    server._refresh_ninja()
    body = client.get("/api/ninja-cycles").get_json()
    assert body["cycles"]["devices"] == len(DEVICES) and body["problem"] is None
    first_at = body["fetched_at"]

    monkeypatch.setattr(server, "fetch_ninja_inventory",
                        lambda: ([], [], [], {"problem": "HTTPError: 500", "devices": [], "policies": []}))
    server._refresh_ninja()
    body = client.get("/api/ninja-cycles").get_json()
    assert body["cycles"]["devices"] == len(DEVICES)                            # kept
    assert body["problem"] == "HTTPError: 500" and body["fetched_at"] == first_at
    assert cache.load("ninja_cycles")[1]["kept_from"] == first_at
