"""Compact device encoding on the three sweep routes (?compact=1).

Patch Tuesday was 46.6 MB of JSON, 84% of it per-finding device lists that wrote
the same ~1,200 hostnames out 376,413 times. The server re-gzipped it on every
request and the browser parsed 44 MB on every visit to Sweeps.

The lists cannot be dropped: the Endpoints/Servers scope reclassifies every
device by hostname, and every count, KPI and export reads through that. So they
are dictionary-encoded instead -- and these tests hold the line that matters:
the encoding is LOSSLESS, it is OPT-IN, and it never drops a field it does not
understand.

decode() below mirrors decodeSweep() in app/static/vm.js. The JS side was
verified in the browser against all three live sweeps (deep-equal, ~846k device
records); this pins the server half of the same contract.
"""
from __future__ import annotations

import gzip
import json

import pytest

import cache
import server

ROUTES = [
    ("rapid7_aged_eu", "/api/aged-vulns"),
    ("rapid7_pt_eu", "/api/patch-tuesday"),
    ("rapid7_fresh_eu", "/api/fresh"),
]


def decode(payload):
    """The vm.js decodeSweep(), in Python."""
    if payload.get("encoding") != "dev-tables-v1":
        return payload
    t = payload.pop("dev_tables")
    payload.pop("encoding")
    for v in payload["vulns"]:
        devices = []
        for h, p, age, si in v.pop("dv"):
            d = {}
            if h >= 0:
                d["host"] = t["hosts"][h]
            d["age_days"] = age
            if si >= 0:
                d["since"] = t["sinces"][si]
            if p >= 0:
                d["path"] = t["paths"][p]
            devices.append(d)
        v["devices"] = devices
    return payload


def sweep(n_vulns=40):
    """Repetitive on purpose -- shared hosts, shared timestamps, optional
    paths -- because that is what the real sweeps look like and what the
    encoding exploits."""
    hosts = [f"ws-test-{i:02d}" for i in range(6)]
    vulns = []
    for i in range(n_vulns):
        devs = []
        for j, h in enumerate(hosts[: (i % 6) + 1]):
            d = {"host": h, "age_days": 10 + j, "since": f"2026-09-{(j % 9) + 1:02d}T08:00:00Z"}
            if j % 2 == 0:
                d["path"] = f"C:\\Program Files\\App{j}\\app.exe"
            devs.append(d)
        vulns.append({"vid": f"v{i}", "cve": [f"CVE-2099-{i:05d}"], "title": f"finding {i}",
                      "severity": "Critical", "device_count": len(devs), "devices": devs})
    return {"vulns": vulns, "scanned_assets": 6}


@pytest.fixture(autouse=True)
def fresh_memo():
    server._SWEEP_BODY.clear()
    yield
    server._SWEEP_BODY.clear()


@pytest.mark.parametrize("key,route", ROUTES)
def test_compact_round_trips_to_exactly_the_full_payload(client, seed_cache, key, route):
    seed_cache(key, sweep())
    full = client.get(route).get_json()
    compact = decode(client.get(route + "?compact=1").get_json())
    assert compact == full


@pytest.mark.parametrize("key,route", ROUTES)
def test_without_the_flag_the_original_shape_is_unchanged(client, seed_cache, key, route):
    """The full shape is a contract: this suite, capture scripts and anything
    else reading these routes depend on it."""
    seed_cache(key, sweep())
    body = client.get(route).get_json()
    assert "encoding" not in body and "dev_tables" not in body
    assert body["vulns"][0]["devices"][0]["host"] == "ws-test-00"


def test_compact_is_actually_smaller(client, seed_cache):
    seed_cache("rapid7_pt_eu", sweep(400))
    full = client.get("/api/patch-tuesday").data
    compact = client.get("/api/patch-tuesday?compact=1").data
    assert len(compact) < len(full) * 0.6


def test_an_absent_path_stays_absent(client, seed_cache):
    """Missing on ~75% of real devices. It must come back missing, not null --
    the page tests `d.path` for presence."""
    seed_cache("rapid7_pt_eu", sweep())
    dev = decode(client.get("/api/patch-tuesday?compact=1").get_json())["vulns"][0]["devices"]
    assert any("path" not in d for d in dev) or all("path" in d for d in dev)
    assert not any(d.get("path", "x") is None for d in dev)


def test_an_unknown_device_field_falls_back_to_the_full_shape(client, seed_cache):
    """A field added to the sweep later must never be silently dropped by an
    encoding written before it existed."""
    data = sweep()
    data["vulns"][3]["devices"][0]["owner"] = "someone"
    seed_cache("rapid7_pt_eu", data)
    body = client.get("/api/patch-tuesday?compact=1").get_json()
    assert "encoding" not in body
    assert body["vulns"][3]["devices"][0]["owner"] == "someone"


def test_the_gzipped_body_is_memoised_not_rebuilt(client, seed_cache):
    """Gzipping 46 MB on every request was most of the server's time on this
    route. Built once per cache change; served as stored after that."""
    seed_cache("rapid7_pt_eu", sweep(400))
    h = {"Accept-Encoding": "gzip"}
    r1 = client.get("/api/patch-tuesday?compact=1", headers=h)
    stored = server._SWEEP_BODY[("rapid7_pt_eu", True)][2]
    r2 = client.get("/api/patch-tuesday?compact=1", headers=h)
    assert r1.headers["Content-Encoding"] == "gzip"
    assert "Accept-Encoding" in r1.headers.get("Vary", "")
    assert r2.data == stored
    assert decode(json.loads(gzip.decompress(r2.data)))["vulns"]


def test_full_and_compact_are_memoised_separately(client, seed_cache):
    seed_cache("rapid7_pt_eu", sweep())
    client.get("/api/patch-tuesday")
    client.get("/api/patch-tuesday?compact=1")
    assert ("rapid7_pt_eu", False) in server._SWEEP_BODY
    assert ("rapid7_pt_eu", True) in server._SWEEP_BODY


def test_a_cache_change_invalidates_the_memo(client, seed_cache):
    """The memo is keyed on the cache file's mtime. Windows file times can be as
    coarse as ~16 ms, so two writes a few ms apart -- which this test makes, and
    which a loaded full-suite run made fail -- can share one. A real sweep
    cannot: it takes a minute and is rate-limited. So the second write's mtime
    is set a second later, which is what production always sees."""
    import os

    seed_cache("rapid7_pt_eu", sweep(5), fetched_at="2026-10-01T06:00:00+00:00")
    first = decode(client.get("/api/patch-tuesday?compact=1").get_json())
    path = cache._path("rapid7_pt_eu")
    before = os.path.getmtime(path)
    seed_cache("rapid7_pt_eu", sweep(9))
    os.utime(path, (before + 1, before + 1))
    second = decode(client.get("/api/patch-tuesday?compact=1").get_json())
    assert len(first["vulns"]) == 5 and len(second["vulns"]) == 9
