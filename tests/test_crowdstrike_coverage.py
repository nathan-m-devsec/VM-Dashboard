"""CrowdStrike sensor coverage: a read-only reader, a cached
source on the VM half, a morning stage, and a column on the Coverage page.

The API client behind this has read scopes only. These tests pin that the
reader only ever asks for a token, reads hosts and revokes the token; that it
keeps no IPs; and that a machine without the credentials is told so rather
than failing the refresh."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.core import brief_facts
from app.jobs import morning

brief_facts._vm()
import crowdstrike as cs  # noqa: E402 - vm/ is on sys.path now
import server  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app/templates/vm/coverage.html").read_text(encoding="utf-8")


class Resp:
    def __init__(self, code, body=None):
        self.status_code = code
        self._body = body or {}

    def json(self):
        return self._body


def _device(i, **kw):
    return {"device_id": f"id{i}", "hostname": f"host{i}", "platform_name": "Windows",
            "product_type_desc": "Workstation", "os_version": "Windows 11", "agent_version": "7.20.1",
            "last_seen": "2026-11-19T06:00:00Z", "first_seen": "2025-01-01T00:00:00Z",
            "status": "normal", "reduced_functionality_mode": "no", "machine_domain": "corp.test",
            "local_ip": "10.0.0.9", "external_ip": "203.0.113.9", "mac_address": "aa-bb",
            "groups": ["g1"], **kw}


class FakeSession:
    """Records every call. The scroll returns `pages` of ids; details answer
    from `devices`."""

    def __init__(self, pages, devices, token_code=201, details_code=200):
        self.calls, self.pages, self.devices = [], list(pages), devices
        self.token_code, self.details_code = token_code, details_code

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def post(self, url, **kw):
        self.calls.append(("POST", url))
        if url.endswith("/oauth2/token"):
            return Resp(self.token_code, {"access_token": "t"} if self.token_code == 201 else {"errors": ["secret-echo"]})
        if url.endswith("/oauth2/revoke"):
            return Resp(200)
        if url.endswith("/devices/entities/devices/v2"):
            ids = kw["json"]["ids"]
            assert len(ids) <= cs.BATCH
            return Resp(self.details_code, {"resources": [self.devices[i] for i in ids]})
        raise AssertionError(f"unexpected POST {url}")

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        assert url.endswith("/devices/queries/devices-scroll/v1"), url
        ids, nxt = self.pages.pop(0)
        return Resp(200, {"resources": ids, "meta": {"pagination": {"offset": nxt}}})


@pytest.fixture
def creds(monkeypatch):
    monkeypatch.setattr(cs.secrets_store, "get", lambda svc, key: f"{svc}-{key}")


def _use(monkeypatch, sess):
    monkeypatch.setattr(cs.requests, "Session", lambda: sess)
    return sess


def test_the_reader_pages_batches_and_keeps_no_addresses(monkeypatch, creds):
    devices = {f"id{i}": _device(i) for i in range(150)}
    sess = _use(monkeypatch, FakeSession([([f"id{i}" for i in range(120)], "next"),
                                          ([f"id{i}" for i in range(120, 150)], None)], devices))
    hosts = cs.fetch_hosts()
    assert len(hosts) == 150
    assert set(hosts[0]) == set(cs.HOST_FIELDS) | {"groups"}
    assert not any(k in hosts[0] for k in ("local_ip", "external_ip", "mac_address", "device_id"))
    assert hosts[0]["groups"] == 1
    # Two scroll pages, two detail batches, and the token revoked at the end.
    assert [c for c in sess.calls if c[0] == "GET"] == [("GET", cs.BASE + "/devices/queries/devices-scroll/v1")] * 2
    assert sum(1 for c in sess.calls if c[1].endswith("/entities/devices/v2")) == 2
    assert sess.calls[-1] == ("POST", cs.BASE + "/oauth2/revoke")


def test_the_reader_only_touches_the_read_endpoints():
    import re
    src = (ROOT / "vm/crowdstrike.py").read_text(encoding="utf-8")
    urls = set(re.findall(r'\{BASE\}(/[\w/.-]+)', src))
    assert urls == {"/oauth2/token", "/oauth2/revoke", "/devices/queries/devices-scroll/v1",
                    "/devices/entities/devices/v2", "/discover/combined/hosts/v1",
                    "/discover/queries/hosts/v1"}
    # The intel calls go through _paged with the path as an argument.
    assert set(re.findall(r'_paged\(s, "(/[\w/.-]+)"', src)) == {"/intel/combined/reports/v1",
                                                                "/intel/combined/actors/v1"}


def test_the_token_is_revoked_even_when_a_read_fails(monkeypatch, creds):
    sess = _use(monkeypatch, FakeSession([(["id0"], None)], {"id0": _device(0)}, details_code=403))
    with pytest.raises(cs.CrowdStrikeError, match="Hosts read scope"):
        cs.fetch_hosts()
    assert sess.calls[-1][1].endswith("/oauth2/revoke")


def test_a_refused_sign_in_says_the_status_and_nothing_it_was_sent(monkeypatch, creds):
    _use(monkeypatch, FakeSession([], {}, token_code=401))
    with pytest.raises(cs.CrowdStrikeError) as err:
        cs.fetch_hosts()
    assert "401" in str(err.value) and "secret" not in str(err.value)


class FakeCache:
    def __init__(self, files=None):
        self.files = dict(files or {})

    def load(self, name):
        return self.files.get(name, (None, None))

    def save(self, name, data):
        self.files[name] = ("2026-11-19T07:00:00+00:00", data)
        return "2026-11-19T07:00:00+00:00"

    def age_seconds(self, at):
        return 60 if at else None


def test_the_refresh_needs_the_credentials(monkeypatch):
    monkeypatch.setattr(cs, "available", lambda: False)
    with pytest.raises(RuntimeError, match="not set up"):
        server._refresh_crowdstrike()


def test_a_pull_that_shrinks_the_estate_is_not_stored(monkeypatch):
    fake = FakeCache({cs.CACHE_KEY: ("old", [{"hostname": f"h{i}"} for i in range(100)])})
    monkeypatch.setattr(server, "cache", fake)
    monkeypatch.setattr(cs, "available", lambda: True)
    monkeypatch.setattr(cs, "fetch_hosts", lambda: [{"hostname": "h1"}] * 50)
    with pytest.raises(RuntimeError, match="kept the previous pull"):
        server._refresh_crowdstrike()
    assert fake.files[cs.CACHE_KEY][0] == "old"
    monkeypatch.setattr(cs, "fetch_hosts", lambda: [{"hostname": "h1"}] * 95)
    assert server._refresh_crowdstrike()["count"] == 95


def test_a_failed_discover_pull_keeps_the_sensors_and_warns(monkeypatch):
    fake = FakeCache()
    monkeypatch.setattr(server, "cache", fake)
    monkeypatch.setattr(cs, "available", lambda: True)
    monkeypatch.setattr(cs, "fetch_hosts", lambda: [{"hostname": "h1"}])

    def refused():
        raise cs.CrowdStrikeError("CrowdStrike refused the Discover asset list (HTTP 403)")
    monkeypatch.setattr(cs, "fetch_discover", refused)
    out = server._refresh_crowdstrike()
    assert out["count"] == 1 and "Discover not updated" in out["warning"]
    assert cs.CACHE_KEY in fake.files and cs.DISCOVER_KEY not in fake.files
    assert morning.warning("crowdstrike", out).startswith("Discover not updated")


def test_the_page_feed_drops_out_of_region_hosts(monkeypatch):
    import uk_scope
    fake = FakeCache({cs.CACHE_KEY: ("2026-11-19T07:00:00+00:00",
                                     [{"hostname": "UKLAP1"}, {"hostname": "acmena-1.corp"}]),
                      uk_scope.OUT_OF_REGION_KEY: ("x", ["ACMENA-1"])})
    monkeypatch.setattr(server, "cache", fake)
    monkeypatch.setattr(cs, "available", lambda: True)
    fake.files[cs.DISCOVER_KEY] = ("2026-11-20T07:00:00+00:00", {
        "unmanaged": [{"hostname": "UKSRV9", "seen_by": "ad"}, {"hostname": "acmena-1", "seen_by": "server"}],
        "workstation_only": 259, "unnamed": 4, "unsupported": 5250})
    body = server.app.test_client().get("/api/crowdstrike").get_json()
    assert [h["hostname"] for h in body["hosts"]] == ["UKLAP1"]
    assert body["out_of_region"] == 1 and body["connected"] is True
    # An older cache may still hold AD-only objects: counted, not listed.
    assert body["discover"]["unmanaged"] == []
    assert body["discover"]["ad_only"] == 1
    assert body["discover"]["unsupported"] == 5250 and body["discover"]["workstation_only"] == 259


def test_the_source_is_in_the_health_map_and_refresh_all():
    assert ("crowdstrike", "crowdstrike_hosts", "CrowdStrike sensors", False) in server.SOURCE_STATUS


def test_the_morning_stage_runs_with_the_other_vendor_pulls():
    keys = [k for k, _, _ in morning.STAGES]
    assert keys.index("manageengine") < keys.index("crowdstrike") < keys.index("inventory")


def test_a_machine_without_the_credentials_is_not_a_failed_refresh(monkeypatch):
    monkeypatch.setattr(cs, "available", lambda: False)
    called = []
    monkeypatch.setattr(morning, "_vm_refresh", lambda key: called.append(key))
    out = morning.APP_STAGES["crowdstrike"]()
    assert out == {"not_set_up": True} and not called
    assert morning.said("crowdstrike", out) == "not set up on this machine"
    assert morning.said("crowdstrike", {"count": 491}) == "491 hosts with a sensor"


def test_the_coverage_page_has_the_column_lenses_and_figures():
    for needle in ('id="refresh-cs"', "wireRefresh($('#refresh-cs'), 'crowdstrike'",
                   'value="nosensor"', 'value="csold"', 'id="k-nocs"', 'id="k-csold"', 'id="k-csonly"',
                   "vmGet('/api/crowdstrike')", "'Sensor version'", "case 'unseen': return !!notR7(a);"):
        assert needle in PAGE, needle
    # Old is relative to this estate, and the page says so.
    assert "<i>in this estate</i>" in PAGE


def test_connected_but_never_pulled_is_not_no_sensor():
    """Connected, restarted, not yet refreshed: no machine may read "No
    sensor", since some of them run Falcon."""
    states = PAGE[PAGE.index("function csState(a)"):PAGE.index("const csWeak")]
    assert states.index("if (!csAt) return 'nopull';") < states.index("if (!c) return dsOf(a) ? 'found'")
    # Drawn as "not known yet", never as the red "missing" mark.
    assert "nopull: ['wait', 'Not pulled yet'," in PAGE
    assert "not pulled yet: press Refresh CrowdStrike" in PAGE


class DiscoverSession(FakeSession):
    def __init__(self, pages, unsupported=5250):
        super().__init__([], {})
        self.dpages, self.unsupported, self.params = list(pages), unsupported, []

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        self.params.append(kw.get("params") or {})
        if url.endswith("/discover/combined/hosts/v1"):
            rows, nxt = self.dpages.pop(0)
            return Resp(200, {"resources": rows, "meta": {"pagination": {"after": nxt}}})
        assert url.endswith("/discover/queries/hosts/v1"), url
        return Resp(200, {"resources": ["x"], "meta": {"pagination": {"total": self.unsupported}}})


def _asset(name, **kw):
    return {"hostname": name, "entity_type": "unmanaged", "data_providers": ["Falcon passive discovery"],
            "discoverer_product_type_descs": ["Workstation"], "current_local_ip": "10.1.1.1",
            "local_ip_addresses": ["10.1.1.1"], "mac_addresses": ["aa"], "system_serial_number": "S1",
            "discoverer_hostnames": ["SOMEONES-LAPTOP"], "os_version": None,
            "system_manufacturer": "VMware, Inc.", "last_seen_timestamp": "2026-11-19T06:00:00Z", **kw}


def test_discover_keeps_only_machines_with_evidence_they_are_ours(monkeypatch, creds):
    """Phones, TVs, printers and laptop-only sightings (home Wi-Fi) are
    counted; server sightings are kept. An AD object with no other sign of
    life is counted, not kept (those are not live);
    one a server also sees is kept, as seen by our servers."""
    sess = _use(monkeypatch, DiscoverSession([
        ([_asset("ADSRV1", data_providers=["Active Directory"], discoverer_product_type_descs=[]),
          _asset("VM7", discoverer_product_type_descs=["Server"]),
          _asset("ADSRV2", data_providers=["Active Directory"], discoverer_product_type_descs=["Server"])], "more"),
        ([_asset("RT-AX88U"), _asset(None, discoverer_product_type_descs=["Domain Controller"])], None)]))
    found = cs.fetch_discover()
    assert [(d["hostname"], d["seen_by"]) for d in found["unmanaged"]] == [("VM7", "server"), ("ADSRV2", "server")]
    assert found["ad_only"] == 1
    assert found["workstation_only"] == 1 and found["unnamed"] == 1 and found["unsupported"] == 5250
    kept = found["unmanaged"][0]
    assert set(kept) == set(cs.DISCOVER_FIELDS) | {"seen_by"}
    for leak in ("current_local_ip", "local_ip_addresses", "mac_addresses", "system_serial_number",
                 "discoverer_hostnames"):
        assert leak not in kept
    assert all(p.get("filter") for p in sess.params)      # the API refuses an unfiltered list
    assert sess.calls[-1][1].endswith("/oauth2/revoke")


def test_the_page_lists_what_crowdstrike_found_and_only_counts_the_noise():
    for needle in ('id="k-csfound"', 'value="found"', "case 'found': return !!dsOf(a) && !csOf(a);",
                   "ds_only: true, ds: d", "found: 'No sensor (found on the network)'", "phones, printers and TVs",
                   "if (!c) return dsOf(a) ? 'found' : csWants(a) ? 'none' : a.os ? 'notin' : 'noos';"):
        assert needle in PAGE, needle



# --- Falcon Intelligence: titles and links only ---

class IntelSession(FakeSession):
    def __init__(self, reports, actors):
        super().__init__([], {})
        self.data = {"/intel/combined/reports/v1": reports, "/intel/combined/actors/v1": actors}
        self.params = []

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        self.params.append(kw.get("params") or {})
        path = url[len(cs.BASE):]
        rows = self.data[path]
        off = kw["params"]["offset"]
        return Resp(200, {"resources": rows[off:off + 500], "meta": {"pagination": {"total": len(rows)}}})


def _tagged(*values):
    return [{"id": i, "slug": v.lower(), "value": v} for i, v in enumerate(values)]


def test_intel_keeps_titles_links_and_tags_never_crowdstrikes_text(monkeypatch, creds):
    reports = [{"id": 7, "name": "Weekly report CVE-2026-1111", "url": "https://falcon.eu-1.crowdstrike.com/r/7",
                "created_date": 1763510400, "short_description": "LICENSED TEXT", "description": "LICENSED",
                "type": {"name": "Periodic Report"}, "actors": [{"name": "FANCY BEAR"}],
                "target_countries": _tagged("United Kingdom"), "target_industries": _tagged("Education"),
                "tags": _tagged("cve-2026-2222")}]
    actors = [{"name": "UK MANUFACTURING ACTOR", "url": "https://falcon.eu-1.crowdstrike.com/a/1", "active": True,
               "last_activity_date": 1763510400, "short_description": "LICENSED", "description": "LICENSED",
               "animal_classifier": "BEAR", "motivations": _tagged("State-Sponsored"), "origins": _tagged("Russia"),
               "target_countries": _tagged("United Kingdom", "Germany"), "target_industries": _tagged("Education", "Media")},
              {"name": "ELSEWHERE", "target_countries": _tagged("Brazil"), "target_industries": _tagged("Education")}]
    sess = _use(monkeypatch, IntelSession(reports, actors))
    out = cs.fetch_intel()
    assert "LICENSED" not in repr(out)
    r = out["reports"][0]
    assert r["cves"] == ["CVE-2026-1111", "CVE-2026-2222"] and r["created"].startswith("2025-11-19")
    assert [a["name"] for a in out["actors"]] == ["UK MANUFACTURING ACTOR"]
    assert out["actors"][0]["home"] == ["United Kingdom"] and out["actors"][0]["near"] == ["Education"]
    assert sess.calls[-1][1].endswith("/oauth2/revoke")


def test_a_report_becomes_an_intel_item_with_our_summary():
    from app.collectors.crowdstrike_reports import CrowdStrikeReportsCollector

    off = CrowdStrikeReportsCollector(stored={})
    assert off.enabled is False
    c = CrowdStrikeReportsCollector(stored={"reports": [
        {"id": "7", "name": "Weekly report", "url": "https://falcon.eu-1.crowdstrike.com/r/7",
         "created": "2026-11-19T00:00:00+00:00", "type": "Periodic Report", "actors": ["FANCY BEAR"],
         "countries": ["United Kingdom", "France"], "industries": ["Education"], "cves": []}]})
    assert c.enabled and c.lane == "situational"
    (item,) = c.fetch()
    assert item.external_id == "cs-report-7" and item.title == "CrowdStrike: Weekly report"
    assert item.url.startswith("https://falcon.eu-1.crowdstrike.com/")
    assert "FANCY BEAR" in item.summary and "United Kingdom" in item.summary
    assert "title and link only" in item.summary and item.cve_id is None


def test_the_actor_list_puts_orgs_industries_and_active_actors_first(monkeypatch):
    from app.routes import intel as intel_routes

    fake = FakeCache({cs.INTEL_KEY: ("2026-11-20T07:00:00+00:00", {"reports": [{}, {}], "days": 90, "actors": [
        {"name": "old-near", "near": ["Education"], "active": True, "last_activity": "2024-01-01"},
        {"name": "far", "near": [], "active": True, "last_activity": "2026-11-01"},
        {"name": "new-near", "near": ["Healthcare"], "active": True, "last_activity": "2026-10-01"},
        {"name": "inactive-near", "near": ["Education"], "active": False, "last_activity": "2026-11-10"}]})})
    monkeypatch.setattr("app.core.brief_facts._vm", lambda: (fake, None))
    monkeypatch.setattr(cs, "available", lambda: True)
    out = intel_routes.crowdstrike_actors()
    assert [a["name"] for a in out["actors"]] == ["new-near", "old-near", "inactive-near", "far"]
    assert out["near"] == 3 and out["reports"] == 2


def test_an_intel_failure_is_a_warning_alongside_discovers(monkeypatch):
    fake = FakeCache()
    monkeypatch.setattr(server, "cache", fake)
    monkeypatch.setattr(cs, "available", lambda: True)
    monkeypatch.setattr(cs, "fetch_hosts", lambda: [{"hostname": "h1"}])

    def refused():
        raise cs.CrowdStrikeError("CrowdStrike refused it (HTTP 403)")
    monkeypatch.setattr(cs, "fetch_discover", refused)
    monkeypatch.setattr(cs, "fetch_intel", refused)
    out = server._refresh_crowdstrike()
    assert out["warning"].startswith("Discover not updated") and "; Intel not updated" in out["warning"]
    assert cs.CACHE_KEY in fake.files


def test_the_intel_page_shows_the_actors_tile():
    page = (ROOT / "app/templates/intel.html").read_text(encoding="utf-8")
    for needle in ('id="t-actors"', "api('/api/intel/crowdstrike-actors')", "loadActors();",
                   "never CrowdStrike's text", 'id="aall"'):
        assert needle in page, needle
