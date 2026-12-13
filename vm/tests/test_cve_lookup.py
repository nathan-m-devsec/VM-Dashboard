"""The top-bar CVE search: "is Rapid7 reporting this?" (cve_lookup.py).

What these hold the line on is the HONESTY of the answer, because that is the
whole value of the tool:
  - absent from the sweep never reads as clean;
  - "Rapid7 has no check" never reads as "checked, not found";
  - aged and fresh overlap, so their hosts are merged, never summed;
  - UK & Ireland only, the same rule as every other page;
  - a console that cannot be reached says so, once, quickly.

Live tests use a fake console: no network, no credentials.
"""
from __future__ import annotations

import pytest
import requests

import cache
import cve_lookup
import rapid7_console
import uk_scope

FETCH = {"X-Requested-With": "fetch"}


@pytest.fixture(autouse=True)
def fresh_state():
    cve_lookup._memo.clear()
    cve_lookup._unreachable_until = 0.0
    yield
    cve_lookup._memo.clear()
    cve_lookup._unreachable_until = 0.0


def vuln(vid, cves, hosts, device_count=None, **kw):
    return {"vid": vid, "cve": cves, "title": kw.get("title", vid), "severity": "Critical",
            "cvss": 10.0, "exploited": kw.get("exploited", False), "malware": False,
            "device_count": len(hosts) if device_count is None else device_count,
            "devices": [{"host": h, "age_days": a, "since": "2026-01-01T00:00:00Z"} for h, a in hosts]}


# --------------------------------------------------------------- extraction

def test_ids_are_picked_out_of_any_pasted_text():
    text = ("Advisory: cve-2021-44228 (Log4Shell) and CVE-2021-45046; see also "
            "CVE-2021-44228 again, and CVE-2024-1234567.")
    assert cve_lookup.extract_cves(text) == ["CVE-2021-44228", "CVE-2021-45046", "CVE-2024-1234567"]


def test_a_list_works_as_well_as_a_string():
    assert cve_lookup.extract_cves(["CVE-2020-0001", "junk", "CVE-2020-0002"]) == [
        "CVE-2020-0001", "CVE-2020-0002"]


# -------------------------------------------------------------------- sweep

def test_aged_and_fresh_overlap_so_hosts_are_merged_not_summed(seed_cache):
    """A finding 90-365 days old is in BOTH sweeps. Summing device counts would
    double it; the answer is the union of hosts."""
    seed_cache("rapid7_aged_eu", {"vulns": [vuln("log4j", ["CVE-2021-44228"], [("a", 400), ("b", 200)])]})
    seed_cache("rapid7_fresh_eu", {"vulns": [vuln("log4j", ["CVE-2021-44228"], [("b", 200), ("c", 10)])]})
    r = cve_lookup.sweep_lookup(["CVE-2021-44228"])["results"][0]
    assert r["state"] == "reported"
    assert r["host_count"] == 3 and not r["at_least"]
    assert [h["host"] for h in r["hosts"]] == ["a", "b", "c"]       # oldest first


def test_a_capped_device_list_reports_a_floor_not_the_sample(seed_cache):
    """The sweep stores at most 200 devices per finding; device_count is the
    true total. Reporting the sample's length would understate a widespread
    finding, and that is the one that matters most."""
    seed_cache("rapid7_aged_eu", {"vulns": [vuln("v", ["CVE-2020-1111"], [("a", 100), ("b", 100)],
                                                 device_count=350)]})
    seed_cache("rapid7_fresh_eu", {"vulns": []})
    r = cve_lookup.sweep_lookup(["CVE-2020-1111"])["results"][0]
    assert r["host_count"] == 350 and r["at_least"]
    assert r["checks"][0]["host_count"] == 350 and r["checks"][0]["at_least"]


def test_out_of_region_hosts_are_excluded(seed_cache):
    seed_cache(uk_scope.OUT_OF_REGION_KEY, ["us-box-01"])
    seed_cache("rapid7_aged_eu", {"vulns": [vuln("v", ["CVE-2020-2222"],
                                                 [("US-BOX-01.acme.test", 300), ("uk-box-01", 300)])]})
    seed_cache("rapid7_fresh_eu", {"vulns": []})
    r = cve_lookup.sweep_lookup(["CVE-2020-2222"])["results"][0]
    assert r["host_count"] == 1
    assert [h["host"] for h in r["hosts"]] == ["uk-box-01"]


def test_a_finding_only_on_foreign_hosts_is_not_reported(seed_cache):
    seed_cache(uk_scope.OUT_OF_REGION_KEY, ["us-box-01"])
    seed_cache("rapid7_aged_eu", {"vulns": [vuln("v", ["CVE-2020-3333"], [("us-box-01", 300)])]})
    seed_cache("rapid7_fresh_eu", {"vulns": []})
    assert cve_lookup.sweep_lookup(["CVE-2020-3333"])["results"][0]["state"] == "not_in_sweep"


def test_absent_from_the_sweep_is_not_in_sweep_never_clean(seed_cache):
    seed_cache("rapid7_aged_eu", {"vulns": []})
    seed_cache("rapid7_fresh_eu", {"vulns": []})
    r = cve_lookup.sweep_lookup(["CVE-2099-0001"])["results"][0]
    assert r["state"] == "not_in_sweep"
    assert r["host_count"] == 0


def test_with_no_sweep_cached_the_answer_says_so():
    out = cve_lookup.sweep_lookup(["CVE-2021-44228"])
    assert out["results"][0]["state"] == "no_sweep"
    assert out["swept_at"] is None and set(out["missing"]) == {"aged", "fresh"}


def test_the_answer_is_dated_by_the_older_sweep(seed_cache):
    seed_cache("rapid7_aged_eu", {"vulns": []}, fetched_at="2026-10-02T07:44:00+00:00")
    seed_cache("rapid7_fresh_eu", {"vulns": []}, fetched_at="2026-10-02T07:49:00+00:00")
    assert cve_lookup.sweep_lookup(["CVE-2021-44228"])["swept_at"] == "2026-10-02T07:44:00+00:00"


# ------------------------------------------------------------------- route

def test_the_route_needs_the_csrf_header(client):
    assert client.post("/api/cve-lookup", json={"cves": "CVE-2021-44228"}).status_code == 403


def test_no_cve_ids_is_a_400_with_a_reason(client):
    r = client.post("/api/cve-lookup", json={"cves": "log4shell please"}, headers=FETCH)
    assert r.status_code == 400 and "No CVE IDs" in r.get_json()["error"]


def test_an_unknown_source_is_refused(client):
    r = client.post("/api/cve-lookup", json={"cves": "CVE-2021-44228", "source": "guess"}, headers=FETCH)
    assert r.status_code == 400


def test_a_long_paste_is_cut_and_says_so(client, seed_cache):
    seed_cache("rapid7_aged_eu", {"vulns": []})
    seed_cache("rapid7_fresh_eu", {"vulns": []})
    ids = " ".join(f"CVE-2020-{i:05d}" for i in range(60))
    body = client.post("/api/cve-lookup", json={"cves": ids}, headers=FETCH).get_json()
    assert body["requested"] == 60 and body["checked"] == cve_lookup.MAX_CVES
    assert len(body["results"]) == cve_lookup.MAX_CVES


# -------------------------------------------------------------------- live

class FakeResponse:
    def __init__(self, payload, status=200):
        self._p, self.status_code = payload, status

    def json(self):
        return self._p

    def raise_for_status(self):
        if self.status_code >= 400:
            err = requests.exceptions.HTTPError(f"HTTP {self.status_code}")
            err.response = self
            raise err


class FakeConsole:
    """Answers the three calls live_lookup makes, from a small table."""

    def __init__(self, assets=None, checks=None, vuln_assets=None, fail=None, status=200):
        self.assets = assets or {}               # asset id -> host name
        self.checks = checks or []               # vulnerability ids
        self.vuln_assets = vuln_assets or {}     # vid -> [asset ids]
        self.fail, self.status, self.calls = fail, status, 0

    def post(self, url, **kw):
        self.calls += 1
        if self.fail:
            raise self.fail
        if self.status != 200:
            return FakeResponse({}, self.status)
        res = [{"id": i, "hostName": h} for i, h in self.assets.items()]
        return FakeResponse({"resources": res, "page": {"totalPages": 1}})

    def get(self, url, params=None, **kw):
        self.calls += 1
        if url.endswith("/vulnerability_checks"):
            return FakeResponse({"resources": [{"vulnerability": v} for v in self.checks],
                                 "page": {"totalPages": 1}})
        vid = url.split("/vulnerabilities/")[1].split("/")[0]
        return FakeResponse({"resources": self.vuln_assets.get(vid, [])})


@pytest.fixture
def console(monkeypatch):
    def make(**kw):
        fake = FakeConsole(**kw)
        monkeypatch.setattr(rapid7_console, "_g", lambda s, url, **k: s.get(url, **k))
        monkeypatch.setattr(rapid7_console, "_vuln_meta",
                            lambda s, api, vid: {"title": f"Title {vid}", "severity": "Critical",
                                                 "cvss": 9.8, "exploited": True, "malware": False})
        return fake
    return make


def ask(fake, cve="CVE-2021-44228"):
    return cve_lookup.live_lookup(cve, client=(fake, "https://console.test/api/3"))


def test_live_reported_names_hosts_and_the_check_that_fired(console):
    fake = console(assets={1: "uk-a.acme.test", 2: "uk-b"}, checks=["log4j-core", "solr"],
                   vuln_assets={"log4j-core": [1, 2], "solr": []})
    r = ask(fake)
    assert r["state"] == "reported" and r["host_count"] == 2
    assert [c["vid"] for c in r["checks"]] == ["log4j-core"]       # solr fired nowhere
    assert r["checks"][0]["host_count"] == 2
    assert {h["host"] for h in r["hosts"]} == {"uk-a.acme.test", "uk-b"}


def test_live_applies_the_uk_scope_and_says_what_it_dropped(console, seed_cache):
    seed_cache(uk_scope.OUT_OF_REGION_KEY, ["us-core-dmz-01"])
    fake = console(assets={1: "US-CORE-DMZ-01", 2: "uk-b"}, checks=["v"], vuln_assets={"v": [1, 2]})
    r = ask(fake)
    assert r["host_count"] == 1 and r["out_of_region"] == 1


def test_live_checked_but_not_found_is_its_own_answer(console):
    fake = console(assets={}, checks=["msft-cve-2017-0144"])
    r = ask(fake, "CVE-2017-0144")
    assert r["state"] == "not_found" and r["check_count"] == 1


def test_live_no_check_is_distinct_from_not_found(console):
    """The answer the sweep can never give, and the reason live exists."""
    r = ask(console(assets={}, checks=[]), "CVE-2099-0001")
    assert r["state"] == "no_check"


def test_pseudo_bundle_checks_are_never_shown_as_what_fired(console):
    """'family-unaffected-vulns' lists every CVE a distro is NOT affected by --
    18,372 of them on one. Attributing a host to it would say the opposite."""
    fake = console(assets={1: "uk-a"}, checks=["linuxrpm-rhsa-rhel7-family-unaffected-vulns", "real"],
                   vuln_assets={"linuxrpm-rhsa-rhel7-family-unaffected-vulns": [1], "real": [1]})
    r = ask(fake)
    assert [c["vid"] for c in r["checks"]] == ["real"]


def test_off_the_vpn_it_says_so_and_does_not_wait_again(console):
    """Ten seconds of connect timeout per CVE would make a 20-CVE paste take
    minutes to say "VPN" twenty times. The first failure answers for a minute."""
    fake = console(fail=requests.exceptions.ConnectTimeout("timed out"))
    r = ask(fake)
    assert r["state"] == "unavailable" and "VPN" in r["reason"]
    calls = fake.calls
    r2 = ask(fake, "CVE-2017-0144")
    assert r2["state"] == "unavailable" and fake.calls == calls      # not asked again


def test_refused_credentials_are_named_not_called_unavailable(console):
    r = ask(console(status=401))
    assert r["state"] == "error" and "credentials" in r["reason"]


def test_a_live_answer_is_remembered_for_ten_minutes(console):
    fake = console(assets={}, checks=["v"])
    ask(fake)
    calls = fake.calls
    r = ask(fake)
    assert fake.calls == calls and "cached_s" in r


def test_a_failure_is_not_remembered(console):
    """Remembering "unavailable" would keep answering it after the VPN is up."""
    ask(console(status=500))
    assert "CVE-2021-44228" not in cve_lookup._memo


def test_the_live_route_answers_per_cve(client, console, monkeypatch):
    fake = console(assets={}, checks=[])
    real = cve_lookup.live_lookup
    monkeypatch.setattr(cve_lookup, "live_lookup", lambda c: real(c, client=(fake, "https://x/api/3")))
    body = client.post("/api/cve-lookup", json={"cves": "CVE-2099-0001", "source": "live"},
                       headers=FETCH).get_json()
    assert body["source"] == "live" and body["results"][0]["state"] == "no_check"


def test_a_cve_covered_only_by_a_pseudo_bundle_has_no_check(console):
    """An unaffected-list is not a check that could find the CVE anywhere."""
    r = ask(console(assets={}, checks=["linuxrpm-rhsa-rhel8-family-unaffected-vulns"]))
    assert r["state"] == "no_check" and r["check_count"] == 0


def test_the_jira_drafting_route_is_gone(client):
    """The dashboard does not draft Jira tickets. Kept as a test so the route
    does not come back with a refactor."""
    assert client.get("/api/jira-draft?vid=x").status_code == 404
