"""/api/asset-solutions: the fixes for one asset's findings, for the Exposure
drawer's Solutions view. The fleet fix resolution answers what it
covers; the rest is resolved live for this host only, and cached as the
host's findings are."""
import server as app_module

FETCH = {"X-Requested-With": "fetch"}
VULNS = {"vulns": [{"id": "msft-cve-1"}, {"id": "openssl-cve-2"}, {"id": "cfg-3"}], "kind": "full"}


class _Console:
    def __init__(self, answer=None, boom=None):
        self.answer, self.boom, self.asked = answer or {}, boom, []

    def available(self, instance):
        return True

    def resolve_rollups(self, vids, instance="eu"):
        self.asked.append(list(vids))
        if self.boom:
            raise self.boom
        return self.answer


def _wire(monkeypatch, console):
    import sys
    monkeypatch.setitem(sys.modules, "rapid7_console", console)
    monkeypatch.setattr(app_module, "_asset_vulns", lambda *a: (VULNS, 200))


def test_the_fleet_answers_first_and_the_console_only_the_rest(client, seed_cache, monkeypatch):
    seed_cache("rapid7_solutions_eu", {"vid_rollups": {"msft-cve-1": ["kb1"], "elsewhere": ["kb9"]},
                                       "rollups": {"kb1": {"summary": "KB1"}, "kb9": {"summary": "KB9"}}})
    console = _Console({"vid_rollups": {"openssl-cve-2": ["openssl-upgrade"]},
                        "rollups": {"openssl-upgrade": {"summary": "Upgrade OpenSSL"}}})
    _wire(monkeypatch, console)

    body = client.get("/api/asset-solutions?id=a1", headers=FETCH).get_json()

    assert console.asked == [["openssl-cve-2", "cfg-3"]]
    assert body["vid_rollups"] == {"msft-cve-1": ["kb1"], "openssl-cve-2": ["openssl-upgrade"]}
    assert set(body["rollups"]) == {"kb1", "openssl-upgrade"}           # this host's only
    assert (body["from_fleet"], body["resolved_live"], body["no_fix_recorded"]) == (1, 1, 1)
    # Cached: a second open asks the console nothing.
    client.get("/api/asset-solutions?id=a1", headers=FETCH)
    assert len(console.asked) == 1


def test_a_console_failure_is_said_and_not_cached(client, monkeypatch):
    console = _Console(boom=RuntimeError("timed out"))
    _wire(monkeypatch, console)

    body = client.get("/api/asset-solutions?id=a2", headers=FETCH).get_json()

    assert body["note"] and "VPN" in body["note"] and body["vid_rollups"] == {}
    client.get("/api/asset-solutions?id=a2", headers=FETCH)
    assert len(console.asked) == 2


def test_it_is_a_live_lookup_so_it_needs_the_pages_header(client):
    assert client.get("/api/asset-solutions?id=a1").status_code == 403
    assert client.get("/api/asset-solutions?id=a1&instance=xx", headers=FETCH).status_code == 400
