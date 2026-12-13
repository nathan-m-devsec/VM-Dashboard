"""
rapid7_console.resolve_rollups -- the engine behind the "Solutions" lens:
vid -> applicable solution(s) -> supersedence -> rollup, deduplicated globally.

_client() normally pins the console's TLS cert via a direct socket connection
(trust-on-first-use) before returning a requests.Session, which would try a
real network connection during collection/setup. We sidestep that entirely by
monkeypatching _client() itself to return a plain requests.Session plus a
fixed base URL, which requests-mock then intercepts -- resolve_rollups itself
does not call available()/secrets, so no fake_secrets are needed here.
"""
import requests

import rapid7_console as r7c

BASE = "https://fake-console.test.local/api/3"


def _patch_client(monkeypatch):
    session = requests.Session()
    monkeypatch.setattr(r7c, "_client", lambda instance="eu", pool=32: (session, BASE))
    return session


def _solution(id_, summary):
    return {"id": id_, "summary": {"text": summary}, "type": "software",
            "estimate": "PT30M", "links": [], "steps": {"html": ""}}


def test_resolve_rollups_dedups_shared_rollup_across_vids(monkeypatch, requests_mock):
    _patch_client(monkeypatch)
    requests_mock.get(f"{BASE}/vulnerabilities/vidA/solutions", json={"resources": ["sol-1"]})
    requests_mock.get(f"{BASE}/vulnerabilities/vidB/solutions", json={"resources": ["sol-2"]})
    # Two different applicable solutions both supersede to the SAME rollup.
    requests_mock.get(f"{BASE}/solutions/sol-1/superseding",
                       json={"resources": [_solution("rollup-999", "Upgrade X")]})
    requests_mock.get(f"{BASE}/solutions/sol-2/superseding",
                       json={"resources": [_solution("rollup-999", "Upgrade X")]})

    res = r7c.resolve_rollups(["vidA", "vidB"], instance="eu")

    assert res["vid_rollups"] == {"vidA": ["rollup-999"], "vidB": ["rollup-999"]}
    assert list(res["rollups"].keys()) == ["rollup-999"]  # collapsed to one entry
    assert res["unique_rollups"] == 1


def test_resolve_rollups_empty_superseding_falls_back_to_solution_detail(monkeypatch, requests_mock):
    _patch_client(monkeypatch)
    requests_mock.get(f"{BASE}/vulnerabilities/vidC/solutions", json={"resources": ["sol-3"]})
    requests_mock.get(f"{BASE}/solutions/sol-3/superseding", json={"resources": []})
    requests_mock.get(f"{BASE}/solutions/sol-3", json=_solution("sol-3", "Manual fix"))

    res = r7c.resolve_rollups(["vidC"], instance="eu")

    # No supersedence -> this solution IS the top; its own detail becomes the rollup.
    assert res["vid_rollups"] == {"vidC": ["sol-3"]}
    assert res["rollups"]["sol-3"]["summary"] == "Manual fix"


def test_resolve_rollups_two_applicable_solutions_listed_once_each(monkeypatch, requests_mock):
    _patch_client(monkeypatch)
    requests_mock.get(f"{BASE}/vulnerabilities/vidD/solutions", json={"resources": ["sol-4", "sol-5"]})
    requests_mock.get(f"{BASE}/solutions/sol-4/superseding",
                       json={"resources": [_solution("rollup-A", "Fix A")]})
    requests_mock.get(f"{BASE}/solutions/sol-5/superseding",
                       json={"resources": [_solution("rollup-B", "Fix B")]})

    res = r7c.resolve_rollups(["vidD"], instance="eu")

    assert res["vid_rollups"]["vidD"] == ["rollup-A", "rollup-B"]
    assert sorted(res["rollups"]) == ["rollup-A", "rollup-B"]
    assert res["unique_rollups"] == 2


def test_resolve_rollups_dedups_repeated_vids_in_input(monkeypatch, requests_mock):
    _patch_client(monkeypatch)
    requests_mock.get(f"{BASE}/vulnerabilities/vidA/solutions", json={"resources": ["sol-1"]})
    requests_mock.get(f"{BASE}/solutions/sol-1/superseding",
                       json={"resources": [_solution("rollup-999", "Upgrade X")]})

    res = r7c.resolve_rollups(["vidA", "vidA", "vidA"], instance="eu")

    assert res["resolved_vids"] == 1
    # Exactly one GET for vidA's applicable solutions, despite three inputs.
    # (request.path is lower-cased by requests-mock; .url preserves case.)
    assert len([r for r in requests_mock.request_history
                if r.url.endswith("/vidA/solutions")]) == 1
