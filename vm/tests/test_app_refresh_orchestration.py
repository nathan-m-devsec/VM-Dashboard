"""
/api/refresh orchestration -- which sources "Refresh all" touches, the
VPN-gated console sweeps' isolation from it, the per-source rate-limit gate,
and unknown-source handling. These pin app.py's api_refresh() routing/gating
logic exactly as it stands.

Every vendor job (_refresh_ninja etc.) is monkeypatched to a no-op recorder,
so a request through /api/refresh never touches the network or a real vendor
-- only the routing/gating logic itself is under test here.
"""
import server as app_module

FETCH = {"X-Requested-With": "fetch"}

# name used in the API (?source=...) -> the app.py function it maps to
JOB_ATTRS = {
    "ninja": "_refresh_ninja",
    "freshservice": "_refresh_freshservice",
    "aged": "_refresh_aged_vulns",
    "pt": "_refresh_pt_findings",
    "fresh": "_refresh_fresh_findings",
    "solutions": "_refresh_solutions",
}
# The slow, VPN-gated on-prem console sweeps -- deliberately excluded from
# "Refresh all", reachable only via their own explicit button/source.
VPN_GATED = {"aged", "pt", "fresh", "solutions"}


def _stub_all_jobs(monkeypatch):
    """Replace every _refresh_* function in app.py with a call-recording no-op.
    Returns the dict the recorder writes into."""
    calls = {}

    def _make(name):
        def _fn():
            calls[name] = calls.get(name, 0) + 1
            return {"source": name, "count": 0}
        return _fn

    for short_name, attr in JOB_ATTRS.items():
        monkeypatch.setattr(app_module, attr, _make(short_name))
    return calls


def test_refresh_all_excludes_vpn_gated_sources(client, monkeypatch):
    calls = _stub_all_jobs(monkeypatch)

    resp = client.post("/api/refresh?source=all", headers=FETCH)

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["refreshed"] is True
    # Exactly the non-VPN-gated sources ran...
    assert set(calls) == set(JOB_ATTRS) - VPN_GATED
    # ...and none of the VPN-gated sweeps did.
    for gated in VPN_GATED:
        assert gated not in calls


def test_refresh_unknown_source_is_400(client):
    resp = client.post("/api/refresh?source=<b>bogus</b>", headers=FETCH)

    assert resp.status_code == 400
    body = resp.get_json()
    assert body["refreshed"] is False
    assert body["message"].startswith("Unknown source. Use one of: all, ninja, ")
    # What was sent is not repeated back (Checkmarx Reflected_XSS).
    assert "bogus" not in resp.get_data(as_text=True)


def test_an_unknown_rapid7_instance_is_refused_without_repeating_it(client):
    resp = client.get("/api/asset-vulns?instance=<b>xx</b>&host=ws-1", headers=FETCH)

    assert resp.status_code == 400
    assert resp.get_json() == {"error": "Unknown Rapid7 instance."}


def test_refresh_single_vpn_gated_source_is_reachable_directly(client, monkeypatch):
    calls = _stub_all_jobs(monkeypatch)

    resp = client.post("/api/refresh?source=aged", headers=FETCH)

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["refreshed"] is True
    assert calls == {"aged": 1}  # only the explicitly-requested source ran


def test_too_soon_blocks_inside_the_rate_limit_window(seed_cache, iso_ago):
    # MIN_REFRESH_MINUTES = 30; a cache entry from 1 minute ago is well inside it.
    seed_cache("ninja_patches", [], fetched_at=iso_ago(60))

    wait = app_module._too_soon("ninja_patches")

    assert wait is not None
    assert wait > 0


def test_too_soon_allows_outside_the_rate_limit_window(seed_cache, iso_ago):
    seed_cache("ninja_patches", [], fetched_at=iso_ago(3 * 3600))  # 3 hours ago

    assert app_module._too_soon("ninja_patches") is None


def test_too_soon_allows_when_never_refreshed():
    # No cache entry at all (fresh install) -> never rate-limited.
    assert app_module._too_soon("ninja_patches") is None


def test_refresh_source_still_rate_limited_via_the_route(client, monkeypatch, seed_cache, iso_ago):
    """End-to-end: a source refreshed 1 minute ago is skipped (429), and its
    job function is NOT invoked, when hit through the real route."""
    calls = _stub_all_jobs(monkeypatch)
    seed_cache("ninja_patches", [], fetched_at=iso_ago(60))

    resp = client.post("/api/refresh?source=ninja", headers=FETCH)

    assert resp.status_code == 429
    body = resp.get_json()
    assert body["refreshed"] is False
    assert "ninja" not in calls
    assert any("ninja" in s for s in body["skipped"])
