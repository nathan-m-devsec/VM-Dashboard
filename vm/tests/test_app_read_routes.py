"""
The cache-only GET routes: /api/aged-vulns, /api/patch-tuesday, /api/fresh,
/api/solutions (all served instantly from cache, never trigger a vendor call),
/healthz, and the on-demand /api/aged-vuln-paths lookup. Each cache-only route
is checked both empty (fresh install, empty-safe shape) and populated
(passthrough of a synthetic cache entry).
"""
import server as app_module


# ---------------------------------------------------------------------------
# /api/aged-vulns
# ---------------------------------------------------------------------------

def test_aged_vulns_empty_cache_shape(client):
    resp = client.get("/api/aged-vulns")

    assert resp.status_code == 200
    assert resp.get_json() == {
        "fetched_at": None, "vulns": [], "scanned_assets": None,
        "aged_vuln_count": None, "instance": "eu",
    }


def test_aged_vulns_populated_cache_passthrough(client, seed_cache):
    payload = {
        "vulns": [{"vid": "ssl-fake-001", "cve": ["CVE-2099-0001"],
                   "oldest_age_days": 120, "device_count": 1,
                   "devices": [{"host": "ws-test-01", "age_days": 120}]}],
        "scanned_assets": 42, "aged_vuln_count": 1,
    }
    fetched_at = seed_cache("rapid7_aged_eu", payload)

    body = client.get("/api/aged-vulns").get_json()

    assert body == {"fetched_at": fetched_at, "instance": "eu", **payload}


# ---------------------------------------------------------------------------
# /api/patch-tuesday
# ---------------------------------------------------------------------------

def test_patch_tuesday_empty_cache_shape(client):
    resp = client.get("/api/patch-tuesday")

    assert resp.get_json() == {
        "fetched_at": None, "vulns": [], "scanned_assets": None,
        "recent_vuln_count": None,
        "window_start": None, "pt_dates": [], "instance": "eu",
    }


def test_patch_tuesday_populated_cache_passthrough(client, seed_cache):
    payload = {
        "vulns": [{"vid": "msft-fake-002", "cve": ["CVE-2099-0002"]}],
        "scanned_assets": 10, "window_start": "2026-01-13",
        # The sweep caps `vulns`; this is how many it actually saw, so the page
        # can say it is showing a truncated list rather than implying a total.
        "recent_vuln_count": 42,
        "pt_dates": ["2026-01-13", "2025-12-09"],
    }
    fetched_at = seed_cache("rapid7_pt_eu", payload)

    body = client.get("/api/patch-tuesday").get_json()

    assert body == {"fetched_at": fetched_at, "instance": "eu", **payload}


# ---------------------------------------------------------------------------
# /api/fresh
# ---------------------------------------------------------------------------

def test_fresh_empty_cache_shape(client):
    resp = client.get("/api/fresh")

    assert resp.get_json() == {
        "fetched_at": None, "vulns": [], "scanned_assets": None,
        "fresh_vuln_count": None, "max_age_days": None, "instance": "eu",
    }


def test_fresh_populated_cache_passthrough(client, seed_cache):
    payload = {
        "vulns": [{"vid": "fake-003", "cve": []}],
        "scanned_assets": 5, "fresh_vuln_count": 1, "max_age_days": 365,
    }
    fetched_at = seed_cache("rapid7_fresh_eu", payload)

    body = client.get("/api/fresh").get_json()

    assert body == {"fetched_at": fetched_at, "instance": "eu", **payload}


# ---------------------------------------------------------------------------
# /api/solutions
# ---------------------------------------------------------------------------

def test_solutions_empty_cache_shape(client):
    resp = client.get("/api/solutions")

    assert resp.get_json() == {
        "fetched_at": None, "vid_rollups": {}, "rollups": {}, "instance": "eu",
    }


def test_solutions_populated_cache_passthrough(client, seed_cache):
    payload = {
        "vid_rollups": {"fake-003": ["rollup-fake-1"]},
        "rollups": {"rollup-fake-1": {"id": "rollup-fake-1", "summary": "Upgrade thing"}},
    }
    fetched_at = seed_cache("rapid7_solutions_eu", payload)

    body = client.get("/api/solutions").get_json()

    assert body == {"fetched_at": fetched_at, "instance": "eu", **payload}


# ---------------------------------------------------------------------------
# /healthz
# ---------------------------------------------------------------------------

def test_healthz_ok_without_database_url(client):
    resp = client.get("/healthz")

    assert resp.status_code == 200
    assert resp.get_json() == {"ok": True}


# ---------------------------------------------------------------------------
# /api/aged-vuln-paths
# ---------------------------------------------------------------------------

FETCH = {"X-Requested-With": "fetch"}


def test_the_live_lookups_refuse_a_request_another_site_could_make(client):
    """A cross-site <img> or link cannot add X-Requested-With, so without it
    the two GETs that query the console live do nothing."""
    for path in ("/api/aged-vuln-paths?vid=x", "/api/asset-vulns?host=ws-1"):
        resp = client.get(path)
        assert resp.status_code == 403, path


def test_aged_vuln_paths_missing_vid_is_400(client):
    resp = client.get("/api/aged-vuln-paths", headers=FETCH)

    assert resp.status_code == 400
    assert resp.get_json() == {"error": "vid required"}


def test_aged_vuln_paths_unknown_vid_is_404(client):
    resp = client.get("/api/aged-vuln-paths?vid=does-not-exist", headers=FETCH)

    assert resp.status_code == 404
    assert resp.get_json() == {"error": "unknown vid — run a UK console sweep first"}


def test_aged_vuln_paths_vid_found_in_fresh_cache_not_aged(client, seed_cache, monkeypatch):
    """The lookup searches aged / fresh / patch-tuesday caches in turn -- prove
    a vid that only exists in the FRESH cache is still found (i.e. genuinely
    proceeds past the 404, rather than only ever checking the aged cache)."""
    vid = "fake-fresh-vuln-01"
    seed_cache("rapid7_fresh_eu", {
        "vulns": [{"vid": vid, "devices": [{"host": "ws-test-01"}]}],
    })
    import rapid7_console
    monkeypatch.setattr(rapid7_console, "available", lambda instance="eu": False)

    resp = client.get(f"/api/aged-vuln-paths?vid={vid}", headers=FETCH)

    assert resp.status_code == 200
    assert resp.get_json() == {
        "paths": {},
        "note": "Rapid7 console credentials are missing or the console is unreachable.",
    }
