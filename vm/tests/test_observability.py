"""
Observability: /api/source-status, the X-Request-ID correlation header, and the
cheap cache.stat() freshness probe.
"""
import cache


def test_every_response_carries_a_request_id_header(client):
    r = client.get("/api/patches")
    assert r.headers.get("X-Request-ID")                      # present
    assert len(r.headers["X-Request-ID"]) == 12              # short correlation id


def test_two_requests_get_distinct_request_ids(client):
    a = client.get("/healthz").headers["X-Request-ID"]
    b = client.get("/healthz").headers["X-Request-ID"]
    assert a != b


def test_source_status_shape_and_missing_vs_present(client, seed_cache):
    # One auto source present, one manual sweep present, the rest absent.
    seed_cache("ninja_patches", [{"asset": "ws-test-01"}])
    seed_cache("rapid7_aged_eu", {"vulns": []})

    body = client.get("/api/source-status").get_json()

    assert "checked_at" in body and "sources" in body
    by_src = {s["source"]: s for s in body["sources"]}
    # every configured source is reported
    for src in ("rapid7", "ninja", "freshservice", "aged", "pt", "fresh", "solutions"):
        assert src in by_src

    assert by_src["ninja"]["has_data"] is True
    assert by_src["aged"]["has_data"] is True
    assert by_src["aged"]["manual_sweep"] is True
    assert by_src["rapid7"]["has_data"] is False             # never seeded


def test_source_status_manual_sweep_never_marked_stale(client, seed_cache):
    # A manual sweep that's genuinely old is NOT stale (old is expected there),
    # while an old AUTO source IS. cache.stat() reads freshness from the file
    # mtime, so backdate the mtime (not seed_cache's logical fetched_at) a week.
    import os
    import time as _t
    seed_cache("rapid7_aged_eu", {"vulns": []})
    seed_cache("ninja_patches", [{"asset": "ws-test-01"}])
    week_ago = _t.time() - 60 * 60 * 24 * 7
    for key in ("rapid7_aged_eu", "ninja_patches"):
        os.utime(cache._path(key), (week_ago, week_ago))

    by_src = {s["source"]: s for s in client.get("/api/source-status").get_json()["sources"]}

    assert by_src["aged"]["stale"] is False                  # manual: old is fine
    assert by_src["ninja"]["stale"] is True                  # auto: 7 days is stale


def test_access_log_line_is_emitted(client, caplog):
    import logging
    with caplog.at_level(logging.INFO):
        client.get("/healthz")
    msgs = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("req id=") and "path=/healthz" in m for m in msgs)


def test_large_json_response_is_gzipped_when_accepted(client, seed_cache):
    import gzip
    import json
    big = {"vulns": [{"vid": f"v{i}", "cve": [f"CVE-2099-{i:05d}"]} for i in range(500)]}
    seed_cache("rapid7_aged_eu", big)

    r = client.get("/api/aged-vulns", headers={"Accept-Encoding": "gzip"})

    assert r.headers.get("Content-Encoding") == "gzip"
    assert "Accept-Encoding" in r.headers.get("Vary", "")
    payload = json.loads(gzip.decompress(r.data))          # round-trips
    assert len(payload["vulns"]) == 500


def test_small_response_not_gzipped(client):
    r = client.get("/healthz", headers={"Accept-Encoding": "gzip"})
    assert r.headers.get("Content-Encoding") is None       # below the 1KB threshold


def test_response_not_gzipped_when_client_does_not_accept(client, seed_cache):
    seed_cache("rapid7_aged_eu", {"vulns": [{"vid": f"v{i}"} for i in range(500)]})
    r = client.get("/api/aged-vulns")                      # no Accept-Encoding: gzip
    assert r.headers.get("Content-Encoding") is None
    assert r.get_json()["vulns"]                           # plain JSON still works


def test_cache_stat_is_cheap_and_reports_presence(seed_cache):
    seed_cache("some_key", {"big": "payload"})
    fetched_at, has_data = cache.stat("some_key")
    assert has_data is True
    assert fetched_at is not None

    missing_at, missing_has = cache.stat("nope_never_written")
    assert missing_has is False
    assert missing_at is None
