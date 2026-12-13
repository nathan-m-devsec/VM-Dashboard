"""
cache.py -- the file-backed cache (the only backend; laptop / server /
demo mode). Covers filename sanitisation (Windows-illegal chars, path
traversal), the save/load roundtrip and its failure modes, and the TTL
save/load pair used for lazy per-asset drill-downs.
"""
import os

import cache


# ---------------------------------------------------------------------------
# Filename sanitisation
# ---------------------------------------------------------------------------

def test_path_sanitises_illegal_windows_chars_including_colon():
    # Every char Windows forbids in a filename: < > : " / \ | ? *
    raw = 'a<b>c:d"e/f\\g|h?i*j'
    path = cache._path(raw)
    assert os.path.basename(path) == "a_b_c_d_e_f_g_h_i_j.json"


def test_path_sanitises_the_documented_colon_key_pattern():
    # The "kind:id" shape the per-asset TTL keys use.
    path = cache._path("me_device_report:AW-WIDGET-INT-01")
    assert os.path.basename(path) == "me_device_report_AW-WIDGET-INT-01.json"
    assert ":" not in os.path.basename(path)


def test_path_strips_traversal_chars_and_stays_inside_cache_dir():
    path = cache._path("../../etc/passwd")
    assert os.path.basename(path) == ".._.._etc_passwd.json"
    # The sanitised name must land directly inside CACHE_DIR -- no escaping to
    # a parent directory via the slashes that got past the caller.
    assert os.path.dirname(path) == cache.CACHE_DIR


# ---------------------------------------------------------------------------
# save / load
# ---------------------------------------------------------------------------

def test_save_load_roundtrip():
    ts = cache.save("widgets", {"a": 1, "b": [1, 2, 3]})
    fetched_at, data = cache.load("widgets")
    assert fetched_at == ts
    assert data == {"a": 1, "b": [1, 2, 3]}


def test_load_missing_returns_none_none():
    assert cache.load("does-not-exist-xyz") == (None, None)


def test_load_corrupted_json_returns_none_none():
    path = cache._path("broken")
    os.makedirs(cache.CACHE_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("{not valid json")
    assert cache.load("broken") == (None, None)


# ---------------------------------------------------------------------------
# TTL cache (ttl_save / ttl_load) -- shared, short-lived results for lazy
# per-asset drill-downs (e.g. aged-vuln-paths).
# ---------------------------------------------------------------------------

def test_ttl_load_expired_entry_is_none(seed_cache, iso_ago):
    seed_cache("ttl__k1", {"x": 1}, fetched_at=iso_ago(120))  # 2 minutes old
    assert cache.ttl_load("k1", max_age_s=60) is None


def test_ttl_load_fresh_entry_is_returned(seed_cache, iso_ago):
    seed_cache("ttl__k1", {"x": 1}, fetched_at=iso_ago(10))  # 10s old
    assert cache.ttl_load("k1", max_age_s=60) == {"x": 1}


def test_ttl_save_load_roundtrip_with_sanitised_colon_key():
    # The exact key shape the per-asset lookups use: "kind:id".
    key = "me_device_report:ws-test-01"
    cache.ttl_save(key, {"missing": [], "cycles": []})
    assert cache.ttl_load(key, max_age_s=3600) == {"missing": [], "cycles": []}
    # ...and it really did land on a sanitised filename, not a literal colon.
    path = cache._path("ttl__" + key)
    assert os.path.exists(path)
    assert ":" not in os.path.basename(path)


def test_ttl_load_missing_key_is_none():
    assert cache.ttl_load("never-saved", max_age_s=3600) is None


def test_pathological_length_key_roundtrips_without_oserror():
    # A caller-supplied id (vid/patchid/host) could be arbitrarily long and blow
    # past the OS filename limit. Must not raise; must still round-trip.
    long_name = "aged_paths:" + "A" * 5000
    ts = cache.save(long_name, {"ok": True})
    assert cache.load(long_name) == (ts, {"ok": True})


def test_two_long_keys_sharing_a_prefix_do_not_collide():
    a = "me_device_report:" + "x" * 5000 + "-AAAA"
    b = "me_device_report:" + "x" * 5000 + "-BBBB"
    cache.save(a, {"which": "a"})
    cache.save(b, {"which": "b"})
    assert cache.load(a)[1] == {"which": "a"}
    assert cache.load(b)[1] == {"which": "b"}   # hash-disambiguated, no clobber
