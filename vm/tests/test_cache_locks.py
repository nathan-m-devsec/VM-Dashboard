"""
Locking on the file cache -- page requests, the refresh jobs and anything run
from a terminal write one shared cache folder, so these must be REAL OS locks,
not the old no-op.

Each acquisition opens its own file handle, so a nested `with` in one process
exercises the same conflict two processes/containers would hit (flock is per file
description on POSIX; Windows byte-range locks are per handle).
"""
from contextlib import contextmanager

import pytest

import cache
import server as app_module


# --- refresh_lock: non-blocking, mirrors pg_try_advisory_lock -----------------

def test_refresh_lock_granted_when_free():
    with cache.refresh_lock("ninja") as acquired:
        assert acquired is True


def test_refresh_lock_denied_while_already_held():
    with cache.refresh_lock("ninja") as first:
        assert first is True
        with cache.refresh_lock("ninja") as second:
            assert second is False       # a real lock -- the old no-op yielded True


def test_refresh_lock_released_after_block():
    with cache.refresh_lock("ninja") as first:
        assert first is True
    with cache.refresh_lock("ninja") as again:
        assert again is True             # freed on exit, no stale lock left behind


def test_refresh_lock_is_per_source():
    with cache.refresh_lock("ninja") as a:
        with cache.refresh_lock("freshservice") as b:
            assert a is True and b is True   # different sources never block each other


def test_refresh_lock_does_not_pollute_cache_listing(seed_cache):
    # Lock files live in cache/.locks/ -- they must not show up as cache entries
    # (the backup export enumerates via list_names).
    seed_cache("ninja_patches", [{"asset": "ws-test-01"}])
    with cache.refresh_lock("ninja"):
        pass
    assert cache.list_names() == ["ninja_patches"]


# --- write_lock: bounded blocking, for read-modify-write ----------------------

def test_write_lock_granted_when_free():
    with cache.write_lock("annotations") as acquired:
        assert acquired is True


def test_write_lock_times_out_while_held():
    with cache.write_lock("annotations") as first:
        assert first is True
        with cache.write_lock("annotations", timeout=0.2) as second:
            assert second is False       # bounded wait, then gives up (no hang)


def test_write_lock_and_refresh_lock_are_separate_namespaces():
    with cache.write_lock("ninja") as w:
        with cache.refresh_lock("ninja") as r:
            assert w is True and r is True


# --- the annotations store: the real lost-update risk with 5-7 analysts ------

def _post_ann(client, key, note):
    return client.post("/api/annotations", json={"key": key, "note": note},
                       headers={"X-Requested-With": "fetch"})


def test_annotation_save_reads_store_inside_the_lock(client, monkeypatch):
    """The fix is ordering: loading the store BEFORE taking the lock is what let
    two concurrent saves overwrite each other. Assert load happens inside."""
    events = []
    real_write_lock, real_load = cache.write_lock, cache.load

    @contextmanager
    def recording_write_lock(name, timeout=5.0):
        events.append("lock")
        with real_write_lock(name, timeout=timeout) as ok:
            yield ok
        events.append("unlock")

    def recording_load(name):
        if name == "annotations":
            events.append("load")
        return real_load(name)

    monkeypatch.setattr(cache, "write_lock", recording_write_lock)
    monkeypatch.setattr(cache, "load", recording_load)

    assert _post_ann(client, "vuln:CVE-2099-0001", "raised with Workplace IT").status_code == 200
    assert events.index("lock") < events.index("load") < events.index("unlock")


def test_annotation_save_returns_503_when_lock_unavailable(client, monkeypatch, seed_cache):
    seed_cache("annotations", {"vuln:CVE-2099-0002": {"note": "existing", "status": "",
                                                      "ticket": "", "tags": "", "updated": "2026-07-01"}})

    @contextmanager
    def busy_lock(name, timeout=5.0):
        yield False

    monkeypatch.setattr(cache, "write_lock", busy_lock)

    r = _post_ann(client, "vuln:CVE-2099-0003", "would be lost")

    assert r.status_code == 503
    assert "retry" in r.get_json()["message"].lower()
    _, store = cache.load("annotations")
    assert "vuln:CVE-2099-0003" not in store        # nothing half-written
    assert store["vuln:CVE-2099-0002"]["note"] == "existing"   # existing data intact


def test_sequential_annotation_saves_both_persist(client):
    assert _post_ann(client, "vuln:CVE-2099-0004", "first").status_code == 200
    assert _post_ann(client, "vuln:CVE-2099-0005", "second").status_code == 200
    _, store = cache.load("annotations")
    assert store["vuln:CVE-2099-0004"]["note"] == "first"
    assert store["vuln:CVE-2099-0005"]["note"] == "second"


def test_annotation_clear_removes_entry(client, seed_cache):
    """Deleting means EXPLICITLY blanking every field, which is what removeAnn() does.

    This originally sent a bare {key} and expected a delete, because the route used to
    replace the whole record (an omitted field was indistinguishable from a cleared one).
    That was the mechanism behind bulk-apply wiping tickets/notes, so the route now MERGES:
    an omitted field means "leave alone". The bare-{key}-is-a-no-op case is covered in
    test_annotation_merge.py; this test now exercises the real delete path.
    """
    seed_cache("annotations", {"vuln:CVE-2099-0006": {"note": "x", "status": "raised",
                                                      "ticket": "", "tags": "", "updated": "2026-07-01"}})
    r = client.post("/api/annotations",
                    json={"key": "vuln:CVE-2099-0006", "status": "", "ticket": "", "note": "", "tags": ""},
                    headers={"X-Requested-With": "fetch"})
    assert r.status_code == 200
    _, store = cache.load("annotations")
    assert "vuln:CVE-2099-0006" not in store
