import datetime
import json
import os


def test_load_with_no_cache_yet_returns_none_none(tmp_cache):
    assert tmp_cache.load("nothing_saved_yet") == (None, None)


def test_save_then_load_roundtrips_the_payload(tmp_cache):
    payload = [{"asset": "WS-01", "sev": "critical"}]
    tmp_cache.save("ninja_patches", payload)
    fetched_at, data = tmp_cache.load("ninja_patches")

    assert data == payload
    assert fetched_at is not None
    # Should be a real, parseable UTC timestamp, not a placeholder.
    datetime.datetime.fromisoformat(fetched_at)


def test_load_survives_a_corrupted_cache_file(tmp_cache):
    os.makedirs(tmp_cache.CACHE_DIR, exist_ok=True)
    with open(tmp_cache._path("broken"), "w") as f:
        f.write("{not valid json")

    assert tmp_cache.load("broken") == (None, None)


def test_save_does_not_leave_a_tmp_file_behind(tmp_cache):
    tmp_cache.save("history", {"date": "2026-01-01"})
    leftovers = [f for f in os.listdir(tmp_cache.CACHE_DIR) if f.endswith(".tmp")]
    assert leftovers == []


def test_save_overwrites_the_previous_value(tmp_cache):
    tmp_cache.save("annotations", {"v": 1})
    tmp_cache.save("annotations", {"v": 2})
    _, data = tmp_cache.load("annotations")
    assert data == {"v": 2}


def test_age_seconds_is_none_without_a_timestamp():
    import cache
    assert cache.age_seconds(None) is None


def test_age_seconds_measures_elapsed_time(tmp_cache):
    ten_minutes_ago = (
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    ).isoformat()
    age = tmp_cache.age_seconds(ten_minutes_ago)
    assert 590 < age < 610  # ~600s, allowing a little slack for test execution time
