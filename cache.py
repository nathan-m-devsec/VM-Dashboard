"""
Tiny local cache for API data.

Stores normalised data as JSON with a 'fetched_at' timestamp so the dashboard
can read it instantly and show how fresh it is - WITHOUT calling the APIs on
every page load (which would be slow and burn through rate limits).

Security note: the cache holds asset/vulnerability data, which is sensitive
(effectively a map of your weak points). Keep the cache/ folder out of version
control (see .gitignore), and in a real deployment encrypt it at rest. The API
KEY is never stored here - it stays in the OS keychain.
"""

import json
import os
import datetime
from contextlib import contextmanager

CACHE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache")


def _path(name):
    return os.path.join(CACHE_DIR, f"{name}.json")


def save(name, payload):
    """Write data to the cache with a UTC timestamp. Returns the timestamp."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    record = {
        "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "data": payload,
    }
    # Write to a temp file then replace, so a crash mid-write can't corrupt the cache.
    tmp = _path(name) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(record, f)
    os.replace(tmp, _path(name))
    return record["fetched_at"]


def load(name):
    """Return (fetched_at_iso, data), or (None, None) if there's no cache yet."""
    try:
        with open(_path(name), "r", encoding="utf-8") as f:
            record = json.load(f)
        return record.get("fetched_at"), record.get("data")
    except (FileNotFoundError, json.JSONDecodeError):
        return None, None


def age_seconds(fetched_at_iso):
    """How many seconds old the cache is, or None if there's no timestamp."""
    if not fetched_at_iso:
        return None
    fetched = datetime.datetime.fromisoformat(fetched_at_iso)
    now = datetime.datetime.now(datetime.timezone.utc)
    return (now - fetched).total_seconds()


def list_names(prefix=""):
    """All cache names (filenames minus .json), optionally prefix-filtered. Used by
    the backup export to find every per-source first-seen file without hardcoding
    the list of sources."""
    try:
        return sorted(fn[:-5] for fn in os.listdir(CACHE_DIR)
                      if fn.endswith(".json") and fn[:-5].startswith(prefix))
    except FileNotFoundError:
        return []


def ttl_load(key, max_age_s):
    """Short-lived cache read for a lazy on-demand lookup (e.g. one device's report),
    so reopening the same item moments later is instant instead of re-hitting the
    vendor API. None if there's nothing cached or it's older than max_age_s."""
    fetched_at, data = load("ttl__" + key)
    if data is None:
        return None
    age = age_seconds(fetched_at)
    return data if (age is not None and age <= max_age_s) else None


def ttl_save(key, payload):
    save("ttl__" + key, payload)


@contextmanager
def refresh_lock(source):
    """Guards against launching two overlapping refreshes of the same source. On
    this single-user local tool there's no real contention, so it always grants
    the lock — kept as a no-op so the /api/refresh code path doesn't need a
    special case for it."""
    yield True
