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
