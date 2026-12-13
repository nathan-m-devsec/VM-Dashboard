"""
Cache layer
===========

Stores each named payload as a JSON file with a `fetched_at` timestamp in
EW_VM_CACHE_DIR, so the dashboard reads instantly and shows freshness WITHOUT
calling vendor APIs on every page load (slow, and burns rate limits). Writes
are atomic (temp file, then replace) and guarded by real OS file locks.

The same files on a laptop and on the server: there the folder is a Docker
volume (docker-compose.yml). There is no PostgreSQL backend: this app runs as
one process, so file locks are all the coordination it needs.

Security note: the cache holds asset/vulnerability data (effectively a map of
weak points). It lives outside the repo and is never committed. Credentials
are NEVER stored here -- they come from secrets_store.py.
"""

import os
import re
import json
import time
import hashlib
import datetime
from contextlib import contextmanager

# Real OS file locks for the file backend (see refresh_lock/write_lock below).
# fcntl is POSIX (the container); msvcrt is the Windows fallback (a dev laptop).
try:
    import fcntl as _fcntl
    _msvcrt = None
except ImportError:                     # Windows
    _fcntl = None
    import msvcrt as _msvcrt

# Outside the project folder -- see datadirs.py.
import datadirs as _datadirs  # noqa: E402
CACHE_DIR = _datadirs.vm_cache_dir()

# TTL cache keys use a "kind:id" form (e.g. me_device_report:AW-WIDGET-INT-01). The
# colon — and any other char Windows forbids in a filename (< > : " / \ | ? *) — has
# to be scrubbed before it becomes a path, or os.replace() throws WinError 87.
_ILLEGAL_FILENAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

def _path(name):
    # basename() as well as the scrub: a key can never name a file outside
    # CACHE_DIR (the scrub already removes both slashes; this states it).
    safe = os.path.basename(_ILLEGAL_FILENAME.sub("_", name))
    # Bound the length too: TTL keys embed caller-supplied ids (vid/patchid/host)
    # that could be arbitrarily long and blow past the OS filename limit (an
    # OSError the routes don't expect). Truncate and disambiguate with a hash of
    # the full name so two long keys can't collide. Normal keys are far shorter,
    # so this only ever engages for pathological input. (Postgres keys are TEXT
    # -- no limit -- so this is a file-backend concern only.)
    # Kept short (not just under the 255-char per-component limit but well
    # under Windows' 260-char FULL-PATH limit, since CACHE_DIR is part of it).
    if len(safe) > 120:
        safe = safe[:80] + "_" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:24]
    return os.path.join(CACHE_DIR, f"{safe}.json")

def save(name, payload):
    """Write data to the cache with a UTC timestamp. Returns the timestamp."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    record = {"fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "data": payload}
    tmp = _path(name) + ".tmp"          # temp-then-replace: a crash can't corrupt it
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

def stat(name):
    """Cheap freshness probe: (fetched_at_iso, has_data) WITHOUT loading the
    (potentially multi-MB) payload. Uses the file mtime as the timestamp --
    save() writes atomically (temp-then-replace), so mtime is when the data
    landed. For freshness/monitoring only; use load() when you need the data."""
    try:
        mtime = os.path.getmtime(_path(name))
    except OSError:
        return None, False
    return datetime.datetime.fromtimestamp(mtime, datetime.timezone.utc).isoformat(), True

def age_seconds(fetched_at_iso):
    """How many seconds old the cache is, or None if there's no timestamp."""
    if not fetched_at_iso:
        return None
    fetched = datetime.datetime.fromisoformat(fetched_at_iso)
    now = datetime.datetime.now(datetime.timezone.utc)
    return (now - fetched).total_seconds()

def list_names(prefix=""):
    """All cache names (filenames minus .json), optionally prefix-filtered."""
    try:
        return sorted(fn[:-5] for fn in os.listdir(CACHE_DIR)
                      if fn.endswith(".json") and fn[:-5].startswith(prefix))
    except FileNotFoundError:
        return []

def ttl_load(key, max_age_s):
    """Short-lived shared cache read. On the single-user file backend this is
    just the normal cache with an age check."""
    fetched_at, data = load("ttl__" + key)
    if data is None:
        return None
    age = age_seconds(fetched_at)
    return data if (age is not None and age <= max_age_s) else None

def ttl_save(key, payload):
    save("ttl__" + key, payload)

# ---- locks ------------------------------------------------------------------
# Several analysts' requests and the refresh jobs (the threat-intel half calls
# these same functions) write this directory at once, so "always grant the
# lock" is not safe. These are real OS file locks held on a lock file inside
# CACHE_DIR, so they also coordinate with anything run from a terminal.

def _lock_path(name):
    safe = os.path.basename(_ILLEGAL_FILENAME.sub("_", name))[:80]
    return os.path.join(CACHE_DIR, ".locks", f"{safe}.lock")

def _try_lock(fh):
    """One non-blocking attempt at an exclusive lock. True if we got it."""
    try:
        if _fcntl:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        else:
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_NBLCK, 1)
        return True
    except OSError:                 # already held by someone else
        return False

def _unlock(fh):
    try:
        if _fcntl:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
        else:
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)
    except OSError:
        pass

@contextmanager
def _file_lock(name, timeout):
    """Yield True if the lock was acquired within `timeout` seconds (timeout=0
    means a single attempt). Released — and the handle closed — on exit, so a
    crashed process can't leave a stale lock behind (the OS drops it)."""
    os.makedirs(os.path.join(CACHE_DIR, ".locks"), exist_ok=True)
    fh = open(_lock_path(name), "a+b")
    acquired = False
    try:
        deadline = time.monotonic() + timeout
        while True:
            acquired = _try_lock(fh)
            if acquired or time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        yield acquired
    finally:
        if acquired:
            _unlock(fh)
        fh.close()

@contextmanager
def refresh_lock(source):
    """Non-blocking: yields False if another worker/container is already
    refreshing this source, so the caller skips rather than launching a
    duplicate vendor pull. Same semantics as pg_try_advisory_lock."""
    with _file_lock("refresh__" + source, timeout=0) as acquired:
        yield acquired

@contextmanager
def write_lock(name, timeout=5.0):
    """Blocking (bounded): serialises a read-modify-write sequence — the
    annotations store especially, where two analysts saving at once would
    otherwise silently lose one edit. Re-read INSIDE this lock, not before it."""
    with _file_lock("write__" + name, timeout=timeout) as acquired:
        yield acquired
