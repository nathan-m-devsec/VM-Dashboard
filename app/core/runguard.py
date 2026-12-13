"""One refresh at a time, decided the moment it is asked for.

FOUND 14 OCT 2026: a double click on "Run full refresh" started two full
refreshes six seconds apart. The one-at-a-time rule read the job_run table, but
a job writes its row only once it is under way -- after the day's database copy,
a few seconds in -- so the second request found nothing running and started a
second job. Both reached the estate sweep, wrote to the database together, and
sat stuck there for over an hour.

This closes that gap in the only place it can be closed: the process the jobs
run in. A claim is taken synchronously, under a lock, before the request
returns, and held until the job's thread ends. A second request -- a double
click, two people, the 07:00 schedule meeting a button press -- is refused at
once, by name. The job_run check stays as well: it is what sees a job started
from a terminal, in another process.
"""
from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_current: dict | None = None


def claim(name: str) -> bool:
    """Take the one refresh slot for `name`. False if anything holds it."""
    global _current
    with _lock:
        if _current is not None:
            return False
        _current = {"name": name, "since": time.time()}
        return True


def release() -> None:
    global _current
    with _lock:
        _current = None


def current() -> str | None:
    """What holds the slot, if anything."""
    with _lock:
        return _current["name"] if _current else None


def reset() -> None:
    """For tests only: a fake launcher never releases."""
    release()
