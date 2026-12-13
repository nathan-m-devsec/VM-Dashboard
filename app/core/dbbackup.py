"""A copy of the database before the first refresh of each day.

The database lives under AppData\\Local (see vm/datadirs.py), outside any
synced folder, so it exists only on this machine's disk, and some of it cannot
be collected again: the trend history, job history, decisions recorded on the
board. A
refresh is also the moment the database is most likely to be damaged (a crash
mid-write, a full disk).

So before the day's first refresh a consistent copy is taken with SQLite's own
backup API (safe while the app is reading, and it includes whatever is still
in the WAL) into <data>/backups/, and only the newest KEEP are kept. This
guards against a corrupt or wrongly rewritten database -- not against losing
the laptop, which would take a copy somewhere else and is a decision for the organisation.

Best effort: a failed copy is logged and the refresh goes ahead.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from app.config import settings

log = logging.getLogger("exposurewall.backup")

KEEP = 3
PATTERN = "exposurewall-*.db"


def backup_dir() -> Path:
    return settings.data_path / "backups"


def snapshot(*, src: Path | None = None, dest_dir: Path | None = None, keep: int = KEEP,
             once_per_day: bool = True) -> Path | None:
    """Copy the database; returns the new file, or None when nothing was done
    (no database yet, or today's copy already exists)."""
    src = src or settings.db_file
    dest_dir = dest_dir or backup_dir()
    if not src.exists():
        return None
    dest_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    if once_per_day and any(dest_dir.glob(f"exposurewall-{now:%Y%m%d}-*.db")):
        return None
    out = dest_dir / f"exposurewall-{now:%Y%m%d-%H%M%S}.db"
    part = out.with_name(out.name + ".part")
    t0 = time.time()
    source = sqlite3.connect(str(src), timeout=30)
    target = sqlite3.connect(str(part))
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    part.replace(out)                       # a half-written copy never looks finished
    for old in sorted(dest_dir.glob(PATTERN))[:-keep]:
        try:
            old.unlink()
        except OSError:
            log.warning("could not remove old backup %s", old)
    log.info("database copied to %s in %.1fs", out, time.time() - t0)
    return out


_DAILY_LOCK = threading.Lock()


def _daily_snapshot() -> Path | None:
    """The refresh hook: never raises."""
    try:
        return snapshot()
    except Exception:  # noqa: BLE001  (a backup must not stop a refresh)
        log.exception("database backup failed; the refresh goes ahead")
        return None


def daily_snapshot() -> Path | None:
    """The day's first copy, at most once even when two refreshes start
    together: a double click would make two copies seconds apart, and with
    three kept, the duplicate would push an older day's copy out."""
    with _DAILY_LOCK:
        return _daily_snapshot()
