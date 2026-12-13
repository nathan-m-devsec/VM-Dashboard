"""Live data lives outside the project folder.

A project folder in a cloud-synced directory would re-upload the database after
every refresh and keep live estate data on cloud sync. So the database, the VM
caches (and the console certificate pins in them) and the shared lock live
under AppData\\Local, set in .env. Pinned here:

  - both halves resolve the same folders -- they share a lock file;
  - nothing still writes inside the project by a hard-coded path;
  - the day's first refresh copies the database, keeps the newest three, and
    a failed copy never stops a refresh.
"""
from __future__ import annotations

import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.config import ROOT, settings
from app.core import dbbackup
from app.core.dbbackup import daily_snapshot as REAL_DAILY_SNAPSHOT  # before the conftest stub

sys.path.insert(0, str(ROOT / "vm"))
import datadirs  # noqa: E402


# ------------------------------------------------------------ where things live

def test_both_halves_agree_on_the_folders_and_the_shared_lock():
    import server  # vm/server.py
    from app.core import heavyjob

    assert datadirs.data_dir() == str(settings.data_path)
    assert datadirs.vm_cache_dir() == str(settings.vm_cache_path)
    assert server._heavy_lock_path() == str(heavyjob.LOCK_PATH), \
        "a lock the two halves resolve differently coordinates nothing"


def test_the_vm_caches_and_console_pins_follow_the_setting():
    import cache
    import rapid7_console

    from app.routes import software

    assert cache.CACHE_DIR == datadirs.vm_cache_dir()
    assert rapid7_console._CACHE == datadirs.vm_cache_dir()
    assert software.VM_CACHE == settings.vm_cache_path


def test_resolution_order_env_then_dotenv_then_default(monkeypatch, tmp_path):
    monkeypatch.setenv("EW_DATA_DIR", str(tmp_path / "from-env"))
    assert datadirs.data_dir() == str(tmp_path / "from-env")

    monkeypatch.delenv("EW_DATA_DIR")
    env = tmp_path / ".env"
    # Absolute on whichever OS runs this: "C:/..." is relative on Linux.
    elsewhere = (tmp_path / "Somewhere" / "Else").as_posix()
    env.write_text(f'EW_DATA_DIR="{elsewhere}"\n', encoding="utf-8")
    monkeypatch.setattr(datadirs, "ROOT", str(tmp_path))
    assert Path(datadirs.data_dir()) == Path(elsewhere)

    env.write_text("# nothing set\n", encoding="utf-8")
    assert Path(datadirs.data_dir()) == tmp_path / "data", "old in-project default"


def test_nothing_writes_live_data_into_the_project_by_a_hard_coded_path():
    """The six places that used to build `<project>/data` or `<project>/vm/cache`
    from their own file location now ask the resolver."""
    bad = []
    for path in list((ROOT / "app").rglob("*.py")) + list((ROOT / "vm").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for needle in ('/ "data" /', '/ "vm" / "cache"', '"cache")\n',
                       'os.path.dirname(here), "data"'):
            if needle in text and path.name != "datadirs.py":
                bad.append(f"{path.relative_to(ROOT)}: {needle.strip()}")
    assert not bad, bad


# ------------------------------------------------------------ the daily copy

def _db(path: Path, rows: int) -> Path:
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS t (n INTEGER)")
    con.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(rows)])
    con.commit()
    return path, con


def test_a_copy_is_consistent_and_includes_what_is_still_in_the_wal(tmp_path):
    src, con = _db(tmp_path / "live.db", 50)           # committed, still in the WAL
    out = dbbackup.snapshot(src=src, dest_dir=tmp_path / "backups")
    con.close()
    copy = sqlite3.connect(out)
    assert copy.execute("SELECT count(*) FROM t").fetchone()[0] == 50
    assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    copy.close()
    assert not list((tmp_path / "backups").glob("*.part")), "no half-written file left"


def test_once_a_day_and_only_the_newest_three_kept(tmp_path):
    src, con = _db(tmp_path / "live.db", 1)
    con.close()
    dest = tmp_path / "backups"
    dest.mkdir()
    for day in ("20261001", "20261002", "20261003", "20261004"):
        (dest / f"exposurewall-{day}-060000.db").write_bytes(b"old")
    first = dbbackup.snapshot(src=src, dest_dir=dest)
    assert first is not None
    assert dbbackup.snapshot(src=src, dest_dir=dest) is None, "today's copy already exists"
    kept = sorted(p.name for p in dest.glob("exposurewall-*.db"))
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    assert len(kept) == 3 and kept[-1].startswith(f"exposurewall-{today}-")
    assert "exposurewall-20261001-060000.db" not in kept


def test_no_database_yet_means_nothing_to_copy(tmp_path):
    assert dbbackup.snapshot(src=tmp_path / "missing.db", dest_dir=tmp_path / "b") is None


def test_a_failed_copy_never_stops_the_refresh(monkeypatch):
    def boom(**_):
        raise OSError("disk full")
    monkeypatch.setattr(dbbackup, "snapshot", boom)
    assert REAL_DAILY_SNAPSHOT() is None


def test_backups_sit_in_the_data_folder_not_the_project():
    assert dbbackup.backup_dir() == settings.data_path / "backups"


def test_the_suite_never_copies_the_live_database():
    """tests/conftest.py stubs the refresh hook for every test."""
    assert dbbackup.daily_snapshot() is None
