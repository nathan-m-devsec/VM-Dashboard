"""The cutover bundle: what the server needs that a refresh
cannot rebuild -- the database, and the VM half's notes, trend history,
first-seen dates and console pins -- in one folder, with checksums.

The plan before this copied only the database, and would have lost the asset
notes, every trend chart's history and the age of every failing patch.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import timedelta
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs import cutover
from app.models import JobRun
from app.routes.jobs import _utcnow, running_job


def cache_file(folder, name, data):
    (folder / name).write_text(json.dumps({"fetched_at": "2026-10-14T08:00:00+00:00",
                                           "data": data}), encoding="utf-8")


def make_source(tmp_path):
    db = tmp_path / "live.db"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE decision (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("INSERT INTO decision (who) VALUES ('Alex Analyst')")
    con.commit()
    con.close()
    cache = tmp_path / "vm-cache"
    cache.mkdir()
    cache_file(cache, "annotations.json", {"asset:ws-1": {"note": "decom in Nov"}})
    cache_file(cache, "history.json", [{"date": "2026-10-13"}, {"date": "2026-10-14"}])
    cache_file(cache, "first_seen_ninjaone.json", {"kb1|ws-1": "2026-06-19"})
    (cache / "console_10.0.0.1.fp").write_text("ab" * 32, encoding="utf-8")
    cache_file(cache, "rapid7_assets.json", [{"id": 1}])          # rebuilt by a refresh
    (cache / "history.json.tmp").write_text("{", encoding="utf-8")  # a write in flight
    return db, cache


def test_the_bundle_holds_exactly_what_a_refresh_cannot_rebuild(tmp_path):
    db, cache = make_source(tmp_path)
    s = cutover.bundle(tmp_path / "out", db_src=db, cache_dir=cache)
    out = Path(s["folder"])

    con = sqlite3.connect(str(out / "exposurewall.db"))
    assert con.execute("SELECT who FROM decision").fetchall() == [("Alex Analyst",)]
    con.close()
    assert sorted(p.name for p in (out / "vm-cache").iterdir()) == [
        "annotations.json", "console_10.0.0.1.fp", "first_seen_ninjaone.json", "history.json"]
    assert {f["name"]: f["entries"] for f in s["vm_files"]}["history.json"] == 2
    assert s["missing"] == []


def test_the_checksums_are_in_sha256sum_format_and_match(tmp_path):
    db, cache = make_source(tmp_path)
    out = tmp_path / "out"
    cutover.bundle(out, db_src=db, cache_dir=cache)
    folder = next(out.iterdir())
    raw = (folder / "SHA256SUMS").read_bytes()
    assert b"\r" not in raw, "a CR makes sha256sum on the server miss every file"
    lines = raw.decode("utf-8").splitlines()
    assert len(lines) == 5
    for line in lines:
        digest, path = line.split("  ")
        assert "\\" not in path                       # checked on Linux
        assert hashlib.sha256((folder / path).read_bytes()).hexdigest() == digest


def test_a_missing_vm_file_is_reported_not_fatal(tmp_path):
    db, cache = make_source(tmp_path)
    (cache / "annotations.json").unlink()
    s = cutover.bundle(tmp_path / "out", db_src=db, cache_dir=cache)
    assert s["missing"] == ["annotations.json"]


def test_a_refresh_in_progress_is_seen_and_a_long_dead_one_is_not(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'j.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(JobRun(job="full", status="running", trigger="scheduled",
                     started_at=_utcnow() - timedelta(days=3)))
        s.commit()
        assert running_job(s) is None                  # a crashed run from days ago
        s.add(JobRun(job="full", status="running", trigger="scheduled",
                     started_at=_utcnow() - timedelta(minutes=10)))
        s.commit()
        assert running_job(s) == "full"
