"""The cutover bundle: everything a new server needs that a refresh cannot rebuild.

A new server starts empty, and a full refresh refills everything that comes
from the vendor APIs. What it cannot refill exists only where the dashboard
has been running until now:

  - the database: every triage decision (who, when, why), the supplier
    watchlist, and the CVE history the backfill jobs reached back for;
  - three kinds of file in the vuln-management cache folder:
      annotations.json     notes, status and tickets against assets and updates
      history.json         one point a day behind the trend charts
      first_seen_*.json    when each failing patch was first seen, so
                           "failing for 117 days" survives the move
  - the console certificate pins (console_*.fp), as a spare: both halves now
    pin the certificate committed in config/, so these are only read if that
    file is missing.

This puts them in one folder with a SHA256SUMS file, so the copy can be
checked on the server (`sha256sum -c SHA256SUMS`). Run it on the machine being
retired, when no refresh is running; docs/DEPLOY.md has the rest.

The Collection page's "Move to a new server" (app/core/transfer.py) does the
same from the browser and needs nobody at the VM; this stays as the fallback.

    python -m app.jobs.cutover
"""
from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.config import settings
from app.core.dbbackup import snapshot

log = logging.getLogger("exposurewall.cutover")

DB_NAME = "exposurewall.db"          # the name the server's volume expects
VM_FILES = ("annotations.json", "history.json")
VM_PATTERNS = ("first_seen_*.json", "console_*.fp")


def _entries(path: Path) -> int | None:
    """How many entries a cache file holds, for the summary (None if unreadable)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8")).get("data")
    except (OSError, ValueError, AttributeError):
        return None
    return len(data) if isinstance(data, (list, dict)) else None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def bundle(dest_root: Path | None = None, *, db_src: Path | None = None,
           cache_dir: Path | None = None) -> dict:
    """Write the bundle to a new folder under `dest_root` and describe it."""
    dest_root = dest_root or settings.data_path / "transfer"
    cache_dir = cache_dir or settings.vm_cache_path
    out = dest_root / f"cutover-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}"
    out.mkdir(parents=True)

    # The database through SQLite's backup, never a file copy: in WAL mode the
    # latest changes sit in exposurewall.db-wal beside it (see dbbackup.py).
    copied = snapshot(src=db_src, dest_dir=out, once_per_day=False, keep=1)
    if copied is None:
        raise FileNotFoundError(f"no database at {db_src or settings.db_file}")
    db = copied.replace(out / DB_NAME)
    con = sqlite3.connect(str(db))
    try:
        verdict = con.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        con.close()
    if verdict != "ok":
        raise RuntimeError(f"the copied database failed its check: {verdict}")

    vm_out = out / "vm-cache"
    vm_out.mkdir()
    wanted = [cache_dir / n for n in VM_FILES]
    for pattern in VM_PATTERNS:
        wanted += sorted(cache_dir.glob(pattern))
    files, missing = [], []
    for src in wanted:
        if not src.is_file():
            missing.append(src.name)
            continue
        # The cache writes temp-then-replace, so a plain copy is never half a file.
        shutil.copy2(src, vm_out / src.name)
        files.append({"name": src.name, "bytes": src.stat().st_size,
                      "entries": _entries(src) if src.suffix == ".json" else None})

    # sha256sum's own format, so the server checks the copy with one command.
    # Unix line endings even when written on Windows: sha256sum reads a \r as
    # part of the file name and reports every file missing.
    sums = [(db.relative_to(out).as_posix(), _sha256(db))]
    sums += [((vm_out / f["name"]).relative_to(out).as_posix(), _sha256(vm_out / f["name"]))
             for f in files]
    (out / "SHA256SUMS").write_text("".join(f"{h}  {p}\n" for p, h in sums),
                                    encoding="utf-8", newline="\n")

    return {"folder": str(out), "database_bytes": db.stat().st_size,
            "vm_files": files, "missing": missing}


def refresh_running() -> str | None:
    """The refresh in progress, if any, by the dashboard's own rule (the same
    one the Collection page uses, which ignores long-dead "running" rows)."""
    from app.db import session_scope
    from app.routes.jobs import running_job

    with session_scope() as s:
        return running_job(s)


if __name__ == "__main__":  # python -m app.jobs.cutover
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Bundle the database and the VM files a refresh cannot rebuild, for the server")
    parser.add_argument("--force", action="store_true",
                        help="bundle even though a refresh looks to be running")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    busy = refresh_running()
    if busy and not args.force:
        sys.exit(f"A refresh is running ({busy}). Wait for it to finish (the Collection page "
                 "shows it), then run this again. A copy taken now would miss its results.")

    summary = bundle()
    print(f"\nCutover bundle: {summary['folder']}")
    print(f"  {DB_NAME:44} {summary['database_bytes'] / 1e6:,.0f} MB  (integrity check ok)")
    for f in summary["vm_files"]:
        size = f"{f['bytes'] / 1e3:,.0f} KB" if f["bytes"] >= 1000 else f"{f['bytes']} bytes"
        count = f" ({f['entries']:,} entries)" if f["entries"] is not None else ""
        print(f"  {'vm-cache/' + f['name']:44} {size}{count}")
    for name in summary["missing"]:
        print(f"  {'vm-cache/' + name:44} not found - nothing to carry over")
    print(f"  {'SHA256SUMS':44} for checking the copy on the server\n")
    print("This holds live estate data. Move it over the internal network (e.g. scp),")
    print("never by email, Teams or a sync folder. Decisions made here from now on")
    print("are not in it. Next: docs/DEPLOY.md, 'The first deploy'.")
