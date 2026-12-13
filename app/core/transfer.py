"""Moving this dashboard's history to another machine, from the browser.

The first deploy used to need infra at a terminal: make a bundle on the laptop
(app/jobs/cutover.py), copy it to the VM, check its checksums, then copy it
into the Docker volumes with the container stopped. Every step was one somebody
could get wrong, and the person who knew the data was not the one typing.

Now the server starts empty and the person moving it does the rest from the
Collection page:

  - on the old machine, "Download history" writes one zip: the database (a
    consistent copy, through SQLite's backup), the vuln-management files a
    refresh cannot rebuild (asset notes, trend history, first-seen dates) and a
    manifest with every member's checksum;
  - on the new machine, "Import history" takes that zip in chunks (Cloudflare
    caps a request's size, and the zip is ~90 MB), checks it, shows what it
    holds beside what this server holds, and on confirmation copies it into the
    LIVE database with SQLite's backup API. No restart, no volume commands.

Why the whole database rather than a list of tables: it is what the cutover
bundle already carried, so nothing a person or a one-off job ever built up
(decisions, the supplier watchlist, the CVE history the backfill jobs reached
back for) can be missed by a list that forgot a table.

What keeps it from overwriting real work:
  - it only accepts an import while this server holds no decisions of its own,
    or none newer than its last import (so a wrong file can be replaced, but
    nothing anyone decided here ever is);
  - it holds the one refresh slot and is refused while a refresh runs;
  - it copies this server's database and files aside before it starts;
  - a console certificate pin is never taken from an upload: both halves pin
    the certificate committed in config/.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import threading
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from app.config import settings

log = logging.getLogger("exposurewall.transfer")

FORMAT = "exposure-dashboard-history"
VERSION = 1

DB_MEMBER = "exposurewall.db"
MANIFEST = "manifest.json"
VM_DIR = "vm-cache/"
# The vuln-management files a refresh cannot rebuild (see app/jobs/cutover.py),
# without the console pins: those are never taken from an upload.
# host_snapshots.json: the per-asset counts behind Posture's "Estate and
# findings", which no refresh can rebuild for past days.
VM_FIXED = ("annotations.json", "history.json", "host_snapshots.json")
VM_FIRST_SEEN = re.compile(r"^first_seen_[a-z0-9_]{1,40}\.json$")

EXPORT_NAME = re.compile(r"^exposure-dashboard-history-\d{8}-\d{6}\.zip$")
KEEP_EXPORTS = 2

MAX_UPLOAD = 2 * 1024 ** 3          # the zip; today's is ~90 MB
MAX_CHUNK = 32 * 1024 ** 2          # under Cloudflare's request-size cap
MAX_DB = 16 * 1024 ** 3             # unpacked: a zip that inflates past this is refused
MAX_VM_FILE = 256 * 1024 ** 2
# The whole of an upload, not just each part: a small
# zip whose manifest, or many first_seen files, inflate to GBs in memory.
MAX_MANIFEST = 1024 ** 2
MAX_VM_MEMBERS = 64
MAX_VM_TOTAL = 1024 ** 3

# A database without these is not this app's.
REQUIRED_TABLES = frozenset({"finding", "job_run", "cve", "asset", "item"})

# Where people's decisions are timestamped. The import is refused once any of
# these is newer than the last import (or exists at all, if there was none).
# The software baseline job (app/jobs/software_baseline.py) writes verdicts
# too, under its own name; those are not anyone's decision.
DECISION_TIMES = (
    ("finding", "state_at", "a triage decision", None),
    ("software_classification", "decided_at", "a software verdict",
     "decided_by <> 'baseline (automated)'"),
    ("software_dependency", "recorded_at", "a software dependency", None),
    ("referral", "raised_at", "a referral", None),
    ("item_disposition", "reinstated_at", "a reinstated item", None),
    ("tracked_event", "created_at", "a tracked event", None),
    ("tracked_note", "created_at", "a tracked-event note", None),
    ("raising_version", "saved_at", "a change to the raising-to matrix", None),
)


class TransferError(Exception):
    """A refusal or failure with a message fit to show on the page."""


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def transfer_dir() -> Path:
    return settings.data_path / "transfer"


def _incoming() -> Path:
    return transfer_dir() / "incoming"


def _marker() -> Path:
    return transfer_dir() / "imported.json"


def _cache_dir(cache_dir: Path | None) -> Path:
    return cache_dir or settings.vm_cache_path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------- what a database holds


def _tables(con: sqlite3.Connection) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _columns(con: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in con.execute(f'PRAGMA table_info("{table}")')}


def _count(con, tables, sql, table) -> int | None:
    if table not in tables:
        return None
    try:
        return int(con.execute(sql).fetchone()[0] or 0)
    except sqlite3.Error:
        return None


def summarise_db(path: Path) -> dict:
    """What a database holds, in the words the page uses. Read-only, and
    tolerant of an older copy that lacks a table or column."""
    con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        t = _tables(con)
        last = None
        if "job_run" in t:
            last = con.execute(
                "SELECT MAX(finished_at) FROM job_run WHERE job IN ('full', 'morning') "
                "AND status = 'ok'").fetchone()[0]
        return {
            "triage_decisions": _count(con, t, "SELECT COUNT(*) FROM finding "
                                               "WHERE state_by IS NOT NULL", "finding"),
            "software_verdicts": _count(con, t, "SELECT COUNT(*) FROM software_classification",
                                        "software_classification"),
            "software_dependencies": _count(con, t, "SELECT COUNT(*) FROM software_dependency",
                                            "software_dependency"),
            "referrals": _count(con, t, "SELECT COUNT(*) FROM referral", "referral"),
            "reinstated_items": _count(con, t, "SELECT COUNT(*) FROM item_disposition "
                                               "WHERE reinstated_at IS NOT NULL",
                                       "item_disposition"),
            "tracked_events": _count(con, t, "SELECT COUNT(*) FROM tracked_event", "tracked_event"),
            "raising_versions": _count(con, t, "SELECT COUNT(*) FROM raising_version",
                                       "raising_version"),
            "tracked_notes": _count(con, t, "SELECT COUNT(*) FROM tracked_note "
                                            "WHERE deleted_at IS NULL", "tracked_note"),
            "suppliers": _count(con, t, "SELECT COUNT(*) FROM vendor WHERE active = 1", "vendor"),
            "cves": _count(con, t, "SELECT COUNT(*) FROM cve", "cve"),
            "hosts": _count(con, t, "SELECT COUNT(DISTINCT hostname) FROM asset", "asset"),
            "last_full_refresh": str(last) if last else None,
        }
    finally:
        con.close()


def _vm_entries(raw: bytes) -> int | None:
    try:
        data = json.loads(raw.decode("utf-8")).get("data")
    except (ValueError, AttributeError, UnicodeDecodeError):
        return None
    return len(data) if isinstance(data, (list, dict)) else None


def summarise_vm(files: dict[str, bytes]) -> dict:
    """Asset notes, trend days and first-seen dates, from the files' bytes."""
    first_seen = sum(_vm_entries(raw) or 0 for name, raw in files.items()
                     if VM_FIRST_SEEN.match(name))
    return {"asset_notes": _vm_entries(files["annotations.json"])
            if "annotations.json" in files else 0,
            "trend_days": _vm_entries(files["history.json"]) if "history.json" in files else 0,
            "first_seen_dates": first_seen}


def _vm_wanted(cache_dir: Path) -> list[Path]:
    wanted = [cache_dir / n for n in VM_FIXED]
    wanted += sorted(p for p in cache_dir.glob("first_seen_*.json") if VM_FIRST_SEEN.match(p.name))
    return [p for p in wanted if p.is_file()]


def this_server(*, db_file: Path | None = None, cache_dir: Path | None = None) -> dict:
    """The same summary for the database and files this server runs on."""
    db_file = db_file or settings.db_file
    summary = summarise_db(db_file) if db_file.exists() else {}
    files = {p.name: p.read_bytes() for p in _vm_wanted(_cache_dir(cache_dir))}
    return {**summary, **summarise_vm(files)}


# ---------------------------------------------------------------- may this server take an import


def _latest_decision(db_file: Path) -> tuple[str | None, str | None]:
    """The newest timestamped decision in the database, and what kind it was."""
    if not db_file.exists():
        return None, None
    con = sqlite3.connect(f"file:{db_file.as_posix()}?mode=ro", uri=True)
    try:
        tables = _tables(con)
        best, kind = None, None
        for table, column, label, where in DECISION_TIMES:
            if table not in tables or column not in _columns(con, table):
                continue
            value = con.execute(f'SELECT MAX("{column}") FROM "{table}"'
                                + (f" WHERE {where}" if where else "")).fetchone()[0]
            if value and (best is None or str(value) > best):
                best, kind = str(value), label
        return best, kind
    finally:
        con.close()


def _annotations_hash(cache_dir: Path) -> str | None:
    """A fingerprint of the asset notes, or None when there are none."""
    path = cache_dir / "annotations.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8")).get("data")
    except (OSError, ValueError, AttributeError):
        return None
    if not data:
        return None
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()


def read_marker() -> dict | None:
    try:
        return json.loads(_marker().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def import_state(*, db_file: Path | None = None, cache_dir: Path | None = None) -> dict:
    """Whether this server will take an import, and if not, why not.

    Open while nothing anyone decided here would be overwritten: no decision
    at all, or none since the last import. Asset notes have only a date, so
    they are compared by content with what the last import wrote.
    """
    db_file = db_file or settings.db_file
    cache_dir = _cache_dir(cache_dir)
    marker = read_marker()
    latest, kind = _latest_decision(db_file)
    notes = _annotations_hash(cache_dir)
    when = marker["at"] if marker else None

    if latest and (when is None or latest > when):
        return {"open": False, "imported": marker,
                "reason": f"This dashboard holds decisions of its own (the latest is {kind}, "
                          f"{latest[:16]} UTC). An import would overwrite them, so it is "
                          "switched off here."}
    if notes and notes != (marker or {}).get("annotations_sha256"):
        return {"open": False, "imported": marker,
                "reason": "This dashboard holds asset notes of its own. An import would "
                          "overwrite them, so it is switched off here."}
    return {"open": True, "imported": marker, "reason": None}


# ---------------------------------------------------------------- export


def export(made_by: str, *, db_src: Path | None = None, cache_dir: Path | None = None,
           dest: Path | None = None) -> dict:
    """Write the history zip; returns its name, size and what it holds."""
    from app.core.dbbackup import snapshot

    dest = dest or transfer_dir()
    dest.mkdir(parents=True, exist_ok=True)
    stamp = _now().strftime("%Y%m%d-%H%M%S")
    work = dest / f".export-{stamp}-{uuid.uuid4().hex[:6]}"
    work.mkdir()
    try:
        copied = snapshot(src=db_src, dest_dir=work, once_per_day=False, keep=1)
        if copied is None:
            raise TransferError("There is no database here to export.")
        con = sqlite3.connect(str(copied))
        try:
            verdict = con.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            con.close()
        if verdict != "ok":
            raise TransferError("The copy of the database failed its integrity check; "
                                "nothing was exported.")
        vm = {p.name: p.read_bytes() for p in _vm_wanted(_cache_dir(cache_dir))}
        summary = {**summarise_db(copied), **summarise_vm(vm)}
        manifest = {
            "format": FORMAT, "version": VERSION,
            "made_at": _now().isoformat(timespec="seconds"), "made_by": made_by,
            "members": {DB_MEMBER: {"sha256": _sha256(copied), "bytes": copied.stat().st_size},
                        **{VM_DIR + name: {"sha256": hashlib.sha256(raw).hexdigest(),
                                           "bytes": len(raw)} for name, raw in vm.items()}},
            "summary": summary,
        }
        out = dest / f"exposure-dashboard-history-{stamp}.zip"
        part = out.with_name(out.name + ".part")
        with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            z.writestr(MANIFEST, json.dumps(manifest, indent=2))
            z.write(copied, DB_MEMBER)
            for name, raw in vm.items():
                z.writestr(VM_DIR + name, raw)
        part.replace(out)                   # a half-written zip never looks finished
    finally:
        shutil.rmtree(work, ignore_errors=True)

    for old in sorted(dest.glob("exposure-dashboard-history-*.zip"))[:-KEEP_EXPORTS]:
        try:
            old.unlink()
        except OSError:
            log.warning("could not remove old export %s", old.name)
    log.info("history exported to %s (%d bytes) by %s", out.name, out.stat().st_size, made_by)
    return {"name": out.name, "bytes": out.stat().st_size, "summary": summary,
            "made_at": manifest["made_at"]}


def exports(dest: Path | None = None) -> list[dict]:
    dest = dest or transfer_dir()
    found = sorted((p for p in dest.glob("exposure-dashboard-history-*.zip")
                    if EXPORT_NAME.match(p.name)), reverse=True)
    return [{"name": p.name, "bytes": p.stat().st_size} for p in found]


def export_path(name: str, dest: Path | None = None) -> Path | None:
    """The file for a download link, or None. Only names this module writes."""
    if not EXPORT_NAME.match(name or ""):
        return None
    path = (dest or transfer_dir()) / name
    return path if path.is_file() else None


# ---------------------------------------------------------------- checking an upload


def check_bundle(zip_path: Path, work: Path) -> dict:
    """Open, verify and unpack an uploaded zip into `work`.

    Reads only the members it expects, by exact name (never a path taken from
    the zip), checks each against the manifest's checksum and size, and opens
    the database read-only to check it is this app's and intact. Returns the
    manifest, what the upload holds, and the unpacked paths.
    """
    try:
        z = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError):
        raise TransferError("That file is not a history export (not a zip).") from None
    with z:
        names = set(z.namelist())
        if MANIFEST not in names:
            raise TransferError("That zip is not a history export (no manifest).")
        if z.getinfo(MANIFEST).file_size > MAX_MANIFEST:
            raise TransferError("The export's manifest is far too large to be one.")
        try:
            manifest = json.loads(z.read(MANIFEST).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise TransferError("The export's manifest is unreadable.") from None
        if manifest.get("format") != FORMAT:
            raise TransferError("That zip is not a history export.")
        if manifest.get("version") != VERSION:
            raise TransferError("That export was made by a different version of the "
                                "dashboard; make a new one on the old machine.")
        members = manifest.get("members") or {}
        if not isinstance(members, dict):
            raise TransferError("The export's manifest is unreadable.")
        if DB_MEMBER not in members or DB_MEMBER not in names:
            raise TransferError("The export holds no database.")
        vm_members = [m for m in members if m.startswith(VM_DIR) and m in names]
        if len(vm_members) > MAX_VM_MEMBERS:
            raise TransferError("The export holds far more dashboard files than any export "
                                "makes, so it is refused.")
        if sum(z.getinfo(m).file_size for m in vm_members) > MAX_VM_TOTAL:
            raise TransferError("The export's dashboard files are far too large, so it "
                                "is refused.")

        work.mkdir(parents=True, exist_ok=True)
        db_out = work / DB_MEMBER
        _unpack(z, DB_MEMBER, db_out, members[DB_MEMBER], MAX_DB)

        vm: dict[str, bytes] = {}
        for member, meta in members.items():
            if not member.startswith(VM_DIR):
                continue
            name = member[len(VM_DIR):]
            if name not in VM_FIXED and not VM_FIRST_SEEN.match(name):
                continue                    # never a pin, never anything unexpected
            if member not in names:
                raise TransferError(f"The export is missing {name}.")
            raw = _read_member(z, member, meta, MAX_VM_FILE)
            try:
                record = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise TransferError(f"{name} in the export is not valid JSON.") from None
            if not isinstance(record, dict) or "data" not in record:
                raise TransferError(f"{name} in the export is not a dashboard file.")
            vm[name] = raw

    con = sqlite3.connect(f"file:{db_out.as_posix()}?mode=ro", uri=True)
    try:
        try:
            verdict = con.execute("PRAGMA quick_check").fetchone()[0]
            tables = _tables(con)
            # This app defines no triggers or views. One in an upload would run
            # inside every write the app makes afterwards.
            extras = con.execute("SELECT COUNT(*) FROM sqlite_master "
                                 "WHERE type IN ('trigger', 'view')").fetchone()[0]
        except sqlite3.DatabaseError:
            raise TransferError("The database in the export is not a database.") from None
    finally:
        con.close()
    if verdict != "ok":
        raise TransferError("The database in the export failed its integrity check.")
    if not REQUIRED_TABLES <= tables:
        raise TransferError("The database in the export is not this dashboard's.")
    if extras:
        raise TransferError("The database in the export holds triggers or views this "
                            "dashboard never makes, so it is refused.")

    return {"manifest": {k: manifest.get(k) for k in ("made_at", "made_by")},
            "summary": {**summarise_db(db_out), **summarise_vm(vm)},
            "db": db_out, "vm": vm}


def _unpack(z: zipfile.ZipFile, member: str, out: Path, meta: dict, cap: int) -> None:
    info = z.getinfo(member)
    if info.file_size > cap or info.file_size != meta.get("bytes"):
        raise TransferError(f"{member} in the export is not the size its manifest says.")
    h, written = hashlib.sha256(), 0
    with z.open(info) as src, open(out, "wb") as dst:
        for block in iter(lambda: src.read(1 << 20), b""):
            written += len(block)
            if written > cap:
                raise TransferError(f"{member} in the export is too large.")
            h.update(block)
            dst.write(block)
    if h.hexdigest() != meta.get("sha256"):
        raise TransferError(f"{member} in the export does not match its checksum; "
                            "the file was damaged on the way. Upload it again.")


def _read_member(z: zipfile.ZipFile, member: str, meta: dict, cap: int) -> bytes:
    info = z.getinfo(member)
    if info.file_size > cap or info.file_size != meta.get("bytes"):
        raise TransferError(f"{member} in the export is not the size its manifest says.")
    raw = z.read(member)
    if hashlib.sha256(raw).hexdigest() != meta.get("sha256"):
        raise TransferError(f"{member} in the export does not match its checksum; "
                            "the file was damaged on the way. Upload it again.")
    return raw


# ---------------------------------------------------------------- applying it


def _merge_history(mine: list, theirs: list) -> list:
    """The trend points: the export's, plus any day only this server has."""
    by_date = {h.get("date"): h for h in mine if isinstance(h, dict)}
    by_date.update({h.get("date"): h for h in theirs if isinstance(h, dict)})
    return sorted(by_date.values(), key=lambda h: str(h.get("date") or ""))[-400:]


def _merge_first_seen(mine: dict, theirs: dict) -> dict:
    """First seen is the EARLIER of the two dates, for every key either has."""
    merged = dict(mine)
    for key, date in theirs.items():
        merged[key] = min(date, merged[key]) if key in merged else date
    return merged


def _write_cache_file(path: Path, record: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(record), encoding="utf-8")
    os.replace(tmp, path)


def _load_record(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def apply_bundle(checked: dict, made_by: str, *, db_file: Path | None = None,
                 cache_dir: Path | None = None, engine=None, migrate=None) -> dict:
    """Copy a checked upload into this server's live database and files.

    The database goes in through SQLite's backup API, page by page into the
    live file, so the app keeps serving and no restart is needed; the pooled
    connections are then dropped and the schema brought up to this version.
    Runs left "running" in the copy are closed: they belonged to the old
    machine's process.
    """
    db_file = db_file or settings.db_file
    cache_dir = _cache_dir(cache_dir)
    if engine is None:
        from app.db import engine as live_engine
        engine = live_engine
    stamp = _now().strftime("%Y%m%d-%H%M%S")

    # This server's own copy, set aside first.
    aside = transfer_dir() / f"before-import-{stamp}"
    aside.mkdir(parents=True, exist_ok=True)
    if db_file.exists():
        from app.core.dbbackup import snapshot
        snapshot(src=db_file, dest_dir=aside, once_per_day=False, keep=1)
    for path in _vm_wanted(cache_dir):
        shutil.copy2(path, aside / path.name)
    for old in sorted(transfer_dir().glob("before-import-*"))[:-1]:
        shutil.rmtree(old, ignore_errors=True)

    src = sqlite3.connect(f"file:{Path(checked['db']).as_posix()}?mode=ro", uri=True)
    dst = sqlite3.connect(str(db_file), timeout=60)
    try:
        src.backup(dst)
        dst.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        dst.close()
        src.close()
    engine.dispose()

    if migrate is None:
        from app.db import init_db as migrate
    migrate()                               # an older copy gains this version's columns

    con = sqlite3.connect(str(db_file), timeout=60)
    try:
        closed = con.execute(
            "UPDATE job_run SET status = 'error', finished_at = ?, error = ? "
            "WHERE status = 'running'",
            (_now().isoformat(sep=" "),
             "closed on import: was running on the machine this history came from")).rowcount
        con.commit()
    finally:
        con.close()

    files = dict(checked["vm"])
    cache_dir.mkdir(parents=True, exist_ok=True)
    for name, raw in files.items():
        incoming = json.loads(raw.decode("utf-8"))
        path = cache_dir / name
        mine = _load_record(path) or {}
        if name == "history.json" and isinstance(mine.get("data"), list) \
                and isinstance(incoming.get("data"), list):
            incoming["data"] = _merge_history(mine["data"], incoming["data"])
        elif name == "host_snapshots.json" and isinstance(mine.get("data"), dict) \
                and isinstance(incoming.get("data"), dict):
            # Days from both machines; a day this one already holds is its own.
            both = {**incoming["data"], **mine["data"]}
            incoming["data"] = {d: both[d] for d in sorted(both)[-100:]}
        elif VM_FIRST_SEEN.match(name) and isinstance(mine.get("data"), dict) \
                and isinstance(incoming.get("data"), dict):
            incoming["data"] = _merge_first_seen(mine["data"], incoming["data"])
        _write_with_lock(name, path, incoming)

    marker = {"at": _now().isoformat(sep=" ", timespec="seconds"), "by": made_by,
              "export_made_at": checked["manifest"].get("made_at"),
              "export_made_by": checked["manifest"].get("made_by"),
              "summary": checked["summary"], "runs_closed": closed,
              "annotations_sha256": _annotations_hash(cache_dir)}
    _marker().parent.mkdir(parents=True, exist_ok=True)
    _write_cache_file(_marker(), marker)
    log.warning("history imported by %s from an export made %s by %s",
                made_by, marker["export_made_at"], marker["export_made_by"])
    return marker


def _write_with_lock(name: str, path: Path, record: dict) -> None:
    """Under the VM half's own write lock where it is loaded (annotations are
    saved from the page), so an import never interleaves with a save."""
    try:
        import cache  # vm/ is on sys.path via app.vm_mount
    except ImportError:
        _write_cache_file(path, record)
        return
    with cache.write_lock(name[:-len(".json")]) as locked:
        if not locked:
            raise TransferError("A note was being saved at the same moment; import again.")
        _write_cache_file(path, record)


# ---------------------------------------------------------------- the one transfer at a time


class Transfer:
    """The upload, check and import, one at a time, held in this process.

    Phases: idle -> uploading -> checking -> ready -> importing -> done,
    or failed from any of them. An export is its own short phase.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reset()

    def _reset(self) -> None:
        self.id: str | None = None
        self.phase = "idle"
        self.size = 0
        self.received = 0
        self.error: str | None = None
        self.checked: dict | None = None
        self.result: dict | None = None
        self.by: str | None = None

    def public(self) -> dict:
        with self._lock:
            checked = self.checked or {}
            return {"id": self.id, "phase": self.phase, "size": self.size,
                    "received": self.received, "error": self.error,
                    "upload": {"manifest": checked.get("manifest"),
                               "summary": checked.get("summary")} if checked else None,
                    "result": self.result}

    def busy(self) -> bool:
        with self._lock:
            return self.phase in ("checking", "importing", "exporting")

    # ---- export
    def start_export(self) -> None:
        with self._lock:
            if self.phase in ("uploading", "checking", "ready", "importing", "exporting"):
                raise TransferError("An upload is in progress here; finish or cancel it first.")
            self._reset()
            self.phase = "exporting"

    def finish_export(self, result: dict | None, error: str | None) -> None:
        with self._lock:
            self.phase = "failed" if error else "exported"
            self.error, self.result = error, result

    # ---- upload
    def begin(self, size: int, by: str) -> dict:
        if not 0 < size <= MAX_UPLOAD:
            raise TransferError("That file is empty or far too large to be a history export.")
        with self._lock:
            if self.phase in ("checking", "importing", "exporting"):
                raise TransferError("Another transfer is in progress.")
            # Someone else's upload, mid-way or checked and waiting, is theirs to
            # restart or cancel; the same person, in a
            # second tab, may start again.
            if self.phase in ("uploading", "ready") and by != self.by:
                raise TransferError(f"{self.by} has an upload in progress; they can "
                                    "cancel it.")
            self._reset()
            shutil.rmtree(_incoming(), ignore_errors=True)
            _incoming().mkdir(parents=True)
            self.id = uuid.uuid4().hex
            (_incoming() / "upload.zip").write_bytes(b"")
            self.phase, self.size, self.by = "uploading", size, by
            return {"id": self.id, "received": 0}

    def expect(self, upload_id: str, offset: int) -> None:
        """Raise as append() would, before the piece has been read."""
        with self._lock:
            if upload_id != self.id or self.phase != "uploading":
                raise TransferError("That upload is no longer in progress; start again.")
            if offset != self.received:
                raise _Offset(self.received)

    def append(self, upload_id: str, offset: int, data: bytes) -> dict:
        with self._lock:
            if upload_id != self.id or self.phase != "uploading":
                raise TransferError("That upload is no longer in progress; start again.")
            if offset != self.received:
                raise _Offset(self.received)
            if not data or len(data) > MAX_CHUNK or self.received + len(data) > self.size:
                raise TransferError("That piece of the upload is the wrong size.")
            with open(_incoming() / "upload.zip", "ab") as f:
                f.write(data)
            self.received += len(data)
            complete = self.received == self.size
            if complete:
                self.phase = "checking"
        if complete:
            threading.Thread(target=self._check, name="transfer-check", daemon=True).start()
        return {"received": self.received, "complete": complete}

    def _check(self) -> None:
        try:
            checked = check_bundle(_incoming() / "upload.zip", _incoming() / "unpacked")
        except TransferError as exc:
            self._fail(str(exc))
            return
        except Exception:  # noqa: BLE001
            log.exception("checking an uploaded history export failed")
            self._fail("The upload could not be checked; the server log has the detail.")
            return
        with self._lock:
            self.checked, self.phase = checked, "ready"

    def _fail(self, message: str) -> None:
        with self._lock:
            self.phase, self.error = "failed", message
        shutil.rmtree(_incoming(), ignore_errors=True)

    # ---- import
    def start_import(self, upload_id: str, by: str) -> dict:
        with self._lock:
            if upload_id != self.id or self.phase != "ready" or not self.checked:
                raise TransferError("There is no checked upload to import; upload it again.")
            self.phase, self.by = "importing", by
            return self.checked

    def finish_import(self, result: dict | None, error: str | None) -> None:
        with self._lock:
            self.phase = "failed" if error else "done"
            self.error, self.result, self.checked = error, result, None
        shutil.rmtree(_incoming(), ignore_errors=True)

    def cancel(self, by: str | None = None) -> None:
        with self._lock:
            if self.phase in ("checking", "importing", "exporting"):
                raise TransferError("It is too late to cancel: that step is running.")
            if by is not None and self.phase in ("uploading", "ready") and by != self.by:
                raise TransferError(f"That upload is {self.by}'s; only they can cancel it.")
            self._reset()
        shutil.rmtree(_incoming(), ignore_errors=True)


class _Offset(TransferError):
    """The piece arrived out of order; says where the upload is up to."""

    def __init__(self, received: int) -> None:
        super().__init__("That piece of the upload arrived out of order.")
        self.received = received


TRANSFER = Transfer()
