"""Moving the history to a new server from the browser.

The first deploy needed infra at a terminal: a bundle made on the laptop,
copied to the VM, checked with sha256sum and copied into the Docker volumes
with the container stopped. Now the server starts empty and the person moving
it downloads the history on the old machine and uploads it on the new one, from
the Collection page (app/core/transfer.py, app/routes/transfer.py).

Pinned here: the zip carries exactly what a refresh cannot rebuild and never a
console pin; a damaged or foreign file is refused; the import replaces the live
database without a restart and closes the old machine's "running" rows; trend
days and first-seen dates are merged, not lost; and an import is refused once
anyone has decided anything on the server, or while a refresh runs.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.config import settings
from app.core import runguard, transfer
from app.db import Base
from app.models import Finding, JobRun, SoftwareClassification

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
H = {"X-Requested-With": "fetch"}


def cache_file(folder: Path, name: str, data) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps({"fetched_at": "2026-10-20T08:00:00+00:00",
                                           "data": data}), encoding="utf-8")


def make_db(path: Path, *, decided: bool = False, running: bool = False,
            baseline: bool = False, decided_at: datetime | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Finding(cve_id="CVE-2026-1", plane="corporate", confidence="vulnerable",
                      state="accepted" if decided else "open",
                      state_by="Alex Analyst" if decided else None,
                      state_at=(decided_at or NOW - timedelta(days=2)) if decided else None))
        s.add(JobRun(job="full", trigger="dashboard", status="ok",
                     started_at=NOW - timedelta(hours=3), finished_at=NOW - timedelta(hours=2)))
        if running:
            s.add(JobRun(job="full", trigger="dashboard", status="running",
                         started_at=NOW - timedelta(minutes=5)))
        if baseline:
            s.add(SoftwareClassification(vendor_key="7zip", product_key="7zip", vendor="7-Zip",
                                         product="7-Zip", verdict="approved",
                                         decided_by="baseline (automated)", decided_at=NOW))
        s.commit()
    engine.dispose()


@pytest.fixture
def old_machine(tmp_path):
    """The laptop: a decision, a run its process left "running", and the VM files."""
    root = tmp_path / "old"
    db = root / "data" / "exposurewall.db"
    make_db(db, decided=True, running=True)
    vm = root / "vm"
    cache_file(vm, "annotations.json", {"asset:ws-1": {"note": "decom in Nov",
                                                       "updated": "2026-10-19"}})
    cache_file(vm, "history.json", [{"date": "2026-10-18", "a": 1}, {"date": "2026-10-19", "a": 2}])
    cache_file(vm, "first_seen_ninjaone.json", {"kb1|ws-1": "2026-06-19", "kb2|ws-2": "2026-09-01"})
    cache_file(vm, "rapid7_assets.json", [{"id": 1}])                 # a refresh rebuilds it
    (vm / "console_10.0.0.1.fp").write_text("ab" * 32, encoding="utf-8")
    return db, vm


@pytest.fixture
def server(tmp_path, monkeypatch):
    """The new server: an empty database and its own data folders, as settings."""
    root = tmp_path / "server"
    db = root / "data" / "exposurewall.db"
    make_db(db)
    vm = root / "vm"
    vm.mkdir(parents=True)
    monkeypatch.setattr(settings, "db_path", str(db))
    monkeypatch.setattr(settings, "data_dir", str(root / "data"))
    monkeypatch.setattr(settings, "vm_cache_dir", str(vm))
    return db, vm


def export_from(old, dest: Path) -> Path:
    db, vm = old
    made = transfer.export("Alex Analyst", db_src=db, cache_dir=vm, dest=dest)
    return dest / made["name"]


def migrate_for(db: Path):
    def run():
        engine = create_engine(f"sqlite:///{db}")
        Base.metadata.create_all(engine)
        engine.dispose()
    return run


# ---------------------------------------------------------------- the export


def test_the_zip_holds_what_a_refresh_cannot_rebuild_and_never_a_pin(old_machine, tmp_path):
    path = export_from(old_machine, tmp_path / "out")
    with zipfile.ZipFile(path) as z:
        names = sorted(z.namelist())
        manifest = json.loads(z.read("manifest.json"))
        for member, meta in manifest["members"].items():
            assert hashlib.sha256(z.read(member)).hexdigest() == meta["sha256"]
    assert names == ["exposurewall.db", "manifest.json", "vm-cache/annotations.json",
                     "vm-cache/first_seen_ninjaone.json", "vm-cache/history.json"]
    assert manifest["made_by"] == "Alex Analyst"
    summary = manifest["summary"]
    assert (summary["triage_decisions"], summary["asset_notes"], summary["trend_days"],
            summary["first_seen_dates"]) == (1, 1, 2, 2)


def test_only_the_newest_exports_are_kept(old_machine, tmp_path):
    out = tmp_path / "out"
    for stamp in ("20260101-000000", "20260102-000000", "20260103-000000"):
        (out / f"exposure-dashboard-history-{stamp}.zip").parent.mkdir(parents=True, exist_ok=True)
        (out / f"exposure-dashboard-history-{stamp}.zip").write_bytes(b"old")
    export_from(old_machine, out)
    assert len(transfer.exports(out)) == transfer.KEEP_EXPORTS


def test_a_download_name_is_never_a_path(tmp_path):
    (tmp_path / "secret.db").write_bytes(b"x")
    for name in ("../secret.db", "secret.db", "exposure-dashboard-history-1.zip", ""):
        assert transfer.export_path(name, tmp_path) is None


# ---------------------------------------------------------------- checking an upload


def test_its_own_export_passes_the_check(old_machine, tmp_path):
    checked = transfer.check_bundle(export_from(old_machine, tmp_path / "out"), tmp_path / "w")
    assert checked["summary"]["triage_decisions"] == 1
    assert sorted(checked["vm"]) == ["annotations.json", "first_seen_ninjaone.json", "history.json"]


def _rezip(src: Path, dest: Path, change) -> Path:
    with zipfile.ZipFile(src) as z:
        members = {n: z.read(n) for n in z.namelist()}
    change(members)
    with zipfile.ZipFile(dest, "w") as z:
        for n, raw in members.items():
            z.writestr(n, raw)
    return dest


@pytest.mark.parametrize("change, says", [
    (lambda m: m.update({"exposurewall.db": m["exposurewall.db"][:-1] + b"\x01"}), "checksum"),
    (lambda m: m.pop("manifest.json"), "no manifest"),
    (lambda m: m.update({"manifest.json": json.dumps(
        {**json.loads(m["manifest.json"]), "format": "other"}).encode()}), "not a history export"),
    (lambda m: m.update({"manifest.json": json.dumps(
        {**json.loads(m["manifest.json"]), "version": 99}).encode()}), "different version"),
])
def test_a_damaged_or_foreign_zip_is_refused(old_machine, tmp_path, change, says):
    good = export_from(old_machine, tmp_path / "out")
    bad = _rezip(good, tmp_path / "bad.zip", change)
    with pytest.raises(transfer.TransferError, match=says):
        transfer.check_bundle(bad, tmp_path / "w")


def test_not_a_zip_is_refused(tmp_path):
    (tmp_path / "x.zip").write_bytes(b"not a zip")
    with pytest.raises(transfer.TransferError, match="not a zip"):
        transfer.check_bundle(tmp_path / "x.zip", tmp_path / "w")


def test_a_database_that_is_not_this_apps_is_refused(old_machine, tmp_path):
    other = tmp_path / "other.db"
    con = sqlite3.connect(str(other))
    con.execute("CREATE TABLE t (x)")
    con.commit()
    con.close()
    raw = other.read_bytes()

    def swap(m):
        m["exposurewall.db"] = raw
        manifest = json.loads(m["manifest.json"])
        manifest["members"]["exposurewall.db"] = {"sha256": hashlib.sha256(raw).hexdigest(),
                                                  "bytes": len(raw)}
        m["manifest.json"] = json.dumps(manifest).encode()

    bad = _rezip(export_from(old_machine, tmp_path / "out"), tmp_path / "bad.zip", swap)
    with pytest.raises(transfer.TransferError, match="not this dashboard's"):
        transfer.check_bundle(bad, tmp_path / "w")


def test_a_pin_or_a_path_in_the_zip_is_never_unpacked(old_machine, tmp_path):
    def add(m):
        manifest = json.loads(m["manifest.json"])
        for name, raw in (("vm-cache/console_10.0.0.1.fp", b"cd" * 32),
                          ("vm-cache/../../evil.json", b'{"data": 1}')):
            m[name] = raw
            manifest["members"][name] = {"sha256": hashlib.sha256(raw).hexdigest(),
                                         "bytes": len(raw)}
        m["manifest.json"] = json.dumps(manifest).encode()

    sneaky = _rezip(export_from(old_machine, tmp_path / "out"), tmp_path / "s.zip", add)
    checked = transfer.check_bundle(sneaky, tmp_path / "w")
    assert sorted(checked["vm"]) == ["annotations.json", "first_seen_ninjaone.json", "history.json"]
    assert not (tmp_path / "evil.json").exists()
    assert sorted(p.name for p in (tmp_path / "w").iterdir()) == ["exposurewall.db"]


# ---------------------------------------------------------------- when an import is allowed


def test_an_empty_server_takes_an_import(server):
    assert transfer.import_state()["open"] is True


def test_a_server_with_its_own_decisions_refuses_one(server):
    db, _vm = server
    db.unlink()
    make_db(db, decided=True)
    state = transfer.import_state()
    assert state["open"] is False and "a triage decision" in state["reason"]


def test_the_software_baseline_is_not_anyones_decision(server):
    db, _vm = server
    db.unlink()
    make_db(db, baseline=True)
    assert transfer.import_state()["open"] is True


def test_asset_notes_of_its_own_close_it(server):
    _db, vm = server
    cache_file(vm, "annotations.json", {"asset:ws-9": {"note": "mine"}})
    assert transfer.import_state()["open"] is False


def test_after_an_import_it_stays_open_until_someone_decides_something(old_machine, server,
                                                                        tmp_path):
    db, vm = server
    checked = transfer.check_bundle(export_from(old_machine, tmp_path / "out"), tmp_path / "w")
    transfer.apply_bundle(checked, "Alex Analyst", db_file=db, cache_dir=vm,
                          engine=create_engine(f"sqlite:///{db}"), migrate=migrate_for(db))
    assert transfer.import_state()["open"] is True          # a wrong file can be replaced

    engine = create_engine(f"sqlite:///{db}")
    with Session(engine) as s:
        s.add(Finding(cve_id="CVE-2026-2", plane="product", confidence="vulnerable",
                      state="accepted", state_by="Caleb",
                      state_at=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=1)))
        s.commit()
    engine.dispose()
    assert transfer.import_state()["open"] is False


# ---------------------------------------------------------------- applying it


def test_the_import_replaces_the_live_database_and_merges_the_files(old_machine, server,
                                                                     tmp_path):
    db, vm = server
    # The server's own trend day and first-seen dates, from its first refresh.
    cache_file(vm, "history.json", [{"date": "2026-10-20", "a": 9}])
    cache_file(vm, "first_seen_ninjaone.json", {"kb1|ws-1": "2026-10-20", "kb9|ws-9": "2026-10-20"})
    live = create_engine(f"sqlite:///{db}")
    with live.connect() as conn:                              # a pooled connection, open
        conn.exec_driver_sql("SELECT 1")

    checked = transfer.check_bundle(export_from(old_machine, tmp_path / "out"), tmp_path / "w")
    marker = transfer.apply_bundle(checked, "Alex Analyst", db_file=db, cache_dir=vm,
                                   engine=live, migrate=migrate_for(db))

    con = sqlite3.connect(str(db))
    try:
        assert con.execute("SELECT state_by FROM finding WHERE state_by IS NOT NULL").fetchall() \
            == [("Alex Analyst",)]
        statuses = con.execute("SELECT status, error FROM job_run ORDER BY id").fetchall()
    finally:
        con.close()
    assert [s for s, _ in statuses] == ["ok", "error"]          # the old machine's run, closed
    assert "closed on import" in statuses[1][1]
    assert marker["runs_closed"] == 1

    def data(name):
        return json.loads((vm / name).read_text(encoding="utf-8"))["data"]

    assert [h["date"] for h in data("history.json")] == ["2026-10-18", "2026-10-19", "2026-10-20"]
    assert data("first_seen_ninjaone.json") == {"kb1|ws-1": "2026-06-19",     # the earlier date
                                                "kb2|ws-2": "2026-09-01",
                                                "kb9|ws-9": "2026-10-20"}
    assert data("annotations.json") == {"asset:ws-1": {"note": "decom in Nov",
                                                       "updated": "2026-10-19"}}
    assert not (vm / "console_10.0.0.1.fp").exists()

    aside = next((tmp_path / "server" / "data" / "transfer").glob("before-import-*"))
    assert {p.suffix for p in aside.iterdir()} == {".db", ".json"}   # this server's own copy
    assert transfer.read_marker()["by"] == "Alex Analyst"


# ---------------------------------------------------------------- the page's API


@pytest.fixture
def client(server, monkeypatch):
    from app.main import app

    db, _vm = server
    real_apply = transfer.apply_bundle
    monkeypatch.setattr(transfer, "apply_bundle",
                        lambda checked, who: real_apply(checked, who, db_file=db,
                                                        engine=create_engine(f"sqlite:///{db}"),
                                                        migrate=migrate_for(db)))
    monkeypatch.setattr("app.routes.transfer.running_job", lambda session: None)
    monkeypatch.setattr(transfer, "TRANSFER", transfer.Transfer())
    with TestClient(app) as c:
        yield c


def _wait(client, phases, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        job = client.get("/api/transfer/status").json()["job"]
        if job["phase"] in phases:
            return job
        time.sleep(0.05)
    raise AssertionError(f"still {job['phase']}")


def test_upload_in_pieces_check_then_import(client, old_machine, tmp_path, monkeypatch):
    monkeypatch.setattr(transfer, "MAX_CHUNK", 1024)
    raw = export_from(old_machine, tmp_path / "out").read_bytes()
    up = client.post("/api/transfer/upload", json={"size": len(raw)}, headers=H).json()

    piece = 1024
    first = client.put(f"/api/transfer/upload/{up['id']}/0", content=raw[:piece], headers=H)
    assert first.json()["received"] == piece
    # A piece sent again, or out of order, is told where the server is up to.
    again = client.put(f"/api/transfer/upload/{up['id']}/0", content=raw[:piece], headers=H)
    assert again.status_code == 409 and again.json()["received"] == piece
    for offset in range(piece, len(raw), piece):
        r = client.put(f"/api/transfer/upload/{up['id']}/{offset}",
                       content=raw[offset:offset + piece], headers=H)
        assert r.status_code == 200

    job = _wait(client, {"ready", "failed"})
    assert job["phase"] == "ready", job["error"]
    status = client.get("/api/transfer/status").json()
    assert status["job"]["upload"]["summary"]["triage_decisions"] == 1
    assert status["this_server"]["triage_decisions"] == 0

    assert client.post(f"/api/transfer/import/{up['id']}", headers=H).status_code == 200
    job = _wait(client, {"done", "failed"})
    assert job["phase"] == "done", job["error"]
    assert runguard.current() is None                       # the slot is given back
    status = client.get("/api/transfer/status").json()
    assert status["import"]["imported"]["by"]


def test_no_import_while_a_refresh_runs(client, old_machine, tmp_path):
    raw = export_from(old_machine, tmp_path / "out").read_bytes()
    up = client.post("/api/transfer/upload", json={"size": len(raw)}, headers=H).json()
    client.put(f"/api/transfer/upload/{up['id']}/0", content=raw, headers=H)
    assert _wait(client, {"ready", "failed"})["phase"] == "ready"
    assert runguard.claim("full")
    r = client.post(f"/api/transfer/import/{up['id']}", headers=H)
    assert r.status_code == 409 and "full" in r.json()["detail"]


def test_no_upload_once_the_server_has_decisions(client, server):
    db, _vm = server
    engine = create_engine(f"sqlite:///{db}")
    with Session(engine) as s:
        s.add(Finding(cve_id="CVE-2026-3", plane="corporate", confidence="vulnerable",
                      state="closed", state_by="Caleb", state_at=NOW))
        s.commit()
    engine.dispose()
    r = client.post("/api/transfer/upload", json={"size": 10}, headers=H)
    assert r.status_code == 409 and "decisions of its own" in r.json()["detail"]


def test_every_write_needs_the_csrf_header(client):
    assert client.post("/api/transfer/upload", json={"size": 10}).status_code == 403
    assert client.put("/api/transfer/upload/x/0", content=b"x").status_code == 403
    assert client.post("/api/transfer/export").status_code == 403


def test_the_collection_page_has_the_section(client):
    page = client.get("/collection").text
    assert 'id="tx-details"' in page and "/static/transfer.js?v=" in page


def test_mid_import_the_page_says_so_rather_than_blaming_the_copied_decisions(client):
    """Mid-copy the database holds the export's decisions but not yet the marker
    saying where they came from; the page said "holds decisions of its own"."""
    transfer.TRANSFER.phase = "importing"
    state = client.get("/api/transfer/status").json()["import"]
    assert state["open"] is False and state["reason"] == "An import is running now."


def test_a_database_carrying_a_trigger_is_refused(old_machine, tmp_path):
    """The app makes no triggers or views; one in an upload would run inside
    every write the app made afterwards."""
    db, vm = old_machine
    con = sqlite3.connect(str(db))
    con.execute("CREATE TRIGGER t AFTER INSERT ON job_run BEGIN DELETE FROM finding; END")
    con.commit()
    con.close()
    with pytest.raises(transfer.TransferError, match="triggers or views"):
        transfer.check_bundle(export_from((db, vm), tmp_path / "out"), tmp_path / "w")


# ------------------------------------------------- limits

def test_a_piece_for_no_upload_is_refused_before_its_body_is_read(client, monkeypatch):
    read = []
    real = transfer.Transfer.append
    monkeypatch.setattr(transfer.Transfer, "append",
                        lambda self, *a: read.append(a) or real(self, *a))
    r = client.put("/api/transfer/upload/nope/0", content=b"x" * 10, headers=H)
    assert r.status_code == 409 and not read


def test_a_chunked_piece_past_the_limit_is_refused(client, old_machine, tmp_path, monkeypatch):
    monkeypatch.setattr(transfer, "MAX_CHUNK", 1024)
    up = client.post("/api/transfer/upload", json={"size": 100_000}, headers=H).json()

    def chunks():
        for _ in range(8):
            yield b"x" * 512
    r = client.put(f"/api/transfer/upload/{up['id']}/0", content=chunks(), headers=H)
    assert r.status_code == 413
    assert client.get("/api/transfer/status").json()["job"]["received"] == 0


def test_someone_elses_upload_is_not_restarted_or_cancelled(client, monkeypatch):
    up = client.post("/api/transfer/upload", json={"size": 100}, headers=H)
    assert up.status_code == 200
    monkeypatch.setattr("app.routes.transfer.current_user", lambda: "Someone Else")
    again = client.post("/api/transfer/upload", json={"size": 100}, headers=H)
    assert again.status_code == 409 and "in progress" in again.json()["detail"]
    cancel = client.post("/api/transfer/cancel", headers=H)
    assert cancel.status_code == 409
    assert client.get("/api/transfer/status").json()["job"]["phase"] == "uploading"


def test_the_same_person_may_start_again(client):
    first = client.post("/api/transfer/upload", json={"size": 100}, headers=H).json()
    second = client.post("/api/transfer/upload", json={"size": 100}, headers=H).json()
    assert second["id"] != first["id"]
    assert client.post("/api/transfer/cancel", headers=H).status_code == 200


def test_cancel_needs_the_import_gate_open(client, server):
    db, _vm = server
    engine = create_engine(f"sqlite:///{db}")
    with Session(engine) as s:
        s.add(Finding(cve_id="CVE-2026-4", plane="corporate", confidence="vulnerable",
                      state="closed", state_by="Caleb", state_at=NOW))
        s.commit()
    engine.dispose()
    assert client.post("/api/transfer/cancel", headers=H).status_code == 409


def test_an_oversized_manifest_is_refused(old_machine, tmp_path):
    good = export_from(old_machine, tmp_path / "out")
    bad = _rezip(good, tmp_path / "bad.zip", lambda m: m.update(
        {"manifest.json": m["manifest.json"] + b" " * (transfer.MAX_MANIFEST + 1)}))
    with pytest.raises(transfer.TransferError, match="manifest is far too large"):
        transfer.check_bundle(bad, tmp_path / "w")


def test_too_many_dashboard_files_are_refused(old_machine, tmp_path):
    good = export_from(old_machine, tmp_path / "out")

    def flood(m):
        manifest = json.loads(m["manifest.json"])
        for i in range(transfer.MAX_VM_MEMBERS + 1):
            name = f"{transfer.VM_DIR}first_seen_x{i}.json"
            m[name] = b"{}"
            manifest["members"][name] = {"bytes": 2, "sha256": hashlib.sha256(b"{}").hexdigest()}
        m["manifest.json"] = json.dumps(manifest).encode()
    bad = _rezip(good, tmp_path / "bad.zip", flood)
    with pytest.raises(transfer.TransferError, match="far more dashboard files"):
        transfer.check_bundle(bad, tmp_path / "w")



def test_the_per_asset_snapshots_travel_with_the_history(tmp_path):
    """Posture's "Estate and findings" reads days no refresh can rebuild,
so the export carries them and an import keeps both
    machines' days."""
    assert "host_snapshots.json" in transfer.VM_FIXED
    root = tmp_path / "old"
    db = root / "data" / "exposurewall.db"
    make_db(db)
    vm = root / "vm"
    cache_file(vm, "history.json", [{"date": "2026-11-16", "a": 1}])
    cache_file(vm, "host_snapshots.json", {"2026-11-16": {"1": ["a", 1, 0, 1, 0, "server"]}})
    srv_db = tmp_path / "server" / "data" / "exposurewall.db"
    make_db(srv_db)
    srv_vm = tmp_path / "server" / "vm"
    cache_file(srv_vm, "host_snapshots.json", {"2026-11-17": {"1": ["a", 0, 0, 0, 0, "server"]}})
    checked = transfer.check_bundle(export_from((db, vm), tmp_path / "out"), tmp_path / "w")
    assert "host_snapshots.json" in checked["vm"]
    transfer.apply_bundle(checked, "Alex Analyst", db_file=srv_db, cache_dir=srv_vm,
                          engine=create_engine(f"sqlite:///{srv_db}"), migrate=migrate_for(srv_db))
    got = json.loads((srv_vm / "host_snapshots.json").read_text(encoding="utf-8"))["data"]
    assert sorted(got) == ["2026-11-16", "2026-11-17"]
