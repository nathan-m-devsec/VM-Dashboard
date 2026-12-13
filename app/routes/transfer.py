"""/api/transfer - move this dashboard's history to another machine (app/core/transfer.py).

Every write here goes through the CSRF guard like the rest, and records the
person Cloudflare Access signed in (app/core/identity.py). The import also
takes the one refresh slot (app/core/runguard.py) for as long as it runs, so a
refresh and an import never touch the database together.
"""
from __future__ import annotations

import logging
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.orm import Session

from app.core import admins, runguard, transfer
from app.core.identity import current_user
from app.db import get_session
from app.routes.jobs import running_job

router = APIRouter()
log = logging.getLogger("exposurewall.transfer")


def _refresh_in_flight(session: Session) -> str | None:
    return runguard.current() or running_job(session)


def _admin_only() -> None:
    """Export, download and import answer only the dashboard admin
    (app/core/admins.py): a phished sign-in must not walk off with the whole
    database or replace it."""
    if not admins.is_admin():
        raise HTTPException(status_code=403, detail=admins.REFUSED)


ADMIN = [Depends(_admin_only)]


@router.get("/api/transfer/status")
def status(session: Session = Depends(get_session)) -> dict:
    if not admins.is_admin():
        # Nothing about the exports or who imported: the page says why.
        return {"admin": False, "reason": admins.REFUSED}
    job = transfer.TRANSFER.public()
    state = transfer.import_state()
    if job["phase"] == "importing":
        # Mid-copy the database already holds the export's decisions but not
        # yet the marker that says they came from it.
        state = {"open": False, "imported": state["imported"], "reason": "An import is running now."}
    return {"admin": True,
            "import": state,
            "job": job,
            "exports": transfer.exports(),
            # Only beside a checked upload: it counts the live database.
            "this_server": transfer.this_server() if job["phase"] == "ready" else None,
            "refresh_running": _refresh_in_flight(session)}


# ---------------------------------------------------------------- export


@router.post("/api/transfer/export", dependencies=ADMIN)
def export(session: Session = Depends(get_session)) -> dict:
    """Write the history zip, on a thread; the page polls /status."""
    busy = _refresh_in_flight(session)
    if busy:
        raise HTTPException(status_code=409, detail=f"'{busy}' is running. Export once it "
                            "has finished, or the copy would miss what it collects.")
    if not runguard.claim("export-history"):
        raise HTTPException(status_code=409, detail=f"'{runguard.current()}' is running.")
    try:
        transfer.TRANSFER.start_export()
    except transfer.TransferError as exc:
        runguard.release()
        raise HTTPException(status_code=409, detail=str(exc)) from None
    who = current_user()

    def work() -> None:
        try:
            result, error = transfer.export(who), None
        except transfer.TransferError as exc:
            result, error = None, str(exc)
        except Exception:  # noqa: BLE001
            log.exception("history export failed")
            result, error = None, "The export failed; the server log has the detail."
        finally:
            runguard.release()
        transfer.TRANSFER.finish_export(result, error)

    threading.Thread(target=work, name="transfer-export", daemon=True).start()
    return {"started": True}


@router.get("/api/transfer/download/{name}", dependencies=ADMIN)
def download(name: str):
    path = transfer.export_path(name)
    if path is None:
        raise HTTPException(status_code=404, detail="No such export.")
    # identity: the zip is already compressed; the gzip middleware passes a
    # response with a Content-Encoding through untouched.
    return FileResponse(path, media_type="application/zip", filename=path.name,
                        headers={"Content-Encoding": "identity", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- import


def _must_be_open() -> None:
    state = transfer.import_state()
    if not state["open"]:
        raise HTTPException(status_code=409, detail=state["reason"])


@router.post("/api/transfer/upload", dependencies=ADMIN)
async def begin(request: Request) -> dict:
    _must_be_open()
    try:
        body = await request.json()
        size = int(body.get("size"))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=400, detail="Say how large the file is.") from None
    try:
        return transfer.TRANSFER.begin(size, current_user())
    except transfer.TransferError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.put("/api/transfer/upload/{upload_id}/{offset}", dependencies=ADMIN)
async def piece(upload_id: str, offset: int, request: Request):
    """One piece of an upload. The id and offset are checked before the body is
    read, and the body is read in parts and refused once it passes MAX_CHUNK,
    so a stray or chunked PUT never lands in memory whole."""
    try:
        transfer.TRANSFER.expect(upload_id, offset)
        data = bytearray()
        async for part in request.stream():
            data += part
            if len(data) > transfer.MAX_CHUNK:
                raise HTTPException(status_code=413,
                                    detail="That piece of the upload is too large.")
        return transfer.TRANSFER.append(upload_id, offset, bytes(data))
    except transfer._Offset as exc:
        # Where the server is up to, so the page resumes from there.
        return JSONResponse(status_code=409, content={"detail": str(exc),
                                                      "received": exc.received})
    except transfer.TransferError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.post("/api/transfer/import/{upload_id}", dependencies=ADMIN)
def start_import(upload_id: str, session: Session = Depends(get_session)) -> dict:
    _must_be_open()
    busy = _refresh_in_flight(session)
    if busy:
        raise HTTPException(status_code=409, detail=f"'{busy}' is running. Import once it "
                            "has finished.")
    if not runguard.claim("import-history"):
        raise HTTPException(status_code=409, detail=f"'{runguard.current()}' is running.")
    who = current_user()
    try:
        checked = transfer.TRANSFER.start_import(upload_id, who)
    except transfer.TransferError as exc:
        runguard.release()
        raise HTTPException(status_code=409, detail=str(exc)) from None

    def work() -> None:
        try:
            result, error = transfer.apply_bundle(checked, who), None
        except transfer.TransferError as exc:
            result, error = None, str(exc)
        except Exception:  # noqa: BLE001
            log.exception("history import failed")
            result, error = None, ("The import failed; the server log has the detail. This "
                                   "server's own copy was set aside first, in the data "
                                   "folder under transfer/.")
        finally:
            runguard.release()
        transfer.TRANSFER.finish_import(result, error)

    threading.Thread(target=work, name="transfer-import", daemon=True).start()
    return {"started": True}


@router.post("/api/transfer/cancel", dependencies=ADMIN)
def cancel() -> dict:
    _must_be_open()
    try:
        transfer.TRANSFER.cancel(current_user())
    except transfer.TransferError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return {"cancelled": True}
