"""/api/run - start a refresh step from the Freshness page.

THIS IS NOT A BREAK IN THE ADVISORY-ONLY RULE, and the distinction is worth
being precise about. These buttons refresh THIS BOARD'S OWN VIEW of the world:
they poll feeds we already poll, and read the Rapid7 console over the same
GET-only, certificate-pinned client the scheduled runs use. Nothing here
remediates a host, raises a ticket, notifies a person, or writes a single byte
to any system outside this application. The rule stands.

What the buttons remove is a different failure. The morning sequence was three
commands in a terminal, in an order that matters, two of which nothing
automates - and a runbook nobody can run from the screen they are looking at is
one busy morning away from being skipped.

ONE AT A TIME, ACROSS ALL THREE. Not merely one of each: the steps are ordered
because findings count hosts, so an estate sweep running concurrently with a
resolve would produce exactly the stale-estate percentages the ordering exists
to prevent. SQLite has one writer in any case.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import runguard
from app.db import get_session, session_scope
from app.models import JobRun

router = APIRouter()
log = logging.getLogger("exposurewall.run")

# A run that started and never finished - killed process, closed laptop - must
# not block the button forever. Longer than the slowest step by a wide margin.
STALE_RUN_HOURS = 6

# Steps that RUN other steps, or run one of them differently. They are buttons,
# not sources: they have no freshness of their own and so no row in the
# Freshness runbook, which is a per-source "when was this last pulled and is it
# overdue" table. Named here rather than inferred from the key, so adding
# another convenience button does not silently acquire a runbook row that could
# never go stale.
# patch-tuesday-rebuild is the same job as patch-tuesday, forced: like the
# pipeline without its collect, it has no freshness of its own to report.
COMPOSITE_STEPS = frozenset({"full", "morning", "pipeline-skip-collect", "patch-tuesday-rebuild"})

# Jobs that run full-refresh stages and record their progress on their own row:
# the full refresh, the scheduled morning refresh, and a single stage started
# from its tile on the Freshness page (POST /api/run/stage/<key>).
PROGRESS_JOBS = ("full", "morning", "stage")

STEPS: dict[str, dict] = {
    # The Freshness page's one big button: the morning stages, the
    # four console sweeps, then the two checks. See app/jobs/morning.py.
    "full": {
        "job": "full",
        "label": "Full refresh (morning stages, console sweeps, checks)",
    },
    # The scheduled 06:00 run. No button of its own any more -- the full
    # refresh is what people press -- but kept startable: it is the job the
    # scheduler and the catch-up run, and the page reports on it.
    "morning": {
        "job": "morning",
        "label": "Morning refresh (everything, in order)",
    },
    "inventory": {
        "job": "inventory",
        "label": "Rapid7 estate sweep",
    },
    "pipeline": {
        "job": "pipeline",
        "label": "Collect and re-resolve",
    },
    "pipeline-skip-collect": {
        "job": "pipeline",
        "label": "Re-resolve without re-collecting",
    },
    "reconcile": {
        "job": "reconcile",
        "label": "Reconcile against the console",
    },
    # Seconds each. Listed here so they can be run from the Freshness page
    # rather than only from the command line, where they went stale unnoticed.
    "eol-check": {
        "job": "eol-check",
        "label": "End-of-life check",
    },
    "audit-absent": {
        "job": "audit-absent",
        "label": "Absence audit",
    },
    "accuracy-check": {
        "job": "accuracy-check",
        "label": "Accuracy check",
    },
    # Reports -> Patch Tuesday (app/core/patch_tuesday.py): the
    # tab's own button. "rebuild" re-reads every month from Microsoft and
    # rewrites every write-up; the plain one only what changed.
    "patch-tuesday": {
        "job": "patch-tuesday",
        "label": "Patch Tuesday breakdown",
    },
    "patch-tuesday-rebuild": {
        "job": "patch-tuesday",
        "label": "Patch Tuesday breakdown (rebuild every month)",
    },
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def running_job(session: Session) -> str | None:
    """The name of whatever refresh is in flight, or None.

    Checked across every job rather than per job: see the module docstring on
    why two of these must never overlap.
    """
    cutoff = _utcnow() - timedelta(hours=STALE_RUN_HOURS)
    jobs = {s["job"] for s in STEPS.values()} | set(PROGRESS_JOBS)

    candidates = session.execute(
        select(JobRun.id, JobRun.job, JobRun.started_at)
        .where(
            JobRun.job.in_(jobs),
            JobRun.status == "running",
            JobRun.started_at >= cutoff,
        )
        .order_by(JobRun.started_at.desc())
    ).all()

    # A row for the same job that started later and actually finished is proof
    # the earlier "running" row belongs to a process that is gone: the two can
    # never legitimately overlap (see the module docstring), so the job cannot
    # have been running while its successor completed.
    for _id, job, started in candidates:
        superseded = session.execute(
            select(JobRun.id)
            .where(
                JobRun.job == job,
                JobRun.finished_at.is_not(None),
                JobRun.started_at > started,
            )
            .limit(1)
        ).scalar()
        if not superseded:
            return job
    return None


# ---------------------------------------------------------------- the work


def _inventory() -> None:
    from app.jobs.morning import _inventory as run

    run(trigger="dashboard")


def _pipeline(skip_collect: bool) -> None:
    from app.jobs.run_all import run_all

    run_all(skip_collect=skip_collect, trigger="dashboard")


def _reconcile() -> None:
    from app.jobs.morning import _reconcile as run

    run()


def _morning() -> None:
    from app.jobs.morning import run_morning

    run_morning(trigger="dashboard")


def _full() -> None:
    from app.jobs.morning import run_full

    run_full(trigger="dashboard")


def _check(module: str) -> None:
    import importlib

    run_and_store = importlib.import_module(f"app.jobs.{module}").run_and_store
    with session_scope() as session:
        run_and_store(session, trigger="dashboard")


def _patch_tuesday(force: bool) -> None:
    from app.core.patch_tuesday import run_and_store

    with session_scope() as session:
        run_and_store(session, trigger="dashboard", force=force)


WORK = {
    "full": _full,
    "morning": _morning,
    "eol-check": lambda: _check("eol_check"),
    "audit-absent": lambda: _check("audit_absent"),
    "accuracy-check": lambda: _check("accuracy_check"),
    "patch-tuesday": lambda: _patch_tuesday(False),
    "patch-tuesday-rebuild": lambda: _patch_tuesday(True),
    "inventory": _inventory,
    "pipeline": lambda: _pipeline(False),
    "pipeline-skip-collect": lambda: _pipeline(True),
    "reconcile": _reconcile,
}


def _launch(step: str) -> None:
    """Run it on a daemon thread so the request returns immediately.

    The job writes its own JobRun row before it starts, so progress is read
    from the database rather than held in this process - which means a server
    restart mid-run leaves a visible "running" record rather than a silence.
    That record clears either when a later run of the same job finishes (see
    running_job) or, failing that, after STALE_RUN_HOURS.
    """
    def target() -> None:
        # The day's first refresh copies the database first (app/core/dbbackup.py).
        from app.core.dbbackup import daily_snapshot

        try:
            daily_snapshot()
            WORK[step]()
        except Exception:
            # The job records its own failure; this is the last resort so a
            # crashing thread cannot take the server's logs down with it.
            log.exception("dashboard-triggered %s failed", step)
        finally:
            runguard.release()      # taken by the request that launched this

    threading.Thread(target=target, name=f"run-{step}", daemon=True).start()


# ---------------------------------------------------------------- endpoints


@router.post("/api/run/{step}")
def start(step: str, session: Session = Depends(get_session)) -> dict:
    if step not in STEPS:
        raise HTTPException(status_code=404, detail="No such step.")    # not repeating what was sent

    # The slot first, synchronously: see app/core/runguard.py for the double
    # click that started two full refreshes.
    if not runguard.claim(step):
        raise HTTPException(
            status_code=409,
            detail=f"'{runguard.current()}' is already starting or running. "
                   "One refresh at a time.",
        )
    try:
        in_flight = running_job(session)
    except Exception:
        runguard.release()          # never hold the slot until a restart
        raise
    if in_flight:
        runguard.release()
        # 409, not a queue. Queueing would let someone stack four sweeps with
        # four clicks and discover it an hour later.
        raise HTTPException(
            status_code=409,
            detail=f"'{in_flight}' is already running. One refresh at a time.",
        )

    try:
        _launch(step)
    except Exception:
        runguard.release()
        raise
    log.info("dashboard started %s", step)
    return {"started": step, "job": STEPS[step]["job"],
            "label": STEPS[step]["label"], "at": _utcnow()}


def _launch_stage(key: str) -> None:
    """One full-refresh stage on a daemon thread, like _launch."""
    def target() -> None:
        from app.core.dbbackup import daily_snapshot
        from app.jobs.morning import run_stage

        try:
            daily_snapshot()
            run_stage(key, trigger="dashboard")
        except Exception:
            log.exception("dashboard-triggered stage %s failed", key)
        finally:
            runguard.release()

    threading.Thread(target=target, name=f"stage-{key}", daemon=True).start()


def _too_soon(key: str) -> int | None:
    """Minutes to wait before a vendor source may be pulled again, or None.

    The same once-per-30-minutes guard the vuln-management Refresh endpoint
    applies, so starting a source from its tile cannot be used to hammer a
    vendor API that the endpoint protects. Read from the cache file's age
    (cache.stat), never by loading the payload -- a sweep's is 40-50 MB.
    Host stages (the estate sweep, the pipeline, the checks) never had a
    limit and get none here."""
    try:
        import cache  # noqa: E402 - vm/ is on sys.path via app.vm_mount
        import server  # noqa: E402
    except Exception:
        return None
    cache_key = {src: ck for src, ck, _label, _manual in server.SOURCE_STATUS}.get(key)
    if cache_key is None:
        return None
    age = cache.age_seconds(cache.stat(cache_key)[0])
    limit = server.MIN_REFRESH_MINUTES * 60
    if age is not None and age < limit:
        return int((limit - age) // 60) + 1
    return None


@router.post("/api/run/stage/{key}")
def start_stage(key: str, session: Session = Depends(get_session)) -> dict:
    """Start one step of the full refresh on its own."""
    from app.jobs.morning import FULL_STAGES

    labels = {k: label for k, label, _feeds in FULL_STAGES}
    if key not in labels:
        raise HTTPException(status_code=404, detail="No such step.")
    if not runguard.claim(f"stage:{key}"):
        raise HTTPException(
            status_code=409,
            detail=f"'{runguard.current()}' is already starting or running. "
                   "One refresh at a time.",
        )
    try:
        in_flight = running_job(session)
        wait = None if in_flight else _too_soon(key)
    except Exception:
        runguard.release()          # never hold the slot until a restart
        raise
    if in_flight:
        runguard.release()
        raise HTTPException(
            status_code=409,
            detail=f"'{in_flight}' is already running. One refresh at a time.",
        )
    if wait is not None:
        runguard.release()
        raise HTTPException(
            status_code=429,
            detail=f"{labels[key]} was pulled under 30 minutes ago. Try again in ~{wait} min.",
        )
    try:
        _launch_stage(key)
    except Exception:
        runguard.release()
        raise
    log.info("dashboard started stage %s", key)
    return {"started": key, "job": "stage", "label": labels[key], "at": _utcnow()}


@router.get("/api/run/alert")
def run_alert(session: Session = Depends(get_session)) -> dict:
    """What went wrong in the last full refresh, for the banner on every page
    (app/core/refresh_alert.py). "Overdue" only where the refresh is scheduled:
    on the laptop it is started by hand, and a missed day is not a fault."""
    from app.config import settings
    from app.core.refresh_alert import alert

    return alert(session, _utcnow(), scheduled=bool(settings.auto_refresh))


@router.get("/api/run/status")
def status(session: Session = Depends(get_session)) -> dict:
    """What is running, and how the last run of each step ended."""
    in_flight = running_job(session)
    latest: dict[str, dict] = {}
    for job in {s["job"] for s in STEPS.values()} | set(PROGRESS_JOBS):
        row = session.execute(
            select(JobRun)
            .where(JobRun.job == job)
            .order_by(JobRun.started_at.desc())
            .limit(1)
        ).scalar()
        latest[job] = {
            "status": row.status if row else "never",
            "started_at": row.started_at if row else None,
            "finished_at": row.finished_at if row else None,
            "error": row.error if row else None,
        }
        # A composite job in flight says which of its stages it is on.
        # `running` alone cannot: it names the newest running row, which is a
        # nested stage's when there is one and the composite's when the stage
        # is a VM refresh that writes no row at all.
        if (row is not None and row.status == "running" and job in PROGRESS_JOBS
                and isinstance(row.summary, dict) and row.summary.get("progress")):
            latest[job]["progress"] = row.summary["progress"]
    # A run claimed but not yet recorded (its first seconds) still counts.
    starting = runguard.current()
    return {"running": in_flight or (starting.split(":")[0] if starting else None),
            "starting": starting, "jobs": latest, "generated_at": _utcnow()}


# ---------------------------------------------------------------- the VPN

# The console is on the corporate network, so "is the VPN up" is answered by
# asking it -- once a minute at most, however many tabs are open.
_VPN_MEMO: dict = {}
VPN_TTL_S = 60


def _probe_console() -> dict:
    """One authenticated GET of the console's API root, through the same
    certificate-pinned client the sweeps use (rapid7_console._g -- never a bare
    requests call, which fails on the self-signed certificate, and never a raw
    socket probe). ANY HTTP answer means the network path is up; only a
    connection failure means it is not."""
    import rapid7_console as rc  # noqa: E402 - vm/ is on sys.path via app.vm_mount

    if not rc.available("eu"):
        return {"state": "unconfigured", "detail": "console credentials not set up"}
    try:
        session, api = rc._client("eu")
        r = rc._g(session, api, timeout=(4, 8))
    except Exception as exc:
        return {"state": "down", "detail": type(exc).__name__}
    if r.status_code in (401, 403):
        return {"state": "up", "detail": "reachable, but the console refused the login"}
    return {"state": "up", "detail": None}


@router.get("/api/vpn")
def vpn(request: Request) -> dict:
    """Whether the UK console answers: up, down or unconfigured.

    A GET that logs in to the console, so it asks for the header every write
    does: another site cannot make a browser do it."""
    import time

    if request.headers.get("X-Requested-With") != "fetch":
        raise HTTPException(status_code=403,
                            detail="Missing X-Requested-With header (CSRF guard).")

    hit = _VPN_MEMO.get("probe")
    if hit and time.monotonic() - hit[0] < VPN_TTL_S:
        return {**hit[1], "checked_at": hit[2]}
    try:
        out = _probe_console()
    except Exception as exc:        # the import itself, say -- never a 500
        out = {"state": "unknown", "detail": f"{type(exc).__name__}"}
    now = _utcnow()
    _VPN_MEMO["probe"] = (time.monotonic(), out, now)
    return {**out, "checked_at": now}


# ------------------------------------------------------------- the live view
#
# GET /api/run/live -- what the Freshness page's progress panel draws: every
# step of the full refresh with its state, what each finished one got, the
# step in flight (and, inside the fifteen-minute pipeline, which phase and how
# many feeds it has polled), and a log of what has happened, newest first.
# While nothing runs it describes the last full refresh (or, before there has
# been one, the last morning refresh), so the panel is never empty.

# Seconds each step usually takes, for the bar's proportions and the time-left
# estimate, until a finished run supplies real ones.
# The pipeline without its collect, as timed by hand.
RERESOLVE_SECONDS = 580
TYPICAL_SECONDS = {
    "rapid7": 45, "ninja": 25, "freshservice": 30, "manageengine": 45, "crowdstrike": 15, "inventory": 110, "checkmarx": 70,
    "pipeline": 880, "osv": 55, "reconcile": 420, "aged": 100, "pt": 115,
    "fresh": 105, "solutions": 115, "eol-check": 8, "audit-absent": 15, "accuracy-check": 60,
    "re-resolve": RERESOLVE_SECONDS, "patch-tuesday": 45,
}
PHASE_TEXT = {
    "collect": "collecting feeds", "package_news": "reading the news for package names",
    "enrich": "enriching CVEs",
    "resolve": "matching against the estate", "score": "rebuilding the action queue",
}


def _expected(session: Session) -> dict[str, float]:
    """Each step's duration from the most recent run that finished it."""
    out = dict(TYPICAL_SECONDS)
    seen: set[str] = set()
    for summary in session.execute(
        select(JobRun.summary)
        .where(JobRun.job.in_(PROGRESS_JOBS), JobRun.finished_at.is_not(None))
        .order_by(JobRun.started_at.desc())
        .limit(6)
    ).scalars():
        if not isinstance(summary, dict):
            continue
        for key, result in summary.items():
            if key in seen or not isinstance(result, dict):
                continue
            secs = result.get("elapsed_s")
            if result.get("ok") and isinstance(secs, (int, float)) and secs > 0:
                out[key] = secs
                seen.add(key)
    return out


def _latest(session: Session, job: str, finished: bool) -> JobRun | None:
    q = select(JobRun).where(JobRun.job == job)
    if finished:
        q = q.where(JobRun.finished_at.is_not(None))
    return session.execute(q.order_by(JobRun.started_at.desc()).limit(1)).scalar()


def _iso(value) -> str | None:
    if value is None:
        return None
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _parse(value) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if isinstance(value, str) else value
    except ValueError:
        return None


def _state(result: dict) -> str:
    return ("skipped" if result.get("skipped")
            else "done" if result.get("ok") else "failed")


def sweep_sub(p: dict, now: datetime) -> str:
    """The estate sweep's line on the Collection page, e.g.
    "site 7 of 18 · page 2 of 3 · 812 assets so far · waiting on Rapid7 2 min 10s"."""
    bits = []
    if p.get("site") and p.get("sites"):
        bits.append(f"site {p['site']} of {p['sites']}")
    elif p.get("site_name"):
        bits.append(str(p["site_name"]))
    if p.get("page"):
        bits.append(f"page {p['page']}" + (f" of {p['pages']}" if p.get("pages") else ""))
    bits.append(f"{int(p.get('assets') or 0):,} assets so far")
    since = _parse(p.get("asking_since"))
    if since is not None:
        wait = int((now - since).total_seconds())
        if wait >= 20:      # a normal page answers in seconds; say so only when it does not
            bits.append(f"waiting on Rapid7 {wait // 60} min {wait % 60}s" if wait >= 60
                        else f"waiting on Rapid7 {wait}s")
    if p.get("retry"):
        bits.append(f"asked again with smaller pages ({p['retry']})")
    return " · ".join(bits)


@router.get("/api/run/live")
def live(session: Session = Depends(get_session)) -> dict:
    """Every step of the full refresh, as it stands now.

    A step's tile shows the LATEST thing that happened to it, whichever run
    did it: the last full refresh, the 06:00 morning run, or the step started
    on its own from its tile. While a full or morning refresh runs, its steps
    that have not been reached yet show as waiting rather than as last time.
    """
    from app.jobs.morning import FULL_STAGES, STAGES, SWEEPS, said
    from app.models import Source

    now = _utcnow()
    cutoff = now - timedelta(hours=STALE_RUN_HOURS)
    labels = {k: label for k, label, _feeds in FULL_STAGES}

    running_row = None
    for job in PROGRESS_JOBS:
        row = _latest(session, job, finished=False)
        if (row is not None and row.status == "running" and row.started_at >= cutoff
                and (running_row is None or row.started_at > running_row.started_at)):
            running_row = row

    # The newest finished result for every step, whichever run produced it.
    latest: dict[str, dict] = {}
    for row in session.execute(
        select(JobRun)
        .where(JobRun.job.in_(PROGRESS_JOBS), JobRun.finished_at.is_not(None))
        .order_by(JobRun.started_at.desc())
        .limit(40)
    ).scalars():
        if not isinstance(row.summary, dict):
            continue
        for key, result in row.summary.items():
            if key not in latest and isinstance(result, dict) and "stage" in result:
                latest[key] = {**result, "run": row.job,
                               "finished_at": result.get("finished_at") or _iso(row.finished_at)}

    progress: dict = {}
    done: dict[str, dict] = {}
    in_run: set[str] = set()
    if running_row is not None:
        summary = running_row.summary if isinstance(running_row.summary, dict) else {}
        progress = summary.get("progress") or {}
        done = {d["stage"]: d for d in summary.get("done") or []
                if isinstance(d, dict) and "stage" in d}
        in_run = ({k for k, _l, _f in FULL_STAGES} if running_row.job == "full"
                  else {k for k, _l, _f in STAGES} if running_row.job == "morning"
                  else {progress["stage"]} if progress.get("stage") else set())

    expected = _expected(session)
    vpn_steps = {"inventory", "reconcile"} | SWEEPS
    stages = []
    for key, label, _feeds in FULL_STAGES:
        if key in in_run:
            result = done.get(key)
            state = (_state(result) if result is not None
                     else "running" if progress.get("stage") == key else "pending")
        else:
            result = latest.get(key)
            state = _state(result) if result is not None else "not_run"
        # Runs recorded before `said` existed kept only `detail`; the
        # same wording is rebuilt from it.
        words = (result or {}).get("said")
        if (result is not None and words is None and isinstance(result.get("detail"), dict)
                and result["detail"]):
            words = said(key, {**result["detail"], "skipped": result.get("skipped")})
        stages.append({
            "key": key, "label": label, "vpn": key in vpn_steps, "state": state,
            "said": words,
            "error": (result or {}).get("error"),
            # Finished, but with something to read first (morning.warning).
            "warning": (result or {}).get("warning"),
            "elapsed_s": (result or {}).get("elapsed_s"),
            "finished_at": (result or {}).get("finished_at"),
            "run": (result or {}).get("run"),
            "expected_s": expected.get(key),
        })

    current = None
    if running_row is not None and progress.get("stage"):
        current = {k: progress.get(k) for k in ("stage", "label", "index", "total",
                                                 "stage_started_at")}

    # The pipeline's window: the one running now, else the latest one shown.
    pipe_start = pipe_end = None
    pipe = next(st for st in stages if st["key"] == "pipeline")
    if current and current["stage"] == "pipeline":
        pipe_start = _parse(current.get("stage_started_at"))
    elif pipe["finished_at"] and isinstance(pipe["elapsed_s"], (int, float)):
        pipe_end = _parse(pipe["finished_at"])
        if pipe_end is not None:
            pipe_start = pipe_end - timedelta(seconds=pipe["elapsed_s"])

    def run_name(row: JobRun) -> str:
        if row.job == "full":
            return "Full refresh"
        if row.job == "morning":
            return "Morning refresh"
        summary = row.summary if isinstance(row.summary, dict) else {}
        key = (summary.get("progress") or {}).get("stage") or next(
            (k for k, v in summary.items() if isinstance(v, dict) and "stage" in v), None)
        return labels.get(key, "One step")

    events = []
    last_full = _latest(session, "full", True)
    last_morning = _latest(session, "morning", True)
    for row in {r.id: r for r in (running_row, last_full or last_morning) if r is not None}.values():
        events.append({"at": _iso(row.started_at), "kind": "start",
                       "text": f"{run_name(row)} started"})
        if row.finished_at is not None:
            tail = "" if row.status == "ok" else f" · {row.error or row.status}"
            events.append({"at": _iso(row.finished_at),
                           "kind": "ok" if row.status == "ok" else "bad",
                           "text": f"{run_name(row)} finished{tail}"})
    for st in stages:
        if st["finished_at"] and st["state"] in ("done", "failed", "skipped"):
            events.append({
                "at": st["finished_at"],
                "kind": ("warn" if st["warning"] and st["state"] == "done"
                         else {"done": "ok", "failed": "bad"}.get(st["state"], "skip")),
                "text": f"{st['label']} · " + (st["said"] or st["error"] or "done")
                        + (f" · {st['warning']}" if st["warning"] else ""),
            })
    if pipe_start is not None:
        q = select(Source.name, Source.last_run_at, Source.last_item_count, Source.last_status
                   ).where(Source.last_run_at >= pipe_start)
        if pipe_end is not None:
            q = q.where(Source.last_run_at <= pipe_end)
        polled = session.execute(q).all()
        for feed, at, count, status in polled:
            ok = status == "ok"
            events.append({"at": _iso(at), "kind": "feed" if ok else "bad",
                           "text": f"{feed} · " + (f"{count or 0:,} items" if ok else "failed")})
        if current and current["stage"] == "pipeline":
            phase_row = _latest(session, "pipeline", finished=False)
            phase = None
            if (phase_row is not None and phase_row.status == "running"
                    and isinstance(phase_row.summary, dict)):
                phase = phase_row.summary.get("phase")
            enabled = session.execute(
                select(func.count()).select_from(Source).where(Source.enabled.is_(True))
            ).scalar() or 0
            current["sub"] = (f"collecting feeds · {len(polled)} of {enabled}"
                              if phase in (None, "collect")
                              else PHASE_TEXT.get(phase, phase))
    # Inside the estate sweep: which site and page, and -- when the console is
    # slow -- how long it has been waiting (app/jobs/inventory.SweepProgress).
    if current and current["stage"] == "inventory":
        sweep = _latest(session, "inventory", finished=False)
        if (sweep is not None and sweep.status == "running"
                and isinstance(sweep.summary, dict) and sweep.summary.get("progress")):
            current["sub"] = sweep_sub(sweep.summary["progress"], now)
    events.sort(key=lambda e: e["at"] or "", reverse=True)

    def brief(row: JobRun | None) -> dict | None:
        if row is None:
            return None
        return {"started_at": _iso(row.started_at), "finished_at": _iso(row.finished_at),
                "status": row.status, "error": row.error}

    full_done = _parse(_iso(last_full.finished_at)) if last_full is not None else None
    return {
        "job": running_row.job if running_row is not None else None,
        "running": running_row is not None,
        "started_at": _iso(running_row.started_at) if running_row is not None else None,
        "stages": stages,
        "current": current,
        # The steps the run in flight covers (all, the morning eight, or one).
        "in_run": [k for k, _l, _f in FULL_STAGES if k in in_run],
        "events": events[:60],
        "last_full": brief(last_full),
        "last_morning": brief(last_morning),
        # Steps re-run on their own since the last full refresh, so the panel
        # can say its tiles are newer than that run.
        "rerun_since_full": sorted(
            st["key"] for st in stages
            if st["run"] == "stage" and full_done is not None
            and (_parse(st["finished_at"]) or full_done) > full_done),
        "now": _iso(now),
    }


# ------------------------------------------------------- the Rapid7 estate gate
# The estate sweep refuses to collect when the console shows far fewer assets
# than recent good sweeps, because a lost site grant looks exactly like that.
# When the estate really did shrink (retired agents cleaned out of
# the console), a person accepts the new count here and the next sweep compares
# with it. The counts come from the refused run's own record, never from the
# request, and who accepted comes from the server's idea of the user.


def _estate_refusal(session: Session) -> tuple[JobRun | None, JobRun | None]:
    """The latest estate sweep if the gate refused it, and any acceptance
    recorded since (by row id, which only grows, rather than by clock)."""
    from app.jobs.inventory import ACCEPT_JOB

    row = _latest(session, "inventory", finished=True)
    summary = row.summary if row is not None and isinstance(row.summary, dict) else {}
    if row is None or row.status != "error" or not isinstance(summary.get("estate_refused"), dict):
        return None, None
    accepted = session.execute(
        select(JobRun).where(JobRun.job == ACCEPT_JOB, JobRun.status == "ok",
                             JobRun.id > row.id)
        .order_by(JobRun.id.desc()).limit(1)
    ).scalar()
    return row, accepted


@router.get("/api/estate")
def estate_gate(session: Session = Depends(get_session)) -> dict:
    from app.jobs.inventory import estate_reference

    row, accepted = _estate_refusal(session)
    return {
        "refused": None if row is None else {
            **row.summary["estate_refused"], "run_id": row.id, "at": _iso(row.finished_at)},
        "accepted": None if accepted is None else {
            **(accepted.summary or {}), "at": _iso(accepted.started_at)},
        "reference": estate_reference(session),
    }


@router.post("/api/estate/accept")
def estate_accept(session: Session = Depends(get_session)) -> dict:
    from app.core.identity import current_user
    from app.jobs.inventory import ACCEPT_JOB

    row, accepted = _estate_refusal(session)
    if row is None:
        raise HTTPException(409, "The last Rapid7 estate sweep was not refused, "
                                 "so there is nothing to accept.")
    if accepted is not None:
        raise HTTPException(409, "That count has already been accepted. Run the "
                                 "Rapid7 estate sweep to collect.")
    gate = row.summary["estate_refused"]
    assets, sites = gate.get("assets_visible"), gate.get("sites_visible")
    if not (isinstance(assets, int) and assets > 0 and isinstance(sites, int) and sites > 0):
        raise HTTPException(409, "The console's count could not be read on that run, "
                                 "so there is no count to accept.")
    now = _utcnow()
    record = {"assets": assets, "sites": sites, "accepted_by": current_user(),
              "from_run": row.id,
              "previous": {"assets": gate.get("assets_expected"),
                           "sites": gate.get("sites_expected")}}
    session.add(JobRun(job=ACCEPT_JOB, trigger="manual", started_at=now,
                       finished_at=now, status="ok", summary=record))
    session.commit()
    log.info("Rapid7 estate accepted: %s assets across %s sites", assets, sites)
    return {"ok": True, **record, "at": _iso(now)}
