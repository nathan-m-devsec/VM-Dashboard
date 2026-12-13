"""Did the last refresh go wrong? One answer for a banner on every page.

A failed or degraded step was visible only on the Freshness page, which nobody
opens unless they already suspect something. With eighteen steps and a server
running them unattended at 07:00, a source that broke would go stale behind
pages that looked as confident as ever. This reads the last full refresh and
says, in a line, what went wrong.

What counts:
  - red: a step failed, or (where the refresh is scheduled) no full refresh
    has finished for over a day and a bit, which is what a stopped schedule
    looks like.
  - amber: every step ran, but one warned or was skipped as already running.

A step started on its own from Freshness after the failure, that finished
cleanly, clears that step: the problem was fixed, and a banner that outlives
its fix teaches people to ignore it.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import JobRun

FULL = "full"
STAGE = "stage"
# A day plus the refresh's own length and some slack, like the accuracy banner.
OVERDUE_HOURS = 26


def _results(row: JobRun) -> dict[str, dict]:
    summary = row.summary if isinstance(row.summary, dict) else {}
    return {k: v for k, v in summary.items() if isinstance(v, dict) and "stage" in v}


def alert(session: Session, now: datetime, scheduled: bool) -> dict:
    last = session.execute(
        select(JobRun).where(JobRun.job == FULL, JobRun.status != "running")
        .order_by(JobRun.started_at.desc()).limit(1)).scalar()
    running = session.execute(
        select(JobRun.id).where(JobRun.job == FULL, JobRun.status == "running").limit(1)).scalar()
    out = {"level": None, "run_id": None, "finished_at": None, "failed": [], "warnings": [],
           "skipped": [], "overdue_hours": None, "running": bool(running)}
    if last is None:
        return out
    out["run_id"], out["finished_at"] = last.id, last.finished_at

    # Steps re-run on their own since, and how each of those ended.
    fixed: set[str] = set()
    for row in session.execute(
            select(JobRun).where(JobRun.job == STAGE, JobRun.started_at > last.started_at,
                                 JobRun.status != "running")
            .order_by(JobRun.started_at)).scalars():
        for key, res in _results(row).items():
            if res.get("ok") and not res.get("warning"):
                fixed.add(key)
            else:
                fixed.discard(key)

    for key, res in _results(last).items():
        if key in fixed:
            continue
        label = res.get("label") or key
        if not res.get("ok") and not res.get("skipped"):
            out["failed"].append({"stage": key, "label": label, "error": res.get("error")})
        elif res.get("skipped"):
            out["skipped"].append({"stage": key, "label": label, "why": res.get("skipped")})
        if res.get("warning"):
            out["warnings"].append({"stage": key, "label": label, "warning": res["warning"]})
    # A run that died before writing its stages (a restart mid-run) says so in
    # its status and nothing else.
    if last.status == "error" and not _results(last):
        out["failed"].append({"stage": FULL, "label": "Full refresh", "error": last.error})

    if scheduled and not running:
        ended = last.finished_at or last.started_at
        if ended and now - ended > timedelta(hours=OVERDUE_HOURS):
            out["overdue_hours"] = int((now - ended).total_seconds() // 3600)

    if out["failed"] or out["overdue_hours"]:
        out["level"] = "red"
    elif out["warnings"] or out["skipped"]:
        out["level"] = "amber"
    return out
