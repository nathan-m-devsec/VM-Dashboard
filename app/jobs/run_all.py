"""collect -> package news -> enrich -> resolve -> score -> tracked events, in that order.

Also the entry point APScheduler calls, so a scheduled run, a catch-up run and
a hand-run are all the same code path.

Every run is recorded in `job_run`. That record is what makes catching up
possible: a fixed daily cron never fires on a machine that is asleep at the
appointed hour, and APScheduler does not replay missed jobs.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.config import settings
from app.db import init_db, session_scope
from app.jobs import collect, enrich, resolve, score
from app.core import package_news, tracked_events
from app.core.heavyjob import heavy_job, holder
from app.models import JobRun, Source

log = logging.getLogger("exposurewall.run")

JOB_NAME = "pipeline"

STAGES = (
    ("collect", collect.run),
    # Package names read out of the news just collected, by the AI.
    # Straight after collect because it reads what collect stored; it
    # matches against the Checkmarx inventory the morning refresh pulled just
    # before this pipeline. Bounded (cap + per-call timeout + a run budget),
    # skipped with a reason when off or no key is stored, and it never raises
    # -- see app/core/package_news.py.
    ("package_news", package_news.run),
    ("enrich", enrich.run),
    ("resolve", resolve.run),
    ("score", score.run),
    # Tracked events: last, because it reads what every stage
    # above wrote -- the news, KEV, EPSS, NVD and the findings' exposure. The
    # AI part is bounded like package_news, and the step never raises -- see
    # app/core/tracked_events.py.
    ("tracked_events", tracked_events.run),
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _degradations(results: dict) -> list[str]:
    """Failures a stage REPORTED rather than raised.

    A stage can finish perfectly and still have achieved almost nothing.
    `collect` deliberately catches per-source errors so one dead feed cannot
    kill the whole run, and returns a tally instead of propagating. That tally
    was the only evidence anything was wrong, and nothing read it: a run in
    which 12 of 17 feeds failed TLS verification recorded itself as "ok", and
    the Freshness page drew a green "done" against it.

    A run is only "ok" when the sources actually answered.
    """
    notes = []
    for stage, summary in results.items():
        if not isinstance(summary, dict):
            continue
        errors = summary.get("errors")
        if isinstance(errors, int) and errors > 0:
            total = summary.get("sources")
            notes.append(f"{stage}: {errors} of {total} sources failed" if total
                         else f"{stage}: {errors} error(s)")
    return notes


# ---------------------------------------------------------------- run history


def last_successful_run(job: str = JOB_NAME) -> datetime | None:
    """When the pipeline last finished cleanly.

    Falls back to the freshest source poll if no run is on record. Without that
    fallback the very first launch after this table was added would decide it
    had never collected and re-run the whole pipeline, which is untrue - the
    sources themselves say when they were last read.
    """
    with session_scope() as session:
        # A degraded run still ran. Excluding it would make catch-up decide the
        # pipeline had never run and start it again on every launch, hammering
        # the very feeds that are already failing.
        recorded = session.execute(
            select(JobRun.finished_at)
            .where(JobRun.job == job, JobRun.status.in_(("ok", "degraded")))
            .order_by(JobRun.finished_at.desc())
            .limit(1)
        ).scalar()
        if recorded is not None:
            return recorded
        return session.execute(
            select(func.max(Source.last_run_at)).where(Source.last_status == "ok")
        ).scalar()


def is_running(job: str = JOB_NAME, stale_after_hours: int = 6) -> bool:
    """Is a run already in flight?

    A run that started but never finished - the process was killed, the laptop
    slept - would otherwise block every future catch-up forever, so anything
    older than `stale_after_hours` is treated as dead rather than running.
    """
    with session_scope() as session:
        started = session.execute(
            select(JobRun.started_at)
            .where(JobRun.job == job, JobRun.status == "running")
            .order_by(JobRun.started_at.desc())
            .limit(1)
        ).scalar()
    if started is None:
        return False
    return (_utcnow() - started) < timedelta(hours=stale_after_hours)


def catchup_due(job: str = JOB_NAME) -> tuple[bool, str]:
    """Should we run now because a scheduled run was missed?"""
    if is_running(job):
        return False, "a run is already in flight"

    last = last_successful_run(job)
    if last is None:
        return True, "no successful run on record"

    age = _utcnow() - last
    threshold = timedelta(hours=settings.catchup_after_hours)
    if age >= threshold:
        return True, f"last successful run was {age.total_seconds() / 3600:.1f}h ago"
    return False, f"last run {age.total_seconds() / 3600:.1f}h ago, inside the window"


# ---------------------------------------------------------------- the pipeline


def run_all(skip_collect: bool = False, trigger: str = "manual") -> dict:
    """Held under the shared heavy-job lock: a console sweep running at the same
    time loses its 45-second read to this job's NVD pull. See app/core/heavyjob.
    """
    with heavy_job("pipeline") as got:
        if not got:
            log.warning("pipeline: %s is already running; not starting", holder() or "another heavy job")
            return {"skipped": "another heavy job is running", "holder": holder()}
        return _run_all(skip_collect=skip_collect, trigger=trigger)


def _phase(run_id: int, name: str) -> None:
    """Which of collect / enrich / resolve / score is in flight, on the run's
    own row, for the Freshness page's live view. The pipeline is fifteen of a
    full refresh's forty minutes; without this the page could only say
    "running" for all of them. Best-effort: a progress note must never be the
    thing that fails a run."""
    try:
        with session_scope() as session:
            record = session.get(JobRun, run_id)
            if record is not None:
                record.summary = {"phase": name}
    except Exception:
        log.debug("could not record pipeline phase %s", name, exc_info=True)


def _run_all(skip_collect: bool = False, trigger: str = "manual") -> dict:
    init_db()

    with session_scope() as session:
        record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(), status="running")
        session.add(record)
        session.flush()
        run_id = record.id

    results: dict[str, dict] = {}
    failed: list[str] = []

    for name, fn in STAGES:
        # --skip-collect means "without hitting any feed"; the AI is an
        # outside call too, and with nothing newly collected has nothing to read.
        if skip_collect and name in ("collect", "package_news"):
            log.info("skipping %s", name)
            continue
        _phase(run_id, name)
        started = time.monotonic()
        with session_scope() as session:
            try:
                # Without collecting, tracked events still gathers what the
                # board knows, but asks the AI nothing (see above).
                kwargs = {"use_ai": False} if skip_collect and name == "tracked_events" else {}
                results[name] = fn(session, **kwargs)
            except Exception as exc:  # one broken stage must not hide the rest
                log.exception("%s failed", name)
                results[name] = {"error": str(exc)[:300]}
                failed.append(name)
        log.info("%s finished in %.1fs", name, time.monotonic() - started)

    with session_scope() as session:
        record = session.get(JobRun, run_id)
        if record is not None:
            degraded = _degradations(results)
            notes = ([f"stages failed: {', '.join(failed)}"] if failed else []) + degraded
            record.finished_at = _utcnow()
            # Three outcomes, because there are three: nothing ran, everything
            # ran, and everything ran but the sources did not answer.
            record.status = "error" if failed else ("degraded" if degraded else "ok")
            record.summary = results
            record.error = "; ".join(notes) or None
            if degraded:
                log.warning("pipeline finished DEGRADED - %s", "; ".join(degraded))

    return results


def run_if_due(trigger: str = "catchup") -> dict | None:
    """Run only when a scheduled run has been missed. Safe to call on startup."""
    due, why = catchup_due()
    if not due:
        log.info("catch-up not needed: %s", why)
        return None
    log.info("catch-up run starting: %s", why)
    return run_all(trigger=trigger)


if __name__ == "__main__":  # python -m app.jobs.run_all
    import argparse

    parser = argparse.ArgumentParser(description="Run the Exposure Wall pipeline")
    parser.add_argument("--skip-collect", action="store_true",
                        help="re-resolve and re-score without hitting any feed")
    parser.add_argument("--if-due", action="store_true",
                        help="run only if a scheduled run was missed")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if args.if_due:
        outcome = run_if_due(trigger="manual-if-due")
        if outcome is None:
            due, why = catchup_due()
            print(f"nothing to do - {why}")
            raise SystemExit(0)
    else:
        outcome = run_all(skip_collect=args.skip_collect)

    for stage, result in outcome.items():
        print(f"\n[{stage}]")
        for key, value in (result or {}).items():
            print(f"  {key:>28}: {value}")
