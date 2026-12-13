"""Retention: what the database keeps, and for how long.

Until now nothing was ever deleted. Most tables are snapshots that each run
replaces (external_verdict, finding, asset) or reference data the matcher needs
(cve), so they do not grow without end. Three things did:

  - epss_score: one row per tracked CVE per day, about 45k a day, 1.38M rows
    after 104 days. Nothing reads more than 30 days back (the movers panel,
    app/routes/threats.py), but collect, resolve and score each read every row
    on every run to find the newest score. Kept: 45 days (30 for the
    movers panel plus some spare), and always each CVE's newest row,
    so a CVE FIRST stops scoring keeps the last score it had.
  - item: news and advisories, about 20k a month. Kept: a year. An item goes
    only when it was both published AND collected over a year ago -- an old
    advisory collected last week stays its year, and is not deleted and then
    collected again as "new" the next morning. Kept for good whatever its age:
    an item an analyst reinstated, one with an action, one the AI named a
    malicious package in, or one about a CVE that is still a finding ("1 year,
    keep linked"). Every item has automatic triage
    rows (item_disposition), so those are not a link; they go with the item.
  - the small ledgers, job_run and ai_usage: a year. Each job's
    newest run is always kept, since the catch-up and /healthz read it.

Also the VM half's per-asset drawer caches (vm-cache/ttl__*.json): read for
30 minutes, then never again, and never removed. Gone after a week.

When: at the start of each full refresh, straight after the day's database
backup, so whatever this deletes is in a backup taken minutes earlier.
It never fails the refresh. The space it frees is reused by SQLite; the file
itself only shrinks with a VACUUM, which is left as a manual step (it locks the
database and needs as much free disk again).
"""
from __future__ import annotations

import logging
import os
import sys
import time
from datetime import date, datetime, timedelta

from sqlalchemy import and_, delete, exists, func, or_, select
from sqlalchemy.orm import Session

from app.models import (Action, AiNewsScan, AiPackageMention, AiUsage,
                        EpssScore, Finding, Item, ItemCve, ItemDisposition, JobRun,
                        TrackedAiCheck, TrackedDevelopment, VendorMatch)

log = logging.getLogger(__name__)

JOB_NAME = "retention"
EPSS_DAYS = 45
ITEM_DAYS = 365
LEDGER_DAYS = 365
TTL_CACHE_DAYS = 7
BATCH = 500               # ids per DELETE ... IN (...): under SQLite's variable limit


def _ids_in_batches(session: Session, model, ids: list[int]) -> int:
    n = 0
    for i in range(0, len(ids), BATCH):
        n += session.execute(delete(model).where(model.id.in_(ids[i:i + BATCH]))).rowcount or 0
    return n


def prune_epss(session: Session, today: date) -> int:
    """Rows older than EPSS_DAYS, except each CVE's newest."""
    cutoff = today - timedelta(days=EPSS_DAYS)
    newest = (select(EpssScore.cve_id, func.max(EpssScore.as_of_date).label("d"))
              .group_by(EpssScore.cve_id).subquery())
    doomed = select(EpssScore.id).join(
        newest, newest.c.cve_id == EpssScore.cve_id
    ).where(EpssScore.as_of_date < cutoff, EpssScore.as_of_date < newest.c.d)
    ids = list(session.execute(doomed).scalars())
    return _ids_in_batches(session, EpssScore, ids)


def _item_is_linked():
    """An item kept whatever its age: see the module docstring."""
    findings = select(Finding.cve_id)
    return or_(
        exists().where(ItemDisposition.item_id == Item.id,
                       ItemDisposition.reinstated_by.is_not(None)),
        exists().where(Action.item_id == Item.id),
        exists().where(AiPackageMention.item_id == Item.id),
        # On a tracked event's timeline (app/core/tracked_events.py).
        exists().where(TrackedDevelopment.item_id == Item.id),
        # NOT (NULL IN ...) is NULL, which would keep every item without a CVE.
        and_(Item.cve_id.is_not(None), Item.cve_id.in_(findings)),
        exists().where(ItemCve.item_id == Item.id, ItemCve.cve_id.in_(findings)),
    )


def prune_items(session: Session, now: datetime) -> int:
    cutoff = now - timedelta(days=ITEM_DAYS)
    ids = list(session.execute(
        select(Item.id).where(
            func.coalesce(Item.published_at, Item.collected_at) < cutoff,
            Item.collected_at < cutoff,
            ~_item_is_linked(),
        )).scalars())
    for i in range(0, len(ids), BATCH):
        chunk = ids[i:i + BATCH]
        for model in (ItemDisposition, ItemCve, AiNewsScan, VendorMatch, TrackedAiCheck):
            session.execute(delete(model).where(model.item_id.in_(chunk)))
    return _ids_in_batches(session, Item, ids)


def prune_ledgers(session: Session, now: datetime) -> dict:
    cutoff = now - timedelta(days=LEDGER_DAYS)
    newest_per_job = select(func.max(JobRun.id)).group_by(JobRun.job)
    out = {
        "job_run": session.execute(delete(JobRun).where(
            JobRun.started_at < cutoff, JobRun.status != "running",
            JobRun.id.not_in(newest_per_job))).rowcount or 0,
        "ai_usage": session.execute(delete(AiUsage).where(AiUsage.at < cutoff)).rowcount or 0,
    }
    # Not here: article checks (the analyst's own, on /articles), AI package
    # mentions (the Malicious versions tile), and AI news scans, which go with
    # their item: one removed on its own would have the item scanned again.
    return out


def _vm_cache_dir() -> str:
    from app.vm_mount import VM_DIR

    if str(VM_DIR) not in sys.path:
        sys.path.append(str(VM_DIR))
    import cache  # noqa: E402 - the same folder the VM half writes

    return cache.CACHE_DIR


def prune_ttl_cache(cache_dir: str | None = None, now: float | None = None) -> int:
    """ttl__*.json files not written for TTL_CACHE_DAYS. They are read for 30
    minutes (LAZY_TTL_SECONDS); after that they are dead weight."""
    cache_dir = cache_dir or _vm_cache_dir()
    cutoff = (now or time.time()) - TTL_CACHE_DAYS * 86400
    removed = 0
    try:
        names = os.listdir(cache_dir)
    except FileNotFoundError:
        return 0
    for name in names:
        if not (name.startswith("ttl__") and name.endswith(".json")):
            continue
        path = os.path.join(cache_dir, name)
        try:
            if os.path.getmtime(path) < cutoff:
                os.remove(path)
                removed += 1
        except OSError:          # in use or already gone: next time
            continue
    return removed


def run(session: Session, now: datetime | None = None) -> dict:
    from app.jobs.reconcile import _utcnow

    now = now or _utcnow()
    out = {"epss_rows": prune_epss(session, now.date())}
    session.commit()
    out["items"] = prune_items(session, now)
    session.commit()
    out.update(prune_ledgers(session, now))
    session.commit()
    out["ttl_cache_files"] = prune_ttl_cache()
    out["kept"] = {"epss_days": EPSS_DAYS, "item_days": ITEM_DAYS,
                   "ledger_days": LEDGER_DAYS, "ttl_cache_days": TTL_CACHE_DAYS}
    return out


def run_and_store(session: Session, trigger: str = "manual") -> dict:
    from app.jobs.reconcile import _json_safe, _utcnow

    record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(), status="running")
    session.add(record)
    session.commit()
    try:
        report = run(session)
        record.status = "ok"
        log.info("retention: %s", report)
    except Exception as exc:
        session.rollback()
        log.exception("retention failed")
        record.status = "error"
        record.error = str(exc)[:300]
        report = {"error": str(exc)[:300]}
    finally:
        record.finished_at = _utcnow()
        record.summary = _json_safe(report)
        session.commit()
    return report


if __name__ == "__main__":  # python -m app.jobs.retention
    from app.db import init_db, session_scope

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        print(run_and_store(s))
