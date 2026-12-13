"""/api/reconciliation - where our matching and Rapid7's disagree.

Read-only. The report is produced by `app.jobs.reconcile` and stored, because
reconciling a few thousand findings against the estate is not something to do
inside a page load.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import reconcile as job
from app.models import ExternalVerdict

router = APIRouter()


@router.get("/api/reconciliation")
def reconciliation(session: Session = Depends(get_session)) -> dict:
    report = job.latest_report(session)

    stored = session.execute(
        select(func.count()).select_from(ExternalVerdict)
    ).scalar() or 0
    collected_at = session.execute(
        select(func.max(ExternalVerdict.collected_at))
    ).scalar()

    if report is None:
        return {
            "ever_run": False,
            "verdicts_stored": stored,
            "verdicts_collected_at": collected_at,
            "how": "python -m app.jobs.reconcile",
            "what": (
                "Compares every finding against Rapid7's own verdict for the same "
                "host and CVE. Advisory only - it never changes a confidence state."
            ),
        }

    report["ever_run"] = True
    report["verdicts_stored"] = stored
    report["verdicts_collected_at"] = collected_at
    return report
