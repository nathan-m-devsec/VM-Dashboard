"""Walk NVD backwards so the board is not limited to what it has been running for.

The daily collection asks NVD for a 30-day window. That is right for keeping
current, but it means the board only ever knew about CVEs published while it
happened to be running - and it started this year. The Rapid7 cross-check made
the hole measurable: the console holds verdicts on 7,610 CVEs the board has
never seen, and 2,520 of them are from 2025 alone, a year the board holds only
160 CVEs from.

Sweeps by PUBLICATION date in 120-day windows (NVD rejects wider ranges), and
puts every item through the same lane gates as the live run, so a backfilled
CVE and a freshly collected one are the same kind of thing on the board.

    python -m app.jobs.backfill_history --since-year 2020
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.nvd import MAX_WINDOW_DAYS, EstateIndex, NvdCollector
from app.db import init_db, session_scope
from app.jobs.collect import _source_row, collect_gate_inputs, process_raws
from app.models import Asset, Cve, ExternalVerdict

log = logging.getLogger("exposurewall.backfill.history")

# 2020 covers 7,500 of the 7,610 CVEs the console knows and the board does not.
# Older is available on request; the tail before 2020 is 838 CVEs and costs
# another few hundred requests to reach.
DEFAULT_SINCE_YEAR = 2020

# Measured before choosing: a full sweep of 2020-2026 keeps ~3,600 estate-
# matched CVEs per 120-day window and the lane gate drops only a fifth of them,
# so it would add roughly 70,000 CVEs to a board that holds 9,000 - a sevenfold
# inflation, mostly long-patched, with resolve times in hours. The measured gap
# was 7,610 CVEs. So the sweep fetches the same windows but only ADMITS a CVE
# the scanner has actually found on a machine here. That is evidence the CVE
# matters to this estate, rather than a guess that it might.
#
# Pass require_evidence=False for the unfiltered sweep, knowing the cost.


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def windows(start: datetime, end: datetime, days: int = MAX_WINDOW_DAYS):
    """Successive [start, end) slices no wider than NVD will accept."""
    cursor = start
    while cursor < end:
        stop = min(cursor + timedelta(days=days), end)
        yield cursor, stop
        cursor = stop


def evidence_cve_ids(session: Session) -> set[str]:
    """CVEs another tool has actually found on a host in this estate."""
    return {c for (c,) in session.execute(
        select(ExternalVerdict.cve_id).distinct()).all() if c}


def run(session: Session, since_year: int = DEFAULT_SINCE_YEAR,
        require_evidence: bool = True) -> dict:
    estate = EstateIndex.from_pairs(
        session.execute(select(Asset.vendor, Asset.product).distinct()).all()
    )
    gate_inputs = collect_gate_inputs(session)

    wanted: set[str] | None = None
    if require_evidence:
        wanted = evidence_cve_ids(session)
        if not wanted:
            raise RuntimeError(
                "No scanner verdicts stored, so there is no evidence to filter "
                "on. Run app.jobs.reconcile first, or pass require_evidence=False."
            )
        log.info("admitting only CVEs a scanner found here: %s known", f"{len(wanted):,}")

    before = session.execute(select(Cve.cve_id)).scalars().all()
    before_count = len(before)

    summary = {"sources": 0, "ok": 0, "errors": 0, "items_new": 0, "items_seen": 0,
               "dropped": 0, "actioned": 0, "filed": 0, "windows": 0, "window_errors": 0}

    start = datetime(since_year, 1, 1)
    end = _utcnow()
    slices = list(windows(start, end))
    log.info("sweeping %s window(s) of up to %sd, %s -> %s, against %s estate product(s)",
             len(slices), MAX_WINDOW_DAYS, start.date(), end.date(), f"{len(estate):,}")

    src = None
    for index, (win_start, win_stop) in enumerate(slices, start=1):
        collector = NvdCollector(estate=estate, published_between=(win_start, win_stop))
        if src is None:
            src = _source_row(session, collector)
        try:
            raws = collector.fetch()
        except Exception as exc:  # one bad window must not lose the whole sweep
            summary["window_errors"] += 1
            log.warning("window %s..%s failed: %s", win_start.date(), win_stop.date(),
                        str(exc)[:160])
            continue

        if wanted is not None:
            raws = [r for r in raws if (r.cve_id or r.extra.get("cve_id")) in wanted]
            summary["admitted"] = summary.get("admitted", 0) + len(raws)

        process_raws(session, src, collector.lane, raws, gate_inputs, summary)
        summary["windows"] += 1
        session.commit()
        log.info("[%s/%s] %s..%s -> %s item(s) kept", index, len(slices),
                 win_start.date(), win_stop.date(), len(raws))

    if src is not None:
        src.last_run_at = _utcnow()
        src.last_status = "ok"
        src.last_error = None
        session.commit()

    after = session.execute(select(Cve.cve_id)).scalars().all()
    summary["cves_before"] = before_count
    summary["cves_after"] = len(after)
    summary["cves_added"] = len(after) - before_count
    return summary


if __name__ == "__main__":  # python -m app.jobs.backfill_history
    import argparse

    parser = argparse.ArgumentParser(
        description="Backfill NVD history for the estate's products")
    parser.add_argument("--since-year", type=int, default=DEFAULT_SINCE_YEAR)
    parser.add_argument("--all-cves", action="store_true",
                        help="admit every estate match, not only scanner-confirmed ones")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        for key, value in run(s, since_year=args.since_year, require_evidence=not args.all_cves).items():
            print(f"  {key:16}: {value:,}" if isinstance(value, int) else f"  {key:16}: {value}")
