"""Six weeks of made-up feed runs, so the Collection page's day-by-day bars have
something to show on a demo. Every row is marked simulated and the page says so.

    python -m seed.feed_history_demo

Demo data only: it refuses to run outside the home demo.
"""
from __future__ import annotations

import random
from datetime import datetime, time, timedelta

from sqlalchemy import delete, func, select

from app.config import HOME_DEMO
from app.db import init_db, session_scope
from app.models import Source, SourceRun

DAYS = 43
# feed -> {days before the last real run: status}; "missed" is a day not run.
TROUBLE = {
    "NVD CVE API": {31: "partial", 30: "error", 12: "partial"},
    "SonicWall PSIRT": {24: "error", 23: "error", 22: "error"},
    "ransomware.live (aggregated)": {8: "error"},
    "Cisco Security Advisories": {17: "partial", 16: "partial"},
    "Red Hat Security Data": {5: "error"},
}
MISSED = {36, 19}                   # the laptop was shut: nothing ran at all


def seed(session) -> int:
    session.execute(delete(SourceRun).where(SourceRun.simulated.is_(True)))
    last = session.execute(select(func.max(Source.last_run_at))).scalar()
    if last is None:
        return 0
    rng = random.Random(7)
    added = 0
    for src in session.execute(select(Source).where(Source.last_run_at.is_not(None))).scalars():
        for ago in range(1, DAYS + 1):
            if ago in MISSED:
                continue
            status = TROUBLE.get(src.name, {}).get(ago, "ok")
            at = datetime.combine(last.date() - timedelta(days=ago), time(6, rng.randrange(2, 20)))
            items = 0 if status == "error" else round((src.last_item_count or 0) * rng.uniform(.7, 1.1))
            session.add(SourceRun(source=src.name, ran_at=at, status=status, item_count=items, simulated=True))
            added += 1
    return added


if __name__ == "__main__":
    if not HOME_DEMO:
        raise SystemExit("This writes made-up feed runs: home demo only (EW_HOME_DEMO).")
    init_db()
    with session_scope() as s:
        print(f"{seed(s)} simulated feed runs written")
