"""Build the slowest pages' in-memory indexes once, just after start-up.

Each of these is memoised already, so it costs its full price once per
process: the first person to open Sweeps' fixes after a restart waited 22s,
the first CVE drawer 20s, the first Intel page 10s (measured on
the live data). The work is the same whoever pays for it; this pays it in the
background a few seconds after the server starts serving, so nobody waits.

Read-only: it calls the same functions the pages call, which read the
database and the VM cache and write nothing. Every step is independent and a
failure is logged and skipped -- a warm-up must never stop the server. Off
with EW_WARM_CACHES=false (the test suite turns it off).
"""
from __future__ import annotations

import logging
import threading
import time

log = logging.getLogger("exposurewall")

DELAY_S = 3


def _steps():
    from app.core import scanner_reports
    from app.routes import fixes, intel, threats

    def plane_indexes(s):
        from sqlalchemy import distinct, select

        from app.models import Asset
        for (plane,) in s.execute(select(distinct(Asset.plane))).all():
            threats._plane_index(s, plane)

    return [
        ("scanner reports", lambda s: scanner_reports.load(s)),
        ("asset indexes", plane_indexes),
        ("fix groups", lambda s: fixes.fix_groups_view(lens="pt", cycle="", sev="", flag="",
                                                        scope="", q="", session=s)),
        ("intel", lambda s: intel.intel(session=s, since="today", org="all", limit=None)),
    ]


def run() -> None:
    from app.db import SessionLocal

    started = time.monotonic()
    for name, step in _steps():
        t = time.monotonic()
        try:
            with SessionLocal() as s:
                step(s)
        except Exception:  # noqa: BLE001 -- a warm-up step never stops the server
            log.warning("warm-up: %s failed; it will be built on first use", name, exc_info=True)
            continue
        log.info("warm-up: %s ready in %.1fs", name, time.monotonic() - t)
    log.info("warm-up done in %.1fs", time.monotonic() - started)


def start() -> threading.Thread:
    def later():
        time.sleep(DELAY_S)
        run()

    t = threading.Thread(target=later, name="warm-up", daemon=True)
    t.start()
    return t
