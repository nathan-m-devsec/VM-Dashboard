"""Reports -> Patch Tuesday, from the command line: python -m app.jobs.patch_tuesday
[--rebuild]. The work is app/core/patch_tuesday.py; this is the job wrapper the
other steps have."""
from __future__ import annotations

import logging
import sys

from app.core.patch_tuesday import JOB_NAME, run_and_store  # noqa: F401 - the job's name, for callers

if __name__ == "__main__":
    from app.db import init_db, session_scope

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        out = run_and_store(s, trigger="manual", force="--rebuild" in sys.argv)
    print(out)
