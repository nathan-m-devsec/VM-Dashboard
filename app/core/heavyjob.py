"""One lock shared by the two halves, so a console sweep and a pipeline run
never overlap.

WHY THIS EXISTS. The aged sweep asks the on-prem console for the widest query
of the four and reads the answer over a 45-second timeout. Run on its own it
takes about 58 seconds of wall time and comfortably answers inside that; run
while `run_all` is pulling 22,000 CVEs from NVD it times out, twice out of two
attempts, and the sweep is lost. They do not contend for the console -- the
pipeline never touches it -- they contend for this machine.

WHY A FILE LOCK AND NOT A FLAG IN EITHER APP. The two halves are separate
processes: the host is FastAPI with a SQLite job table, the vuln-management side
is a Flask app mounted at /vmapi that knows nothing about it, and the jobs also
run from a terminal with neither app involved. The only thing all three share is
the filesystem. An OS lock on a file is therefore the one mechanism that holds
whoever starts the work, and it is released by the kernel if a process dies, so
a crash cannot wedge the next run.

The seam stays intact: nothing here imports the other half. Both sides open the
same path by convention, and that path is the whole contract.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path

try:                                    # POSIX (the container)
    import fcntl as _fcntl
except ImportError:                     # Windows (a dev laptop)
    _fcntl = None
    import msvcrt as _msvcrt

from app.config import settings  # noqa: E402

# The contract. vm/server.py computes the same path through vm/datadirs.py,
# from the same data folder (app/config.py exports it); if the two ever
# disagree, the lock silently stops coordinating anything -- which is why both
# sides name it in one place and say so. A test pins them equal.
LOCK_PATH = settings.data_path / ".locks" / "heavy-job.lock"
# Windows locks the byte we would write the name into, so the name goes beside
# the lock rather than in it. Read freely, trusted for nothing.
LABEL_PATH = settings.data_path / ".locks" / "heavy-job.holder"


def _try_lock(fh) -> bool:
    try:
        if _fcntl:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        else:
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _unlock(fh) -> None:
    try:
        if _fcntl:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
        else:
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)
    except OSError:
        pass


@contextmanager
def heavy_job(label: str = ""):
    """Hold the lock for the duration, or yield False if someone else has it.

    Non-blocking on purpose. A pipeline that waited for a sweep would sit there
    for a minute holding a scheduler slot, and a sweep that waited for a
    pipeline would sit there for eight; the caller decides what to do instead,
    and in both cases that is "say so and let a human pick the moment".
    """
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    fh = open(LOCK_PATH, "a+b")
    acquired = False
    try:
        acquired = _try_lock(fh)
        if acquired and label:
            try:
                LABEL_PATH.write_text(label[:200], encoding="utf-8")
            except OSError:
                pass            # the label is a courtesy, never the mechanism
        yield acquired
    finally:
        if acquired:
            _unlock(fh)
            try:
                LABEL_PATH.unlink()
            except OSError:
                pass
        fh.close()


def holder() -> str:
    """Whoever holds it, for the message a refusal shows. Best-effort: an empty
    answer means nobody recorded a name, never that the lock is free -- only
    heavy_job() can tell you that."""
    try:
        return LABEL_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
