"""Is this the only dashboard server on this data?

The start-up clean-up (app/main.py, _abandon_orphaned_runs) has a failure
mode: a second copy of the server started while the first is mid-refresh (a
second click on a desktop shortcut, say) runs its start-up, closes the first
server's genuinely running jobs as "abandoned", then finds the port taken and
exits. The clean-up's premise -- "nothing can
still be running at start-up" -- only holds for the one server that owns the
data.

So the server holds an OS lock on a file for as long as it runs. The kernel
drops it when the process dies, however it dies. A process that cannot take it
is a second copy, and must leave the first one's runs alone. Same mechanism as
app/core/heavyjob.py.

The lock sits beside the DATABASE, not in EW_DATA_DIR. The runs
it protects are rows in that database, and the two settings can point at
different places: a test run given a scratch EW_DATA_DIR but the real
database would take a lock nobody else held, decide it was alone, and close
the live server's refresh as "abandoned" mid-run. Keyed to the database, any
process about to touch those rows meets the same lock. (On the laptop and the
server the two folders are the same, so the file is where it always was.)
"""
from __future__ import annotations

try:                                    # POSIX (the container)
    import fcntl as _fcntl
except ImportError:                     # Windows (a laptop)
    _fcntl = None
    import msvcrt as _msvcrt

from app.config import settings

LOCK_PATH = settings.db_file.parent / ".locks" / "server.lock"
_held = None                            # the open handle, kept for the process's life


def claim() -> bool:
    """True if this process is (now) the one server on this database."""
    global _held
    if _held is not None:
        return True
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    fh = open(LOCK_PATH, "a+b")
    try:
        if _fcntl:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        else:
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_NBLCK, 1)
    except OSError:
        fh.close()
        return False
    _held = fh
    return True
