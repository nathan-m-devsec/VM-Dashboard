"""One heavy job at a time, across processes.

The aged console sweep reads over a 45-second timeout and takes ~58 seconds of
wall time on its own. Run while `run_all` pulls 22,000 CVEs from NVD it times
out -- observed twice out of two attempts, and the sweep is lost each time.
They do not contend for the console (the pipeline never touches it); they
contend for the machine.

The two halves are separate processes -- FastAPI host, Flask app at /vmapi, and
both job sets also run from a terminal -- so the only thing that can hold all of
them is an OS lock on a shared file. These tests pin the two properties that
makes it worth having: it is mutually exclusive ACROSS PROCESSES, and it is
released when the holder dies rather than wedging every later run.
"""
from __future__ import annotations

import subprocess
import sys
import textwrap

from app.config import ROOT
from app.core.heavyjob import LOCK_PATH, heavy_job, holder


def _in_another_process(body: str) -> subprocess.CompletedProcess:
    """Run body in a real second interpreter -- a thread would share this
    process's file handle and prove nothing about cross-process exclusion.
    From the project root: the lock itself lives outside the project
    (EW_DATA_DIR), so it does not say where the code is."""
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(body)],
        capture_output=True, text=True, cwd=str(ROOT),
    )


def test_a_second_holder_is_refused_while_the_first_holds_it():
    with heavy_job("pipeline") as got:
        assert got
        out = _in_another_process("""
            import sys; sys.path.insert(0, '.')
            from app.core.heavyjob import heavy_job
            with heavy_job('sweep:aged') as got:
                print('GOT' if got else 'REFUSED')
        """)
        assert out.stdout.strip() == "REFUSED", out.stderr


def test_the_lock_is_free_again_once_the_first_releases():
    with heavy_job("pipeline") as got:
        assert got
    out = _in_another_process("""
        import sys; sys.path.insert(0, '.')
        from app.core.heavyjob import heavy_job
        with heavy_job('sweep:aged') as got:
            print('GOT' if got else 'REFUSED')
    """)
    assert out.stdout.strip() == "GOT", out.stderr


def test_a_holder_that_dies_does_not_wedge_the_next_run():
    """No stale-lock cleanup anywhere in this module on purpose: the kernel
    drops the lock when the process goes, which is the property that makes a
    file lock safe to use for something nobody is watching."""
    killed = _in_another_process("""
        import sys, os; sys.path.insert(0, '.')
        from app.core.heavyjob import heavy_job
        with heavy_job('pipeline') as got:
            assert got
            os._exit(1)          # die holding it, no unwind, no finally
    """)
    assert killed.returncode == 1

    with heavy_job("sweep:aged") as got:
        assert got, "a dead holder left the lock wedged"


def test_the_holder_is_named_so_a_refusal_can_say_who():
    with heavy_job("pipeline") as got:
        assert got
        assert holder() == "pipeline"


def test_both_halves_compute_the_same_path():
    """The path IS the contract -- vm/server.py resolves it through
    vm/datadirs.py rather than importing this module, so if the two ever
    disagree the lock silently stops coordinating anything."""
    vm_dir = ROOT / "vm"
    sys.path.insert(0, str(vm_dir))
    try:
        import server
        assert server._heavy_lock_path() == str(LOCK_PATH)
    finally:
        sys.path.remove(str(vm_dir))
