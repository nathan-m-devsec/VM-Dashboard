"""The laptop launcher, start_server.ps1 (it runs the server in
its own window, so closing the window stops it and running it again restarts
it)."""
from __future__ import annotations

from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / "start_server.ps1").read_text(encoding="utf-8")


def test_it_drops_claude_variables_before_the_server_starts():
    assert "'^(CLAUDE|ANTHROPIC)'" in SCRIPT
    assert SCRIPT.index("SetEnvironmentVariable") < SCRIPT.index("-m app.main")


def test_it_runs_in_the_foreground_with_no_edr_looking_flags():
    code = "\n".join(l for l in SCRIPT.splitlines() if not l.lstrip().startswith("#"))
    assert "& $python -m app.main" in code
    for flag in ("Bypass", "-WindowStyle Hidden", "Start-Process", "-EncodedCommand"):
        assert flag not in code


def test_a_restart_asks_first_while_a_refresh_runs():
    assert "/api/run/status" in SCRIPT and "'X-Requested-With' = 'fetch'" in SCRIPT
    assert SCRIPT.index("/api/run/status") < SCRIPT.index("Stop-Process")
    assert "if ($answer -ne 'RESTART') { exit 1 }" in SCRIPT


def test_it_is_plain_ascii_for_windows_powershell():
    # Windows PowerShell 5.1 reads a BOM-less file in the ANSI code page.
    assert SCRIPT.isascii()
