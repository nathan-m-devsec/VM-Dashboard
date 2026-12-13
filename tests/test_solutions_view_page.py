"""The Sweeps page's Solutions view: the markup and wiring its script depends on.

The view is drawn in the browser, so these pin the contract rather than the
behaviour: the toggle exists, the script asks the main app's /api/fix-groups (a
`vmGet` would prefix /vmapi and miss it), and the new code stays inside the CSP.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.routes import fixes

PAGE = (Path(__file__).resolve().parents[1] / "app" / "templates" / "vm" / "sweeps.html"
        ).read_text(encoding="utf-8")


def test_the_view_toggle_sits_in_the_top_bar_after_the_lenses():
    buttons = re.findall(r'<button[^>]*data-f="mode"[^>]*>', PAGE)
    assert [re.search(r'data-v="([^"]+)"', b).group(1) for b in buttons] == ["findings", "solutions"]
    assert all("aria-pressed" in b for b in buttons)
    assert PAGE.index('data-f="lens" data-v="fresh"') < PAGE.index('data-f="mode"')
    assert "mode: 'findings'" in PAGE            # remembered with the other view state


def test_the_script_asks_the_main_app_not_vmapi():
    assert re.search(r"fetch\('/api/fix-groups\?'", PAGE)
    assert "vmGet('/api/fix-groups" not in PAGE
    assert any(r.path == "/api/fix-groups" for r in fixes.router.routes)


def test_the_solutions_table_has_its_five_columns():
    head = PAGE[PAGE.index('id="head-sol"'):]
    head = head[:head.index("</tr>")]
    assert re.findall(r'data-key="([a-z_]+)"', head) == [
        "title", "findings", "critical", "exploited", "hosts"]


def test_the_panels_filter_box_is_labelled():
    assert re.search(r'data-gq="[^"]*"[^>]*aria-label="Filter this fix', PAGE)


def test_the_new_code_uses_no_inline_handlers():
    handler = re.compile(r"\son[a-z]+\s*=\s*[\"'`]", re.I)
    start = PAGE.index("/* ------------------------------------------------------------- solutions */")
    end = PAGE.index("/* ---------------------------------------------------------------- loading */")
    assert not handler.search(PAGE[start:end])
    assert not handler.search(PAGE[:PAGE.index("{% block vmscript %}")])
