"""The resizable analyst split.

The behaviour lives in the browser, so these pin the contract the page relies
on: the divider exists, it is reachable without a mouse, the preference is
stored per-browser, and full width relocates the side tiles rather than
deleting them.
"""
from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ANALYST = (ROOT / "app" / "templates" / "analyst.html").read_text(encoding="utf-8")
CSS = (ROOT / "app" / "static" / "style.css").read_text(encoding="utf-8")


def test_the_divider_exists_between_the_two_columns():
    assert 'id="splitter"' in ANALYST
    assert 'class="cols wide split"' in ANALYST


def test_the_divider_is_announced_as_a_separator():
    assert 'role="separator"' in ANALYST
    assert 'aria-label="Resize the tracked threats panel"' in ANALYST


def test_the_divider_is_reachable_without_a_mouse():
    """A drag handle that only responds to a pointer excludes keyboard users."""
    assert 'tabindex="0"' in ANALYST
    for key in ("ArrowLeft", "ArrowRight", "Home"):
        assert key in ANALYST, f"no keyboard handling for {key}"


def test_the_width_is_clamped_at_both_ends():
    """Unclamped, a drag can leave either pane at zero width and unrecoverable."""
    assert "SPLIT_MIN" in ANALYST and "SPLIT_MAX" in ANALYST
    assert "Math.min(SPLIT_MAX, Math.max(SPLIT_MIN" in ANALYST


def test_pointer_capture_cannot_break_the_drag():
    """setPointerCapture throws on a stale pointer id; the drag must survive it."""
    body = ANALYST[ANALYST.index("pointerdown"):ANALYST.index("pointermove")]
    # Match the call, not the word where it appears in the comment above it.
    assert body.index("classList.add('dragging')") < body.index("bar.setPointerCapture(")
    assert "try { bar.setPointerCapture" in ANALYST


def test_the_preference_is_stored_per_browser():
    assert "ew.analyst.split" in ANALYST
    assert "localStorage" in ANALYST


def test_storage_failure_does_not_break_the_page():
    """localStorage throws outright in some privacy modes."""
    for fn in ("saveSplit", "loadSplit"):
        block = ANALYST[ANALYST.index(f"function {fn}"):]
        block = block[: block.index("\n}\n")]
        assert "catch" in block, f"{fn} does not guard localStorage"


def test_full_width_moves_the_side_tiles_rather_than_hiding_them():
    """Nothing on the board should disappear without saying where it went."""
    assert ".cols.split.full > .side { flex-direction:row" in CSS
    assert ".cols.split.full > .side { display:none" not in CSS
    assert ".cols.split.full > .side > .tile { flex:1 1 0" in CSS


def test_the_divider_is_hidden_when_the_layout_is_single_column():
    """Below the breakpoint there are no columns to divide."""
    assert ".splitter { display:none; }" in CSS


def test_dragging_does_not_select_the_table_text_underneath():
    assert "body.resizing { user-select:none" in CSS


@pytest.mark.parametrize("label", ["Full width", "Restore side panel"])
def test_the_toggle_says_which_way_it_goes(label):
    assert label in ANALYST


def test_tile_headings_do_not_wrap_mid_phrase():
    """"Tracked threats" breaking across two lines reads as a layout fault."""
    assert ".tile-head h2 { white-space:nowrap; }" in CSS
    assert "flex-wrap:wrap" in CSS[CSS.index(".tile-head {"):CSS.index(".tile-head h2")]
