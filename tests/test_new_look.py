"""The new look: trialled on the VM Overview, then rolled out to every page.

Inspired by Rapid7's newer console: a rail of pages down the left that opens
into named groups, charcoal cards, our own teal, roomier type. One switch,
main.LOOK, sets it for every page. The rule for the rollout: no content lost, each page's content fitted into the right
place -- so pages keep their markup and scripts, and controls that moved keep
their ids (or, for the time buttons and Software's view picker, stay in the
page hidden and are driven by the new control).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import app

ROOT = Path(__file__).resolve().parents[1] / "app"
LOOK_CSS = (ROOT / "static" / "look.css").read_text(encoding="utf-8")
LOOK_JS = (ROOT / "static" / "look.js").read_text(encoding="utf-8")
POSTURE = (ROOT / "templates" / "vm" / "reports.html").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_posture_is_in_the_new_shell(client):
    html = client.get("/").text
    assert '<body class="look-next">' in html
    assert "/static/look.css?v=" in html and "/static/look.js?v=" in html
    assert 'class="nx-rail"' in html and 'class="topbar"' not in html
    # Every page in the nav is in the rail (AI chat and the article check are
    # in NAV since the restructure), and only this one is current.
    pages = sum(len(items) for _, items in main.NAV)
    assert len(re.findall(r'<a class="nx-link" href="', html)) == pages
    assert '<a class="nx-link" href="/chat"' in html
    assert '<a class="nx-link" href="/articles"' in html
    assert re.search(r'<a class="nx-link" href="/"[^>]*aria-current="page"', html)
    assert html.count('aria-current="page"') == 1
    # The shared tools keep their ids, so cvesearch.js, brief.js and the clock still find them.
    for el in ('id="brief-btn"', 'id="cvesearch-btn"', 'id="clock"'):
        assert el in html


ALL = {"/": "Posture", "/intake": "Intake", "/queue": "Queue", "/supply": "Supply chain",
       "/ai": "AI threats", "/intel": "Intel", "/collection": "Collection", "/chat": "AI chat",
       "/vm/exposure": "Exposure", "/vm/coverage": "Coverage", "/patch-tuesday": "Patch Tuesday",
       "/vm/sweeps": "Sweeps", "/vm/software": "Software", "/vm/patching": "Patching"}


@pytest.mark.parametrize("path,title", ALL.items())
def test_every_page_is_in_the_new_look(client, path, title):
    html = client.get(path).text
    assert '<body class="look-next">' in html and 'class="nx-rail"' in html, path
    assert '<div class="topbar">' not in html, path
    assert f'<h1 class="nx-title">{title}</h1>' in html, path
    assert html.count('aria-current="page"') == 1, path


@pytest.mark.parametrize("path", ["/intake", "/queue", "/intel"])
def test_the_time_range_dropdown_keeps_the_pages_own_buttons(client, path):
    """The nine time buttons stay (hidden) and are what the page listens to."""
    html = client.get(path).text
    row = html[html.index("data-nx-range"):]
    row = row[: row.index("</div>")]
    assert len(re.findall(r"<button ", row)) == 9, path
    assert 'class="nx-range"' in html


def test_moved_controls_keep_their_ids(client):
    """Buttons moved into the page headers are found by id by the page scripts."""
    for path, ids in {"/vm/exposure": ["pack", "refresh", "csv", "fresh"],
                      "/vm/coverage": ["refresh-fs", "exportmenu"], "/vm/patching": ["refresh", "csv", "fresh"],
                      "/": ["period", "pdf", "freshness", "summary", "hero"],
                      "/vm/sweeps": ["cycle", "refresh", "csv"], "/vm/software": ["adddep", "viewpick", "viewsub"],
                      "/chat": ["ch-new"], "/collection": ["run-full", "run-reresolve"]}.items():
        html = client.get(path).text
        for i in ids:
            assert html.count(f'id="{i}"') == 1, (path, i)


def test_every_rule_in_the_stylesheet_is_scoped_to_the_new_look():
    """So loading it can never restyle a page that did not ask for it."""
    css = re.sub(r"/\*.*?\*/", "", LOOK_CSS, flags=re.S)
    css = re.sub(r"@keyframes\s+\w+\s*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", css)
    for selectors in re.findall(r"([^{}@]+)\{[^{}]*\}", css):
        for sel in selectors.split(","):
            sel = sel.strip()
            if sel:
                assert "look-next" in sel, sel


def test_the_new_files_bust_the_cache():
    """Not on the list, an edited look.css would be served stale for good."""
    assert "look.css" in main.VERSIONED_ASSETS and "look.js" in main.VERSIONED_ASSETS


def test_browser_storage_is_only_a_convenience():
    """Every read and write is guarded: a private window must still work."""
    assert LOOK_JS.count("localStorage") == 2
    assert "try { const v = localStorage.getItem(k)" in LOOK_JS
    assert "try { localStorage.setItem(k, v); }" in LOOK_JS


def test_the_kev_banner_counts_only_what_is_confirmed(client):
    """Confirmed-vulnerable KEV CVEs are the alarm; unconfirmed ones are counted
    beside it, never added to it and never hidden. On Posture and the Queue's
    links."""
    assert "confidence=vulnerable" in LOOK_JS and "confidence=unknown" in LOOK_JS
    # The server filters to KEV rows (kev=true); the banner counts only those.
    assert "since=30d&${q}&confidence=vulnerable" in LOOK_JS and "const q = 'state=open&kev=true';" in LOOK_JS
    assert "not yet confirmed either way" in LOOK_JS
    # The count says what it counts, and the open total sits beside it
    # (otherwise "5" on the banner sits beside "193" on Posture, unexplained).
    assert "new in the last 30 days" in LOOK_JS and "open in total" in LOOK_JS
    assert "since=all&${q}&confidence=vulnerable&limit=5000" in LOOK_JS


def test_posture_keeps_the_overviews_detail():
    """The Overview was retired into Posture: what it showed that
    mattered is here, or one click away (Exposure, Collection, Queue)."""
    for kept in ("Top 15 riskiest assets", "Patch backlog by age", "Hosts with a working exploit",
                 "Act on first", "Known-exploited CVEs on our hosts"):
        assert kept in POSTURE, kept
