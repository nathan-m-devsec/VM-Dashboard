"""Visual bugs found combing every page and control, pinned.

Each was quiet: nothing errored, the page just looked wrong. The kinds of
mistake are general, so most of these check the whole stylesheet or every
template rather than the one place it happened.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"
TEMPLATES = ROOT / "app" / "templates"
CSS = "\n".join((STATIC / f).read_text(encoding="utf-8") for f in ("style.css", "vm.css", "look.css",
                                                                   "visuals.css", "accents.css",
                                                                   "insights.css", "toolkit.css"))
JS_AND_HTML = [p for p in STATIC.glob("*.js")] + list(TEMPLATES.rglob("*.html"))

# Set at runtime by JS or inline style= (each with a fallback where it is read).
RUNTIME_VARS = {"clip-height", "main", "vt-height"}


def test_every_css_variable_used_is_defined():
    """--bg and --ink-1 were used and never defined: the Freshness "Run" button's
    hover text and a host column silently fell back to an inherited colour, and
    .vsel's optgroup font named a --f-sans that never existed."""
    defined = set(re.findall(r"--([a-z0-9-]+)\s*:", CSS))
    used = set()
    for text in [CSS] + [p.read_text(encoding="utf-8") for p in JS_AND_HTML]:
        # var(--x) without a fallback; var(--x, y) is allowed to be undefined.
        used |= set(re.findall(r"var\(--([a-z0-9-]+)\)", text))
    missing = sorted(used - defined - RUNTIME_VARS)
    assert not missing, missing


def test_every_button_class_has_a_rule():
    """.linkbtn ("Show them" on Intel) had no rule at all, so it rendered as the
    browser's own grey button -- visibly, once color-scheme went dark."""
    classes = set()
    for p in JS_AND_HTML:
        for attr in re.findall(r"<button\b[^>]*\bclass=\"([^\"$]+)\"", p.read_text(encoding="utf-8")):
            classes |= set(attr.split())
    missing = sorted(c for c in classes if not re.search(rf"\.{re.escape(c)}\b", CSS))
    assert not missing, missing


def test_controls_use_the_page_font():
    """The expand carets, the mute crosses and the link button fell back to the
    browser's Arial: form controls do not inherit the page font by default."""
    assert re.search(r"button,\s*input,\s*select,\s*textarea\s*\{\s*font-family:\s*inherit", CSS)


def test_the_overview_tile_links_keep_the_tile_layout():
    """`a.kpi { display:block }` outranked `.kpi { display:flex }` and
    un-stacked every Overview tile when they became links."""
    rule = re.search(r"a\.kpi\s*\{([^}]*)\}", CSS).group(1)
    assert "display" not in rule
    assert re.search(r"\.kpi\s*\{[^}]*display:flex", CSS)


def test_every_vm_dropdown_draws_the_same_chevron():
    """Sweeps' Cycle and the Exposure / Workplace IT / Reports dropdowns used the
    browser's arrow while Software's view picker drew the board's own."""
    for cls in ("vmsel", "vsel"):
        rule = re.search(rf"\.{cls}\s*\{{([^}}]*)\}}", CSS).group(1)
        assert "appearance:none" in rule and "linear-gradient" in rule, cls


def test_the_page_freshness_banner_uses_the_servers_window():
    """Exposure said "older than 6h -- refresh before relying on it" while
    Freshness called the same data current: the banner kept the old 6 after the
    server moved to 26 for the daily schedule."""
    import sys

    sys.path.insert(0, str(ROOT / "vm"))
    import server

    js = (STATIC / "vm.js").read_text(encoding="utf-8")
    assert int(re.search(r"const VM_STALE_HOURS = (\d+);", js).group(1)) == server.CACHE_TTL_HOURS
    assert "staleHours = 6" not in js


def test_long_text_is_not_set_in_a_no_wrap_label_class():
    """The Dependencies empty state used .vmono (single-line, nowrap) for two
    sentences and pushed the whole page 95px wider than the window."""
    for p in TEMPLATES.rglob("*.html"):
        for m in re.finditer(r'class="vmono">([^<]{120,})<', p.read_text(encoding="utf-8")):
            text = m.group(1)
            if "${" in text or "{{" in text:      # a template expression, not prose
                continue
            raise AssertionError(f"{p.name}: {text[:60]}...")


# ------------------------------------------------- Freshness query indexes

def test_freshness_queries_have_their_indexes():
    """Freshness read every row of four tables to find one date each; with
    these it is index-only (in-process 240ms -> 64ms, HTTP ~210 -> ~118).
    The asset one matters most: max(last_scanned_at) GROUP BY hostname was
    260-300ms of lookups until the index covered both columns."""
    from app.models import Asset, Cve, EpssScore, Finding

    def cols(model):
        return {tuple(c.name for c in ix.columns) for ix in model.__table__.indexes}

    assert ("published_at",) in cols(Cve)
    assert ("as_of_date",) in cols(EpssScore)
    assert ("last_seen",) in cols(Finding)
    assert ("last_scanned_at",) in cols(Asset)


def test_no_asset_index_competes_with_hostname_for_the_wall():
    """(hostname, last_scanned_at) was added for Freshness and SQLite chose it for
    the Wall's DISTINCT-hostname queries too: 33 -> 221ms. Any multi-column asset
    index LED by hostname would do the same. It is retired on start-up."""
    from app.db import RETIRED_INDEXES
    from app.models import Asset

    led_by_host = [ix.name for ix in Asset.__table__.indexes
                   if len(ix.columns) > 1 and list(ix.columns)[0].name == "hostname"]
    assert not led_by_host
    assert "ix_asset_host_scanned" in RETIRED_INDEXES


def test_freshness_remembers_host_scans_until_the_inventory_changes(monkeypatch):
    from app.routes import freshness

    calls = {"n": 0}

    class Q:
        def scalars(self):
            calls["n"] += 1
            return iter([3, 1, 2])

    class S:
        def execute(self, *a, **k):
            return Q()

    sig = {"v": (10, 10, "t1")}
    monkeypatch.setattr("app.routes.software._inventory_signature", lambda s: sig["v"])
    freshness._SCANS_MEMO.clear()
    assert freshness._host_scans(S()) == [1, 2, 3]
    assert freshness._host_scans(S()) == [1, 2, 3] and calls["n"] == 1     # remembered
    sig["v"] = (11, 11, "t2")                                               # new inventory
    freshness._host_scans(S())
    assert calls["n"] == 2
    freshness._SCANS_MEMO.clear()
