"""The pop-out panels laid out as the KEV drawer.

Software's Node.js panel and the other big pop-outs, laid out like the KEV
drawer so they do not look cramped or carry a table full of white space. The
hosts table was 981px wide inside the 640px panel: its paths and "explained by" columns ran
off the edge, and a host with six long paths stood a screen tall with its name
halfway down. The three pop-out panels (Software's product, Sweeps' finding and
fix) now take the drawer's layout: figures in boxes, each part in a box of its
own, and lists as grid rows that wrap inside the panel.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOOK_JS = (ROOT / "app/static/look.js").read_text(encoding="utf-8")
LOOK_CSS = (ROOT / "app/static/look.css").read_text(encoding="utf-8")
VM_JS = (ROOT / "app/static/vm.js").read_text(encoding="utf-8")
SOFTWARE = (ROOT / "app/templates/vm/software.html").read_text(encoding="utf-8")
SWEEPS = (ROOT / "app/templates/vm/sweeps.html").read_text(encoding="utf-8")


def _function(src: str, name: str) -> str:
    start = src.index(f"function {name}(")
    end = src.find("\nfunction ", start + 1)
    return src[start:end if end > 0 else None]


def test_the_panel_header_shows_the_rows_numbers_as_the_drawers_figures():
    assert '<dl class="nx-cvstats nx-panelstats">' in LOOK_JS
    # Only the title row stays put; the figures scroll with the rest.
    assert "fig.className = 'nx-panelfig'" in LOOK_JS and "panel.prepend(el, fig)" in LOOK_JS
    assert ".look-next .nx-panelhead { position:sticky;" in LOOK_CSS
    assert ".look-next .nx-panelfig {" in LOOK_CSS and "sticky" not in LOOK_CSS.split(".look-next .nx-panelfig {")[1].split("}")[0]
    # A word stays whole: "unreviewed" broke as "unreview / ed".
    rule = LOOK_CSS.split(".look-next .nx-panelstats dd.txt {")[1].split("}")[0]
    assert "white-space:nowrap" in rule


def test_each_part_of_a_panel_is_a_box_with_a_sentence_case_title():
    assert ".look-next .vpanel .dsec h4" in LOOK_CSS
    software = _function(SOFTWARE, "detailRow")
    assert [t for t in re.findall(r'<section class="dsec"><h4>([^<]+)', software)] == [
        "Versions in use ", "Your verdict", "Affected assets "]
    finding = _function(SWEEPS, "panelRow")
    assert '<section class="dsec"><h4>Known fix</h4>' in finding
    assert '<section class="dsec"><h4>Affected assets <span>' in finding
    assert '<section class="dsec"><h4>How to apply</h4>' in _function(SWEEPS, "howToApply")
    assert '<section class="dsec">' in _function(SWEEPS, "groupPanel")


def test_softwares_host_list_fits_the_panel():
    assert "<th>Paths recorded on this host</th>" not in SOFTWARE
    assert '<div class="nx-alist" role="table"' in SOFTWARE
    assert '<div role="cell" class="nx-apaths">' in SOFTWARE
    # The paths run the panel's width under their host, not a column of their own.
    assert re.search(r"\.look-next \.nx-apaths \{[^}]*grid-column:1 / -1", LOOK_CSS)
    assert re.search(r"\.look-next \.nx-arow \{[^}]*grid-template-columns:minmax\(0,1fr\)", LOOK_CSS)


def test_sweeps_lists_are_rows_not_tables_and_say_no_path_once():
    finding = _function(SWEEPS, "panelRow")
    assert '<table class="va">' not in finding
    assert finding.count('<div class="nx-alist" role="table"') == 2
    # "not a file on disk" on every one of 491 rows said nothing the count did not.
    assert "(withPath ? '<span class=\"nx-hsub\">Not a file on disk</span>' : '')" in finding


def test_a_panels_filter_and_export_share_a_line_under_its_tabs():
    for fn in (_function(SWEEPS, "panelRow"), _function(SWEEPS, "groupPanel")):
        bar = fn[fn.index('<div class="vpanel-bar">'):]
        bar = bar[:bar.index("</div>")]
        assert "data-pq" not in bar and "data-gq" not in bar and "csv" not in bar.lower()
        assert "nx-ptools" in fn


def test_host_names_are_drawn_as_the_drawer_draws_them():
    assert "const vmHostName = (n) => (typeof nxHostName === 'function' ? nxHostName(n) : esc(n));" in VM_JS
    assert "vmHostName(a.host)" in SOFTWARE and "vmHostName(d.host" in SWEEPS


def test_the_panels_controls_keep_what_the_page_listens_to():
    software = _function(SOFTWARE, "detailRow")
    for hook in ('data-set="${esc(id)}"', 'class="swreason" data-for="${esc(id)}"', 'data-assets="${esc(id)}"',
                 'class="swassets" data-assets-for="${esc(id)}"'):
        assert hook in software
    finding = _function(SWEEPS, "panelRow")
    for hook in ("data-pm=\"assets\"", "data-pm=\"paths\"", "data-pq=", "data-pcsv=", '<div class="vasset-scroll">'):
        assert hook in finding
    group = _function(SWEEPS, "groupPanel")
    for hook in ("data-gtab=", "data-gq=", "data-gcsv=", "<div data-glist>"):
        assert hook in group
