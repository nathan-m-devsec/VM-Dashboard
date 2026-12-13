"""Coverage: the eleven figures in three bands (tiles alone read as cramped),
and a device table with one mark (a tick or cross) per tool, grouped by the
job each tool does."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app/templates/vm/coverage.html").read_text(encoding="utf-8")
CSS = (ROOT / "app/static/look.css").read_text(encoding="utf-8")

FIGURES = ("k-total", "k-agent", "k-stale", "k-retired", "k-gap", "k-noagent", "k-unseen",
           "k-nocs", "k-csold", "k-csonly", "k-csfound")


def test_the_figures_sit_in_three_bands_by_job():
    assert "kpis-many" not in PAGE
    assert PAGE.count('<section class="cov-group"') == 3
    for head in ("Scanning<span>Rapid7 · Freshservice</span>",
                 "Patching<span>NinjaOne · ManageEngine</span>",
                 "Protection<span>CrowdStrike</span>"):
        assert head in PAGE, head
    # Every figure the script fills is still there, once.
    for fid in FIGURES:
        assert PAGE.count(f'id="{fid}"') == 1, fid


def test_a_figure_with_a_filter_applies_it():
    lenses = re.findall(r'class="cov-fig" data-lens="(\w+)"', PAGE)
    assert set(lenses) == {"agentless", "stale", "retired", "gap", "noagent", "medown", "meonly",
                           "nosensor", "csold", "csonly", "found"}
    cases = PAGE[PAGE.index("function hasProblem(a, lens)"):]
    for lens in lenses:
        assert f"case '{lens}'" in cases, lens
    # Pressed state kept in step with the lens bar, and a second click clears it.
    assert "setLens(filters.lens === b.dataset.lens ? 'all' : b.dataset.lens)" in PAGE


def test_one_grouped_dropdown_worded_like_the_figures():
    # Eleven buttons under other names than the figures read as a second set.
    assert 'data-f="lens"' not in PAGE
    start = PAGE.index('<select class="vmsel" id="lens">')
    sel = PAGE[start:PAGE.index("</select>", start)]
    assert '<label class="flabel" for="lens">Problem</label>' in PAGE
    for group in ("Scanning", "Patching", "Protection", "Not in Rapid7"):
        assert f'<optgroup label="{group}">' in sel, group
    options = dict(re.findall(r'<option value="(\w+)">([^<]+)</option>', sel))
    # Every figure's filter is in it, under the figure's own name.
    for lens, label in re.findall(r'data-lens="(\w+)" aria-pressed="false"><span class="kfig pending" id="k-\w+">—</span><span class="klab">([^<]+)<', PAGE):
        assert lens in options, lens
        if lens != "agentless":   # that figure counts the agents; its filter shows the rest
            assert options[lens] == label, (lens, options[lens], label)
    cases = PAGE[PAGE.index("function hasProblem(a, lens)"):]
    # "all", "any" and "none" are not one problem each: matches() answers them.
    for lens in options:
        assert lens in ("all", "any", "none") or f"case '{lens}'" in cases, lens
    for lens in ("any", "none"):
        assert f"if (filters.lens === '{lens}')" in PAGE, lens
    # Active filters show as chips, each with its own x, and "Clear all".
    assert '<div class="cov-chips" id="chips" hidden></div>' in PAGE
    assert 'data-clear="${esc(f.key)}"' in PAGE and 'data-clear="all">Clear all</button>' in PAGE


def test_the_table_groups_its_columns_and_spans_them_all():
    group_row = PAGE[PAGE.index('<tr class="cov-grprow">'):PAGE.index("</tr>", PAGE.index('<tr class="cov-grprow">'))]
    spans = [int(n) for n in re.findall(r'colspan="(\d+)"', group_row)] + [1] * group_row.count('<th class="cov-grp cov-gs">')
    colgroup = PAGE[PAGE.index("<colgroup>"):PAGE.index("</colgroup>")]
    assert sum(spans) == colgroup.count("<col") - 1 == 10
    for g in ("Device", "Scanning", "Patching", "Protection"):
        assert f">{g}</th>" in group_row, g


def test_every_mark_kind_is_drawn_and_styled():
    svg = PAGE[PAGE.index("const MARK_SVG"):PAGE.index("const MARK_WORD")]
    kinds = re.findall(r"^\s+(\w+): '<", svg, re.M)
    assert set(kinds) == {"ok", "part", "warn", "bad", "off", "na", "wait"}
    for k in kinds:
        assert f".look-next .cov-{k} " in CSS or f".look-next .cov-{k}{{" in CSS, k
    # Every state the maps name is a kind that exists.
    used = set(re.findall(r"^\s+\w+: \['(\w*)', ['`]", PAGE, re.M))
    assert {"ok", "bad", "wait"} <= used
    assert used <= set(kinds), used - set(kinds)
    # A mark says itself in words: to a screen reader and on hover.
    assert 'role="img" aria-label="${esc(label)}"' in PAGE
    assert "title=\"${esc(why ? `${label}: ${why}` : label)}\"" in PAGE


def test_missing_and_not_known_never_look_the_same():
    # The board's rule: "not pulled" or "still loading" must not read as missing.
    for line in ("nopull: ['wait',", "off: ['wait', 'Not connected'", "unknown: ['wait', '…', 'CrowdStrike",
                 "none: ['bad', 'No sensor'", "noagent: ['bad', 'No agent'", "gap: ['bad', 'Not in Ninja'"):
        assert line in PAGE, line
    assert "$('#legend').insertAdjacentHTML" in PAGE


def test_the_rows_are_one_line_each():
    rows = PAGE[PAGE.index("tbody.innerHTML = rows.map"):]
    rows = rows[:rows.index(".join('')")]
    assert '<div class="vsub">' not in rows and "vflag" not in rows
    assert "shortOs(a.os)" in rows and 'title="${esc(`${a.os || \'\'} · ${KIND_WORD[kindOf(a)]}`)}"' in rows


def test_every_cov_class_the_page_uses_is_defined():
    used = set(re.findall(r"\bcov-[a-z]+\b", PAGE))
    missing = sorted(c for c in used if not re.search(rf"\.{c}\b", CSS))
    assert not missing, missing
