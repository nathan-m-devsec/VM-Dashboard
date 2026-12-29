"""Coverage filters, columns and exports.

Not one question at a time, and not a CSV of internal codes: four filters that combine, figures that count what the filters leave,
columns that resize without pushing one off the page, who last logged in, and
two exports in plain words (a remediation list and the full detail)."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app/templates/vm/coverage.html").read_text(encoding="utf-8")
CSS = (ROOT / "app/static/look.css").read_text(encoding="utf-8")
CS_SRC = (ROOT / "vm/crowdstrike.py").read_text(encoding="utf-8")


def test_the_filters_combine_and_live_in_the_url():
    assert "viewState('coverage', { lens: 'all', combo: '', q: '', kind: 'all', owner: '', sort: 'host_name', dir: 'asc' })" in PAGE
    for sel in ('<select class="vmsel" id="kind">', '<select class="vmsel" id="owner">', '<select class="vmsel" id="lens">'):
        assert sel in PAGE, sel
    for label in ('for="kind">Type<', 'for="owner">Owner<', 'for="lens">Problem<'):
        assert label in PAGE, label
    # Matching is the scope (search, type, owner) and then the problem.
    body = PAGE[PAGE.index("function matches(a)"):]
    assert body.index("if (!inScope(a)) return false;") < body.index("return hasProblem(a, filters.lens);")
    # Search reaches the IP and the last user, not only the host name.
    scope = PAGE[PAGE.index("function inScope(a)"):PAGE.index("function matches(a)")]
    assert "a.ip" in scope and "u.user" in scope


def test_the_figures_count_what_the_filters_leave_by_the_same_rule():
    k = PAGE[PAGE.index("function kpis()"):PAGE.index("/* ------------------------------------------------------------- export")]
    assert "annotate(rowsAll()).filter(inScope)" in k
    assert "const count = (lens) => scoped.filter((a) => hasProblem(a, lens)).length;" in k
    # Every figure that filters is counted with its own filter's test.
    for lens in re.findall(r'class="cov-fig" data-lens="(\w+)"', PAGE):
        assert lens == "agentless" or f"count('{lens}')" in k, lens
    # The estate-wide change arrow is hidden while the figures are narrowed.
    assert "covNarrowed ? null : h.rapid7 && h.rapid7.assets" in PAGE


def test_owners_come_from_the_data_and_none_recorded_is_its_own_choice():
    f = PAGE[PAGE.index("function fillOwners()"):PAGE.index("function kpis()")]
    assert "No owner recorded" in f and "NO_OWNER" in f
    assert "filters.owner === NO_OWNER ? !!a.owner : a.owner !== filters.owner" in PAGE


def test_columns_resize_inside_the_page_never_past_its_edge():
    r = PAGE[PAGE.index("function wireResize()"):PAGE.index("let info = null;")]
    # The room comes from the next column, as shares of the table: no width is
    # ever set on the table itself, so nothing can be pushed off the edge.
    assert "w[i + 1] -= d;" in r and "table.style.width" not in r
    assert "heads.slice(0, -1).forEach" in r         # the last edge is the table's
    assert "Math.max(COL_MIN - w[i], Math.min(delta, w[i + 1] - COL_MIN))" in r
    # Mouse, keyboard and a way back.
    for needle in ("pointerdown", "ArrowLeft", "ArrowRight", "dblclick", "role', 'separator'", "localStorage"):
        assert needle in r, needle
    assert "wireResize();" in PAGE
    assert ".look-next .cov-rsz {" in CSS and "cursor:col-resize" in CSS


def test_last_user_is_a_bare_name_from_ninjaone_then_crowdstrike():
    assert r"const bareUser = (u) => String(u || '').replace(/^.*\\/, '').trim();" in PAGE
    f = PAGE[PAGE.index("function lastUser(a)"):PAGE.index("function lastUserWhy(a)")]
    assert f.index("njUser.get") < f.index("csOf(a)")
    assert "bareUser(n.user)" in f and "bareUser(c.last_login_user)" in f
    # Not known is said, not left blank.
    assert "Not known yet: CrowdStrike has not been refreshed" in PAGE
    assert '<td class="cov-user" title="${esc(lastUserWhy(a))}">' in PAGE


def test_crowdstrike_keeps_the_login_fields_and_still_no_ips():
    fields = re.search(r"HOST_FIELDS = \(([^)]*)\)", CS_SRC).group(1)
    assert '"last_login_user"' in fields and '"last_login_timestamp"' in fields
    for leak in ("local_ip", "external_ip", "mac_address"):
        assert leak not in fields, leak


def test_two_exports_in_plain_words():
    rem = PAGE[PAGE.index("const REM_COLS = ["):PAGE.index("function remRows")]
    assert re.findall(r"^\s+\['([^']+)'", rem, re.M) == [
        "Host", "IP address", "Last logged-in user", "Rapid7", "CrowdStrike", "NinjaOne", "ManageEngine"]
    for kind in ("rem-xlsx", "rem-csv", "full-xlsx", "full-csv"):
        assert f'data-export="{kind}"' in PAGE, kind
    # Words, not the internal state codes the old CSV carried.
    for words in ("CS_WORD[csState(a)]", "NJ_WORD[njState(a)]", "ME_WORD[meState(a)]"):
        assert words in PAGE[PAGE.index("function remRows"):PAGE.index("const EXPORTS")], words
    for code in ("'notin'", "'rfm'", "'noos'"):
        assert f"[{code}]" not in PAGE
    # The file says what it is: which export, the filters and the day.
    assert "`coverage-uk-${word}${slug ? `-${slug}` : ''}-${new Date().toISOString().slice(0, 10)}`" in PAGE
    # The Excel file explains itself: filters, how old each source is, columns.
    x = PAGE[PAGE.index("function exportXLSX(kind)"):PAGE.index("async function load()")]
    assert "name: 'About'" in x and "sourceDates()" in x and "x.cols.map((c) => [c[0], c[2]])" in x


def test_the_menus_close_and_an_empty_export_does_not_open():
    assert "$$('.cov-menu[open]').forEach((d) => { if (!d.contains(e.target)) d.open = false; });" in PAGE
    assert "if ($('#exportmenu').dataset.empty)" in PAGE
    assert ".look-next .cov-menu > summary.btn { display:inline-flex; align-items:center;" in CSS


def test_crowdstrike_says_it_sees_workplace_its_cid_only():
    # Two UK CIDs, Workplace IT and Cloud Ops; only Workplace IT's is connected.
    # A Cloud Ops server's "No sensor" must not read as "unprotected".
    assert "It sees Workplace IT's CID only." in PAGE
    assert "const CS_CLOUDOPS = " in PAGE
    view = PAGE[PAGE.index("function csView(a)"):PAGE.index("function csView(a)") + 900]
    assert "kindOf(a) === 'server' ? CS_CLOUDOPS" in view
    assert PAGE.count("Workplace IT\\'s CrowdStrike only: Cloud Ops machines") == 2   # both exports
