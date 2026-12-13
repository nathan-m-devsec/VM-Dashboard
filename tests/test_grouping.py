"""Product grouping, search and muting on the analyst view.

The load-bearing property is that a group's count and the rows that open
underneath it come from the same filter. If those two ever disagree, the
summary is lying about the thing it summarises.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routes.threats import CONFIDENCE_SEVERITY
from app.models import Confidence


@pytest.fixture(scope="module")
def client(live_data):
    # Reads the real board: skipped where there is none (tests/conftest.py).
    # The browser sends X-Requested-With on every mutating request (wall.js
    # adds it centrally), and app/main.py rejects writes without it. A test
    # client that omitted it would be testing a caller nothing resembles.
    with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
        yield c


# ------------------------------------------------------------ severity order


def test_every_confidence_state_has_a_severity():
    """A state missing here would silently roll up as the mildest one."""
    assert set(CONFIDENCE_SEVERITY) == {c.value for c in Confidence}


def test_vulnerable_outranks_every_other_state():
    worst = CONFIDENCE_SEVERITY[Confidence.VULNERABLE.value]
    assert all(
        worst > v for k, v in CONFIDENCE_SEVERITY.items()
        if k != Confidence.VULNERABLE.value
    )


def test_confirmed_absent_is_the_mildest():
    mildest = CONFIDENCE_SEVERITY[Confidence.CONFIRMED_ABSENT.value]
    assert all(
        mildest < v for k, v in CONFIDENCE_SEVERITY.items()
        if k != Confidence.CONFIRMED_ABSENT.value
    )


# ------------------------------------------------------------------- groups


def test_groups_endpoint_answers(client):
    d = client.get("/api/threat-groups?since=30d").json()
    assert d["group_count"] == len(d["groups"])
    assert d["matched"] > 0


def test_group_counts_sum_to_the_matched_total(client):
    """No finding may be dropped or double-counted by grouping."""
    d = client.get("/api/threat-groups?since=30d").json()
    assert sum(g["count"] for g in d["groups"]) == d["matched"]


def test_grouped_matched_equals_flat_matched(client):
    """Both views must agree on how many findings the filters select."""
    g = client.get("/api/threat-groups?since=30d").json()
    f = client.get("/api/threats?since=30d&limit=1").json()
    assert g["matched"] == f["matched"]


def test_a_groups_count_matches_the_rows_it_opens(client):
    """The number on the header is the number of rows you get when you expand."""
    d = client.get("/api/threat-groups?since=30d").json()
    biggest = max(d["groups"], key=lambda g: g["count"])
    rows = client.get(
        "/api/threats",
        params={"since": "30d", "product": biggest["product"], "limit": 5000},
    ).json()
    assert rows["matched"] == biggest["count"]
    assert rows["shown"] == biggest["count"]


def test_groups_surface_products_the_flat_cap_hides(client):
    """The reason this view exists: the capped table hides whole products."""
    flat = client.get("/api/threats?since=30d&limit=200").json()
    groups = client.get("/api/threat-groups?since=30d").json()
    visible_flat = {r["product"] for r in flat["rows"]}
    assert groups["group_count"] > len(visible_flat) * 2


def test_group_summary_is_the_worst_not_the_average(client):
    """A group's EPSS must be its highest, never a mean that buries the peak."""
    d = client.get("/api/threat-groups?since=30d").json()
    target = next(g for g in d["groups"] if g["count"] > 20 and g["max_epss"])
    rows = client.get(
        "/api/threats",
        params={"since": "30d", "product": target["product"], "limit": 5000},
    ).json()["rows"]
    scores = [r["epss_score"] for r in rows if r["epss_score"] is not None]
    assert scores, "no EPSS in the group to compare against"
    assert target["max_epss"] == pytest.approx(max(scores), abs=0.002)
    if len(scores) > 1 and max(scores) != min(scores):
        assert target["max_epss"] > sum(scores) / len(scores)


def test_group_kev_flag_is_any_not_all(client):
    d = client.get("/api/threat-groups?since=all").json()
    flagged = next(g for g in d["groups"] if g["kev"] and g["count"] > 5)
    rows = client.get(
        "/api/threats",
        params={"since": "all", "product": flagged["product"], "limit": 5000},
    ).json()["rows"]
    assert any(r["kev"] for r in rows)
    assert not all(r["kev"] for r in rows), "pick a group that is not wholly KEV"


def test_groups_are_ordered_by_their_worst_finding(client):
    d = client.get("/api/threat-groups?since=30d").json()
    scores = [g["score"] for g in d["groups"]]
    assert scores == sorted(scores, reverse=True)


# ------------------------------------------------------------------- search


def _a_product_in_the_window(client, since="30d"):
    """A distinctive word from a product the window actually contains.

    Every search test here needs SOME term that matches real rows. Naming one
    ("tomcat", "chrome") ties the suite to what vendors shipped this month --
    tomcat went red the day its last advisory aged past 30 days, and a chrome
    test with no Chrome in the window quietly compares 0 to 0 and proves
    nothing. Ask the data instead, and skip honestly when there is none.
    """
    groups = client.get(f"/api/threat-groups?since={since}").json()["groups"]
    if not groups:
        pytest.skip(f"no findings published in the last {since} to search")
    product = groups[0]["product"]
    return max(product.split(), key=len).lower(), product


def test_search_narrows_to_the_named_product(client):
    """The product comes from the window's own data, not from a name written
    here. Hardcoding one couples the test to what vendors shipped this month:
    q=tomcat passed for months and then went red the day the last Tomcat
    advisory aged past 30 days, with nothing in the code having changed."""
    needle, product = _a_product_in_the_window(client)

    d = client.get(f"/api/threat-groups?since=30d&q={needle}").json()
    assert d["group_count"] >= 1, f"searching {needle!r} found none of {product!r}"
    assert all(needle in g["product"].lower() for g in d["groups"])


def test_search_is_case_insensitive(client):
    needle, _ = _a_product_in_the_window(client)
    lower = client.get(f"/api/threat-groups?since=30d&q={needle}").json()
    upper = client.get(f"/api/threat-groups?since=30d&q={needle.upper()}").json()
    assert lower["matched"] == upper["matched"] > 0


def test_search_matches_a_cve_id(client):
    row = client.get("/api/threats?since=all&limit=1").json()["rows"][0]
    d = client.get("/api/threats", params={"since": "all", "q": row["cve_id"]}).json()
    assert d["matched"] >= 1
    assert any(r["cve_id"] == row["cve_id"] for r in d["rows"])


def test_search_for_nothing_returns_nothing_rather_than_everything(client):
    d = client.get("/api/threat-groups?since=all&q=zzzznotaproduct").json()
    assert d["matched"] == 0 and d["group_count"] == 0


def test_search_agrees_across_both_views(client):
    """The `> 0` matters: with a term the window does not contain this compares
    0 to 0 and passes while checking nothing."""
    needle, _ = _a_product_in_the_window(client)
    g = client.get(f"/api/threat-groups?since=30d&q={needle}").json()
    f = client.get(f"/api/threats?since=30d&q={needle}&limit=1").json()
    assert g["matched"] == f["matched"] > 0


# -------------------------------------------------------------------- muting


def test_exclude_removes_that_product(client):
    base = client.get("/api/threats?since=30d&limit=1").json()
    muted = client.get(
        "/api/threats", params={"since": "30d", "limit": 1, "exclude": "Google Chrome"}
    ).json()
    assert muted["matched"] < base["matched"]


def test_excluded_count_accounts_for_every_hidden_finding(client):
    """The strip's "N hidden" must equal what muting actually removed."""
    base = client.get("/api/threats?since=30d&limit=1").json()
    muted = client.get(
        "/api/threats", params={"since": "30d", "limit": 1, "exclude": "Google Chrome"}
    ).json()
    assert base["matched"] - muted["matched"] == muted["excluded"]


def test_excluded_count_matches_the_groups_own_count(client):
    groups = client.get("/api/threat-groups?since=30d").json()
    chrome = next(g for g in groups["groups"] if g["product"] == "Google Chrome")
    muted = client.get(
        "/api/threats", params={"since": "30d", "limit": 1, "exclude": "Google Chrome"}
    ).json()
    assert muted["excluded"] == chrome["count"]


def test_muting_several_products_is_additive(client):
    base = client.get("/api/threats?since=all&limit=1").json()
    two = client.get(
        "/api/threats",
        params={"since": "all", "limit": 1, "exclude": ["Google Chrome", "Linux Kernel"]},
    ).json()
    assert base["matched"] - two["matched"] == two["excluded"] > 0


def test_no_mute_reports_nothing_hidden(client):
    d = client.get("/api/threats?since=30d&limit=1").json()
    assert d["excluded"] == 0


# --------------------------------------------------------------- truncation


def test_flat_view_admits_when_it_truncates(client):
    """The bug that motivated grouping: a cap with nothing saying so."""
    d = client.get("/api/threats?since=30d&limit=200").json()
    assert d["truncated"] is True
    assert d["matched"] > d["shown"]


MAX_LIMIT = 5000   # /api/threats declares Query(200, le=5000)


def test_untruncated_result_is_not_flagged(client):
    """The flag must be false when nothing was actually cut.

    Written against a window that FITS, found rather than assumed. It used to
    ask for `since=30d&limit=5000`, which stopped being an untruncated request
    the day the 30-day window grew past five thousand findings - after which
    the test reported a truncation bug that was really just a bigger estate.
    Note the ceiling is the API's own: a range holding more than MAX_LIMIT
    findings cannot be asked for in full, by design, and the flat view says so
    rather than pretending otherwise.
    """
    for window in ("today", "7d", "30d", "90d"):
        matched = client.get(f"/api/threats?since={window}&limit=1").json()["matched"]
        if 0 < matched < MAX_LIMIT:
            break
    else:
        pytest.skip("no window holds a non-empty result under the API's own cap")

    d = client.get(f"/api/threats?since={window}&limit={MAX_LIMIT}").json()
    assert d["truncated"] is False
    assert d["matched"] == d["shown"] == matched


# ------------------------------------------------------- filters still apply


def test_grouping_respects_the_plane_filter(client):
    d = client.get("/api/threat-groups?since=all&plane=product").json()
    assert d["matched"] > 0
    assert all(g["planes"] == ["product"] for g in d["groups"])


def test_grouping_respects_the_time_filter(client):
    today = client.get("/api/threat-groups?since=today").json()
    year = client.get("/api/threat-groups?since=1y").json()
    assert today["matched"] <= year["matched"]


def test_grouping_respects_the_confidence_filter(client):
    d = client.get("/api/threat-groups?since=all&confidence=vulnerable").json()
    assert all(g["confidence_short"] == "Vulnerable" for g in d["groups"])


def test_unattributed_advisories_are_labelled_not_lost(client):
    """CISA items with no vendor keep a heading instead of a blank one."""
    d = client.get("/api/threat-groups?since=all").json()
    bare = [g for g in d["groups"] if g["unattributed"]]
    assert bare, "expected some advisories with no product attribution"
    assert all(g["product"] and g["product"].startswith("CVE-") for g in bare)


# ------------------------------------------ the label on screen


def _labelled_group(client, suffix):
    groups = client.get("/api/threat-groups?since=all").json()["groups"]
    found = [g for g in groups if g["product"].endswith(suffix)]
    if not found:
        pytest.skip(f"no group labelled {suffix!r} on this board")
    return max(found, key=lambda g: g["count"])


@pytest.mark.parametrize("suffix", ["(per KEV)", "(per Rapid7)"])
def test_a_group_labelled_by_another_source_is_found_by_its_label(client, suffix):
    """Searching "brotli" found nothing while the board showed "Google Brotli
    (per KEV)": the search matched NVD's "Node.js", a name nowhere on screen."""
    group = _labelled_group(client, suffix)
    word = group["product"][: -len(suffix)].split()[-1].lower()
    d = client.get("/api/threat-groups", params={"since": "all", "q": word}).json()
    assert group["product"] in {g["product"] for g in d["groups"]}


@pytest.mark.parametrize("suffix", ["(per KEV)", "(per Rapid7)"])
def test_a_group_labelled_by_another_source_opens_its_rows(client, suffix):
    group = _labelled_group(client, suffix)
    rows = client.get("/api/threats", params={"since": "all", "product": group["product"],
                                              "limit": 5000}).json()
    assert rows["matched"] == group["count"]


def test_a_search_matching_every_finding_answers(client):
    """"cve" is in every CVE id: one SQL variable per id was past SQLite's limit."""
    r = client.get("/api/threats", params={"since": "all", "q": "cve", "limit": 5})
    assert r.status_code == 200
    assert r.json()["matched"] == r.json()["total"]


def test_flat_rows_read_by_their_flaw(client):
    """Only the KEV-labelled rows had a title; the rest showed their CVE id on
    both lines. A row whose CVE has a description is titled by it."""
    rows = client.get("/api/threats", params={"since": "30d", "limit": 200}).json()["rows"]
    if not rows:
        pytest.skip("no rows in the window")
    titled = sum(r["name"] != r["cve_id"] for r in rows)
    assert titled > len(rows) // 2


def test_the_flat_table_shows_each_rows_product():
    """Array.map passes the index as rowHtml's second argument, which is the
    "inside a group" flag: every row but the first lost its product line."""
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "app" / "templates" / "analyst.html").read_text(encoding="utf-8")
    assert ".map(rowHtml)" not in page


def test_search_looks_across_every_date(client):
    """Searching on the 7-day view found nothing for Brotli, published before
    it, while its group sat on "All time". A search now ignores
    the range, so the same term finds the same findings whatever is pressed."""
    row = client.get("/api/threats?since=all&limit=1").json()["rows"][0]
    for since in ("today", "7d", "all"):
        d = client.get("/api/threats", params={"since": since, "q": row["cve_id"]}).json()
        assert d["since"] == "all" and any(r["cve_id"] == row["cve_id"] for r in d["rows"])


def test_a_capped_group_says_so_above_its_rows():
    from pathlib import Path
    page = (Path(__file__).parent.parent / "app" / "templates" / "analyst.html").read_text(encoding="utf-8")
    body = page[page.index("async function toggleGroup"):page.index("/* ------------------------------------------------------------- flat view")]
    assert body.index("d.truncated") < body.index("d.rows.map(subRowHtml)")
