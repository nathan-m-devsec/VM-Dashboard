"""The restructure.

From a critique read as the head of security would read the dashboard: pages
grouped by what someone comes to do rather than by source, Posture as
everyone's landing page, the Wall and the VM Overview retired into the pages
that already held their tiles, Patch Tuesday its own page, and the queue saying
which team an action goes to. The security team is small and knows who in it
is on what, so there is no analyst to assign.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import main
from app.db import Base
from app.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_the_nav_is_grouped_by_what_someone_comes_to_do():
    groups = [g for g, _ in main.NAV]
    assert groups == ["Posture", "Act", "Intel", "Evidence & admin"]
    hrefs = {key: href for _, items in main.NAV for key, _, href in items}
    assert hrefs["posture"] == "/"
    assert hrefs["queue"] == "/queue" and hrefs["patch_tuesday"] == "/patch-tuesday"
    assert hrefs["chat"] == "/chat" and hrefs["articles"] == "/articles"
    for gone in ("wall", "analyst", "vm_overview", "vm_reports"):
        assert gone not in hrefs, gone
    # One link per page: nothing is in the rail twice.
    assert len(hrefs) == len(set(hrefs.values()))


@pytest.mark.parametrize("old,new", [
    ("/wall", "/"),
    ("/analyst", "/queue"),
    ("/analyst?since=all", "/queue?since=all"),
    ("/vm", "/"),
    ("/vm/overview", "/"),
    ("/vm/reports", "/"),
    ("/vm/reports?period=30", "/?period=30"),
    ("/vm/reports?tab=patch-tuesday", "/patch-tuesday"),
    ("/vm/reports?tab=patch-tuesday&month=2026-Nov", "/patch-tuesday?month=2026-Nov"),
])
def test_old_addresses_still_land(client, old, new):
    """Bookmarks, and links pasted into notes and tickets, keep working."""
    r = client.get(old, follow_redirects=False)
    assert r.status_code == 308, old
    assert r.headers["location"] == new, old


def test_posture_carries_what_the_wall_led_with(client):
    html = client.get("/").text
    assert '<h1 class="nx-title">Posture</h1>' in html
    assert 'id="acc-banner"' in html
    assert 'id="act"' in html and 'href="/queue"' in html
    # The board report's tabs left with Patch Tuesday.
    assert 'id="rp-tab-pt"' not in html and "patch_tuesday.js" not in html


def test_patch_tuesday_is_its_own_page(client):
    html = client.get("/patch-tuesday").text
    assert '<h1 class="nx-title">Patch Tuesday</h1>' in html
    assert 'id="rp-pt"' in html and "/static/patch_tuesday.js?v=" in html
    assert 'role="tabpanel"' not in html


def test_the_queue_page_leads_with_the_action_queue(client):
    html = client.get("/queue").text
    assert '<h1 class="nx-title">Queue</h1>' in html
    assert html.index('id="qa"') < html.index('id="gbody"')


def test_the_queue_api_answers(client):
    body = client.get("/api/queue?limit=5").json()
    assert set(body) == {"queue", "total", "p1"}
    assert len(body["queue"]) <= 5


def _session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'q.db'}")
    Base.metadata.create_all(engine)
    return Session(engine)


def test_queue_rows_say_which_team_to_raise_with(tmp_path):
    """"unassigned" read as a missing person. Each row now names the team the
    raising-to matrix sends its estate to; a named owner team still wins."""
    from app.models import Action, Cve, Finding
    from app.routes.wall import queue

    s = _session(tmp_path)
    rows = []
    for cve, plane, owner in (("CVE-2026-0001", "corporate", None), ("CVE-2026-0002", "product", "unassigned"),
                              ("CVE-2026-0003", "corporate", "Networks")):
        s.add(Cve(cve_id=cve, vendor="v", product="p"))
        f = Finding(cve_id=cve, plane=plane, confidence="vulnerable", asset_count=3, score=0.5,
                    first_seen=datetime(2026, 11, 1))
        s.add(f)
        s.flush()
        rows.append(Action(finding_id=f.id, priority="P1", title=cve, detail="3 host(s)", owner=owner,
                           state="open", opened_at=datetime(2026, 11, 10)))
    s.add_all(rows)
    s.commit()
    got = {r["title"]: r for r in queue(s, None)}
    assert got["CVE-2026-0001"]["raise_with"] == "Workplace IT" and got["CVE-2026-0001"]["owner"] is None
    assert got["CVE-2026-0002"]["raise_with"] == "Cloud Ops" and got["CVE-2026-0002"]["owner"] is None
    assert got["CVE-2026-0003"]["raise_with"] == "Networks"
    assert all("unassigned" not in (r["detail"] or "") for r in got.values())
    s.close()


def test_a_broken_matrix_never_costs_the_queue(tmp_path, monkeypatch):
    from app.core import raising
    from app.routes import wall

    def boom(_):
        raise RuntimeError("no matrix")

    monkeypatch.setattr(raising, "current", boom)
    s = _session(tmp_path)
    assert wall._raise_with(s)("corporate") is None
    s.close()


def test_the_rail_opens_by_default_on_a_wide_window():
    """A first-time reader needs page names, not icons; closing it is kept."""
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "app/templates/base.html").read_text(encoding="utf-8")
    assert "matchMedia('(min-width: 1101px)')" in html
    assert "kept !== 'closed' && wide" in html


def test_a_missing_rapid7_day_is_a_gap_not_a_scope_change():
    """A day with no Rapid7 point, read as 0 assets, would cut every trend short
    and read as a scope change. Posture skips days with no count."""
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "app/templates/vm/reports.html").read_text(encoding="utf-8")
    body = html[html.index("function likeForLike()"):]
    body = body[: body.index("\n}\n")]
    assert "if (!a) continue;" in body and "prev = a;" in body


def test_the_status_cards_carry_state_without_a_colour_strip():
    """Neutral cards: a shaped icon and a worded chip, a direction and a trend
    line, and no coloured edge strip."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    css = (root / "app/static/look.css").read_text(encoding="utf-8")
    html = (root / "app/templates/vm/reports.html").read_text(encoding="utf-8")
    import re

    rag_rules = re.findall(r"\.look-next \.rag(?:\.is-\w)? \{[^}]*\}", css)
    assert rag_rules and not any("border-left" in r for r in rag_rules)
    assert "ragIcon(r.rag)" in html and "ragSpark(" in html and "ragDelta(" in html
    assert "RAG_WORD[r.rag]" in html


def test_the_trend_cards_draw_every_series_with_dated_points():
    """Rapid7's chart card, in our colours: several series, marker
    shapes, gaps bridged rather than drawn as zero, keyboard reading, a legend
    that switches series, and no coordinate passed as a string."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    js = (root / "app/static/look.js").read_text(encoding="utf-8")
    html = (root / "app/templates/vm/reports.html").read_text(encoding="utf-8")
    assert "function nxTrendChart(el, cfg)" in js
    assert "ArrowRight" in js[js.index("function nxTrendChart"):] and "nxc-key" in js
    assert "f(+x, +y, +r)" in js and "nxc-bridge" in js
    assert "function chartSeries(P, days)" in html and "chart: C[t.key]" in html
    for name in ("'Servers'", "'Endpoints'", "'Servers out 30+ days'"):
        assert name in html, name


def test_a_default_open_rail_follows_the_window_width():
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "app/templates/base.html").read_text(encoding="utf-8")
    assert "mq.addEventListener('change'" in html and "if (k) return;" in html


def _posture_sources():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    return ((root / "app/templates/vm/reports.html").read_text(encoding="utf-8"),
            (root / "app/static/look.js").read_text(encoding="utf-8"),
            (root / "app/static/look.css").read_text(encoding="utf-8"))


def test_the_status_cards_go_where_their_rows_are():
    """Each "Where we stand" card is a link: to the page
    that owns its rows on the matching view, or to its tile further down."""
    html, _, css = _posture_sources()
    body = html[html.index("const RAG_LINK = {"):]
    body = body[: body.index("};")]
    for area, href in (("Exposure", "/vm/exposure?lens=exploit"), ("Patching", "/vm/patching?scope=all"),
                       ("Coverage", "/vm/coverage?lens=agentless"), ("'Known-exploited'", "#rep-kev"),
                       ("'End of life'", "#rep-eol")):
        assert f"{area}: ['{href}'" in body, area
    assert "a href=\"${go[0]}\"" in html and "ragJump" in html
    assert ".look-next a.rag:focus-visible" in css


def test_every_trend_tile_opens_its_rows_then_goes_on_to_their_page():
    """A trend tile opens the rows behind its line, with a button to the page,
from the same rules the figures are counted by."""
    html, js, css = _posture_sources()
    assert html.count("data-drill>View list</button>") == 6     # five trends and Estate and findings
    assert "function nxListModal(title, spec, returnTo)" in js
    for key in ("hero:", "raise:", "failed:", "cov:", "kevt:"):
        assert f"  {key} () => ({{" in html, key
    for src in ("/api/patches/past-cycle", "/api/server-patches?min_days=30", "/api/server-patches?status=failed",
                "kev=true", "/vm/patching?scope=servers&st=failed", "/vm/exposure?lens=exploit"):
        assert src in html, src
    # The chart keeps its hover and tap: clicks on it never open the list.
    assert "e.target.closest('svg, .nxc-key, button, a, input, .nx-pop, .estate-why')" in html
    assert "position:sticky" in css[css.index(".look-next .nx-list-foot {"):][:120]


def test_posture_carries_this_months_patch_tuesday_and_nothing_else_new(client):
    """Of the things not on Posture, only Patch Tuesday is added."""
    html = client.get("/").text
    assert 'id="pt-card"' in html and 'href="/patch-tuesday"' in html
    assert html.index('id="act"') < html.index('id="pt-card"') < html.index('id="summary"')
    src, _, _ = _posture_sources()
    assert "api('/api/pt-report')" in src and "progress.series" in src



def test_the_funnel_then_where_we_stand_open_posture(client):
    """Too busy above it: the known-exploited banner (its
    CVEs are in the tile lower down), the tracked events strip (in the rail)
    and the history note went. The accuracy warning and the AI summary, both
    hidden unless they have something to say, sit below it. The funnel
    is the page's one picture and opens it; nothing else goes above."""
    html = client.get("/").text
    body = html[html.index('<h1 class="nx-title">Posture</h1>'):]
    first = body.index('<section class="tile')
    assert body[first:].startswith('<section class="tile rep-funnel"')
    second = body.index('<section class="tile', first + 1)
    assert body[second:].startswith('<section class="tile rep-rag"')
    for gone in ('id="kev"', "tk-walltile", 'id="period-note"'):
        assert gone not in html, gone
    assert body.index('id="rag"') < body.index('id="acc-banner"') < body.index('id="ai-panel"') < body.index('id="act"')


def test_the_known_exploited_tile_shows_evidence_and_epss():
    """What the banner's table showed that the tile did not."""
    html, _, _ = _posture_sources()
    body = html[html.index("function renderKev(F)"):]
    body = body[: body.index("\n}\n")]
    assert "<th>Evidence</th><th class=\"num\">EPSS</th>" in body
    # The number, not the "45.6%" label.
    assert "nxSourcesText(x.src)" in body and "fmtEpss(x.epss_score)" in body
    assert "api(`/api/threats/${r.id}`)" in html and "nxDecided(d)" in html


def test_the_estate_tile_sits_under_the_exploit_trend_and_explains_the_change(client):
    html = client.get("/").text
    assert html.index('id="rep-hero"') < html.index('id="rep-estate"') < html.index('id="rep-raise"')
    src, _, _ = _posture_sources()
    assert "vmGet(`/api/estate-change?days=" in src and "DRILL.estate = estateDrill" in src
    for words in ("Went with assets Freshservice marks retired", "Went with assets no longer seen",
                  "Came with new assets", "Fixed on assets still here", "New on assets still here"):
        assert words in src, words
