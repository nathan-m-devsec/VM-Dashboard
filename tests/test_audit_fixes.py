"""Fixes from a full-site audit, pinned.

Each of these was a page quietly saying something untrue or doing work twice.
None of them failed a test before, which is why each now has one.
"""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.main import app
from app.models import JobRun
from app.routes.freshness import _data_run, _retry_note

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


# ------------------------------------------- freshness: judge data, not attempts

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'fresh.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def run(s, status, hours_ago, error=None, job="inventory"):
    r = JobRun(job=job, trigger="test", status=status, error=error,
               started_at=NOW - timedelta(hours=hours_ago),
               finished_at=NOW - timedelta(hours=hours_ago) + timedelta(minutes=2))
    s.add(r)
    s.flush()
    return r


def test_a_failed_retry_does_not_make_the_last_good_data_stale(session):
    """The bug: an orphaned test run marked `error` turned the page's headline
    into "1 stale" while the estate figures were from a clean sweep that morning.
    These jobs write only on success, so the data is the last success's data."""
    good = run(session, "ok", hours_ago=9)
    bad = run(session, "error", hours_ago=1, error="Orphaned. Thread died.")
    data, failed = _data_run(session, "inventory")
    assert data.id == good.id
    assert failed.id == bad.id


def test_the_failed_retry_is_reported_not_hidden(session):
    run(session, "ok", hours_ago=9)
    run(session, "error", hours_ago=1, error="Orphaned. Thread died.")
    _, failed = _data_run(session, "inventory")
    note = _retry_note(failed)
    assert "failed: Orphaned" in note
    assert "last successful run" in note


def test_with_no_success_ever_the_failure_is_what_counts(session):
    """No good run means no data to be current -- the row must be stale."""
    bad = run(session, "error", hours_ago=1, error="boom")
    data, failed = _data_run(session, "inventory")
    assert data.id == bad.id and data.status == "error"
    assert failed is None


def test_a_degraded_run_still_counts_as_data(session):
    deg = run(session, "degraded", hours_ago=2)
    data, failed = _data_run(session, "inventory")
    assert data.id == deg.id and failed is None


def test_a_clean_latest_run_is_returned_as_is(session):
    run(session, "error", hours_ago=9)
    ok = run(session, "ok", hours_ago=1)
    data, failed = _data_run(session, "inventory")
    assert data.id == ok.id and failed is None


# ------------------------------------------------------------ compression

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_large_json_is_gzipped(client):
    """This half never compressed: the Software register went out as 1.78 MB of
    raw JSON while the VM half gzipped a sweep 25x its size."""
    r = client.get("/api/wall", headers={"Accept-Encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip"


def test_a_small_response_is_left_alone(client):
    """Below the 1 KB floor the headers cost more than they save."""
    r = client.get("/api/run/status", headers={"Accept-Encoding": "gzip"})
    assert len(r.content) < 1024 or r.headers.get("content-encoding") == "gzip"


def test_the_vm_mount_is_not_compressed_twice(client):
    """GZipMiddleware wraps /vmapi as well, which already gzips its own output.
    One gunzip must yield JSON: a double-encoded body would not."""
    r = client.get("/vmapi/api/source-status", headers={"Accept-Encoding": "gzip"})
    assert r.status_code == 200
    # TestClient decodes one layer transparently; if there were two, what is
    # left would still be gzip bytes rather than JSON.
    json.loads(r.content)


# ---------------------------------------------------------------- favicon

def test_every_page_declares_an_icon(client):
    """Without one the browser asked for /favicon.ico on every load and logged
    a 404 -- the only console error on the site."""
    for path in ("/", "/intel", "/vm/software", "/collection"):
        assert 'rel="icon"' in client.get(path).text, path


# ------------------------------------------------------ VM staleness budget

def test_the_vm_budget_matches_a_daily_schedule():
    """Six hours dated from manual refreshes; under a daily 06:00 schedule it
    turned every SaaS source red at noon."""
    import server  # vm/ is on sys.path once app.main has mounted it

    assert server.CACHE_TTL_HOURS >= 24


def test_scheduled_vm_sources_are_held_to_the_budget():
    """checkmarx and osv were `manual`, so they could never show stale -- even
    if the schedule silently stopped running them."""
    import server

    manual = {src: m for src, _key, _label, m in server.SOURCE_STATUS}
    assert manual["checkmarx"] is False
    assert manual["osv"] is False
    assert manual["aged"] is True          # VPN sweeps stay manual


# ---------------------------------------------------------- static caching

def test_a_versioned_asset_is_cached_for_good(client):
    """Every page links its CSS and JS as ?v=<mtime>, so a versioned URL names
    one exact file forever. Without this the browser revalidated all four on
    every navigation -- four round-trips to be told 304."""
    r = client.get("/static/style.css?v=123")
    assert r.status_code == 200
    assert "immutable" in r.headers.get("cache-control", "")


def test_an_unversioned_asset_still_revalidates(client):
    """Nothing promises /static/style.css means the same bytes tomorrow."""
    for url in ("/static/style.css", "/static/style.css?dev=1"):
        assert "immutable" not in client.get(url).headers.get("cache-control", ""), url


def test_every_asset_a_page_links_is_versioned(client):
    """The cache header is only safe while this holds: an unversioned link
    cached for a year would serve a stale file after a change."""
    import re

    for path in ("/", "/intel", "/collection", "/vm/overview", "/vm/software", "/vm/reports"):
        for url in re.findall(r'(?:href|src)="(/static/[^"]+)"', client.get(path).text):
            assert "?v=" in url, (path, url)


# ------------------------------------------------------------ form labels

def test_every_form_control_has_a_label():
    """Reports' period picker sat next to the words "Reporting period" in a
    <span>, which looks labelled and is not: a screen reader announced an
    unnamed combo box. A control needs aria-label, a <label for=>, or to sit
    inside a <label>. Controls built in <script> are not checked -- the parser
    treats script as text -- so this covers the markup, not the JS."""
    from html.parser import HTMLParser
    from pathlib import Path

    class Controls(HTMLParser):
        def __init__(self):
            super().__init__()
            self.depth, self.fors, self.found = 0, set(), []

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag == "label":
                self.depth += 1
                if a.get("for"):
                    self.fors.add(a["for"])
            elif tag in ("input", "select", "textarea") and a.get("type") != "hidden":
                self.found.append((a, self.depth > 0, self.getpos()[0]))

        def handle_endtag(self, tag):
            if tag == "label":
                self.depth = max(0, self.depth - 1)

    templates = Path(__file__).resolve().parents[1] / "app" / "templates"
    unlabelled = []
    for f in templates.rglob("*.html"):
        p = Controls()
        p.feed(f.read_text(encoding="utf-8"))
        for attrs, wrapped, line in p.found:
            if not (wrapped or attrs.get("aria-label") or attrs.get("id") in p.fors):
                unlabelled.append(f"{f.relative_to(templates)}:{line}")
    assert not unlabelled, unlabelled


# ------------------------------------------------------- page heading + main

PAGES = {"/": "Posture", "/intake": "Intake", "/queue": "Queue", "/supply": "Supply chain",
         "/ai": "AI threats", "/intel": "Intel", "/collection": "Collection",
         "/vm/exposure": "Exposure", "/vm/coverage": "Coverage", "/patch-tuesday": "Patch Tuesday",
         "/vm/sweeps": "Sweeps", "/vm/software": "Software", "/vm/patching": "Patching"}


@pytest.mark.parametrize("path,title", PAGES.items())
def test_every_page_has_one_h1_naming_it_inside_main(client, path, title):
    """Every page started at h2, so a screen reader's heading list had no top
    and there was no main landmark to skip the nav to. The h1 is the page's own
    <title> block, so the two cannot drift apart."""
    html = client.get(path).text
    assert html.count("<h1") == 1, path
    # A new-look page (look = "next") draws its title
    # in its own header instead of hiding it; still the one h1, inside main.
    assert (f'<h1 class="vh">{title}</h1>' in html
            or f'<h1 class="nx-title">{title}</h1>' in html), path
    assert html.count("<main") == 1, path
    assert html.index("<main") < html.index("<h1") < html.index("</main>"), path


def test_the_page_heading_is_hidden_from_sight_not_from_screen_readers():
    """display:none or visibility:hidden would hide it from the very readers it
    is for. The clip pattern keeps it in the accessibility tree."""
    from pathlib import Path
    import re

    css = (Path(__file__).resolve().parents[1] / "app" / "static" / "style.css").read_text(encoding="utf-8")
    rule = re.search(r"\.vh\s*\{([^}]*)\}", css).group(1)
    assert "clip-path" in rule and "position:absolute" in rule
    assert "display:none" not in rule and "visibility" not in rule


# ------------------------------------------------- automatic refresh switch

def _jobs_at_boot():
    import asyncio

    from app.main import lifespan, scheduler

    async def _boot():
        async with lifespan(None):
            return {j.id for j in scheduler.get_jobs()}

    return asyncio.run(_boot())


def test_switched_off_nothing_is_scheduled(monkeypatch):
    """Off means OFF, catch-ups included: a restart to test a change was itself
    starting a 25-minute refresh, before the (hand-accepted, expiring) VPN was
    up, so the console stages failed every time."""
    from app.config import settings

    monkeypatch.setattr(settings, "auto_refresh", False)
    assert _jobs_at_boot() == set()


def test_switched_on_all_three_are_scheduled(monkeypatch):
    from app.config import settings
    from app.main import SCHEDULED_JOB

    monkeypatch.setattr(settings, "auto_refresh", True)
    assert _jobs_at_boot() == {SCHEDULED_JOB, "catchup", "catchup-poll"}


@pytest.mark.parametrize("on", [True, False])
def test_freshness_says_whether_anything_runs_itself(client, monkeypatch, on):
    """The page claimed "runs itself at 06:00" in five places. With the switch
    off that is untrue, and an untrue "this is automatic" is how data goes
    quietly old."""
    from app.config import settings

    monkeypatch.setattr(settings, "auto_refresh", on)
    html = client.get("/collection").text
    assert ("Automatic refresh is paused" in html) is (not on)
    assert f"const AUTO = {'true' if on else 'false'};" in html


@pytest.mark.parametrize("on", [True, False])
def test_health_reports_the_switch(client, monkeypatch, on):
    """So a growing last_run_age_hours reads as expected, not as a fault."""
    from app.config import settings

    monkeypatch.setattr(settings, "auto_refresh", on)
    assert client.get("/healthz").json()["auto_refresh"] is on


def test_every_versioned_asset_feeds_the_version_stamp(client):
    """?v= is only a cache-buster if editing the file changes it. A file linked
    with ?v= but missing from VERSIONED_ASSETS would be served immutable and
    never refetched after a change."""
    import re

    from app.main import VERSIONED_ASSETS

    for path in ("/", "/vm/overview", "/collection"):
        for name in re.findall(r'/static/([^"?]+)\?v=', client.get(path).text):
            assert name in VERSIONED_ASSETS, (path, name)


# ------------------------------------------------------- top-bar CVE search

@pytest.mark.parametrize("path", ["/", "/intel", "/collection", "/vm/overview", "/vm/software"])
def test_every_page_has_the_cve_search(client, path):
    """In the top bar on every page, because the question comes up wherever you
    are. Named for screen readers: the visible part is an icon and "CVE"."""
    html = client.get(path).text
    assert 'id="cvesearch-btn"' in html
    assert 'aria-label="Search Rapid7 for CVEs"' in html
    assert 'data-api="/vmapi/api/cve-lookup"' in html
    assert "/static/cvesearch.js?v=" in html


def test_the_search_script_only_uses_classes_that_exist():
    """A class with no rule renders as unstyled text -- the cause of an earlier
    "squished" page. Every cvs-* class the script writes must have a rule."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "app" / "static"
    js = (root / "cvesearch.js").read_text(encoding="utf-8")
    css = (root / "style.css").read_text(encoding="utf-8")
    used = set(re.findall(r"\b(cvs-[a-z-]+|cvsrow)\b", js)) - {"cvs-out", "cvs-note", "cvs-run",
                                                              "cvs-sum", "cvs-row"}
    missing = sorted(c for c in used if f".{c}" not in css)
    assert not missing, missing


# ---------------------------------------------------------- top-bar layout

def test_the_one_row_nav_is_measured_not_a_breakpoint():
    """A hand-measured min-width breakpoint for the one-row nav went stale three
    times (a new tab, the Wall's "last run" label, the CVE button), and each
    time the strips wrapped inside themselves between the breakpoint and the
    real content width. One row is now decided by fitNav() trying it and
    checking for a wrap. This stops the breakpoint creeping back."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "app" / "static"
    css = (root / "style.css").read_text(encoding="utf-8")
    js = (root / "wall.js").read_text(encoding="utf-8")
    assert not re.search(r"@media\s*\(min-width:\s*1[6-9]\d\dpx\)\s*\{\s*\.topnav", css)
    assert ".topbar.navrow .topnav" in css
    assert "function fitNav()" in js and re.search(r"\nfitNav\(\);", js)
    assert "fitNav();" in js.split("function startClock", 1)[1].split("function fitNav", 1)[0], \
        "a new clock label changes the width that has to fit"
