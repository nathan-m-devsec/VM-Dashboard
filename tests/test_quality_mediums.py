"""Medium-severity quality fixes: labels that said the wrong
thing or nothing, numbers with no "as of", controls that doubled up, one-click
starts of real jobs, and two endpoints rebuilding an index on every request.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.matching import display_name
from app.db import Base
from app.models import Asset, JobRun

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def asset(host, product="Widget", plane="corporate"):
    return Asset(hostname=host, site="UK", plane=plane, vendor="Acme", product=product,
                 version="1.0", source_system="rapid7", last_scanned_at=NOW,
                 agent_present=True, credentialed_scan=True)


# ------------------------------------------------------------ names

@pytest.mark.parametrize("vendor, product, label", [
    ("rubyonrails", "rails", "Ruby on Rails"),
    ("djangoproject", "django", "Django"),
    ("snakeyaml_project", "snakeyaml", "SnakeYAML"),
    ("solarwinds", "web_help_desk", "SolarWinds Web Help Desk"),
    ("lfprojects", "mlflow", "MLflow"),
])
def test_run_together_cpe_names_read_as_products(vendor, product, label):
    assert display_name(vendor, product) == label


# ------------------------------------------------------------ Intel

def test_intel_has_one_show_all_and_plain_dropped_reasons():
    page = read("app/templates/intel.html")
    assert "without a CVE</p>" not in page                  # the subtitle sat over CVE rows
    assert "function plainReason" in page and "plainReason(x.reason)" in page
    assert ">Show them<" not in page                        # the cap's button says how many
    assert page.count("listTile(") >= 4                     # vendor, watching, dropped + def
    assert "ours first, then highest relevance" in page
    # Filters are wired before the first load, so an early click is not lost.
    assert page.rindex("await load();") > page.index("data-since]').forEach(b => b.addEventListener")
    assert ".caughtrow.flagcol" in read("app/static/style.css")


def test_plain_reason_reads_the_gate_text():
    page = read("app/templates/intel.html")
    rx = re.search(r"general news lane - relevance \(\[\\d\.\]\+\) below", page)
    assert rx, "the regex must match the gate's own wording"
    from app.core import lanes
    src = (ROOT / "app/core/lanes.py").read_text(encoding="utf-8")
    assert 'f"Dropped by: general news lane - relevance {score:.2f} below "' in src
    assert lanes.RELEVANCE_THRESHOLD


# ------------------------------------------------------------ Patch Tuesday, Articles, AI threats

def test_patch_tuesday_labels_and_axes():
    js = read("app/static/patch_tuesday.js")
    css = read("app/static/look.css")
    assert "board: ${" not in js and "by installed version" in js
    assert "Open in Rapid7, no ManageEngine agent" in js
    assert 'class="pt-svwide"' in js and ".pt-svwide" in css
    for cls in ("pt-chart", "pt-yax", "pt-xax", "pt-axis"):
        assert f'class="{cls}"' in js and f".{cls}" in css
    assert "--pt-n:" in js and "var(--pt-n" in css


def test_articles_marks_the_report_as_ai_and_names_unknown_once():
    js = read("app/static/articles.js")
    assert "Can’t tell" not in js and "'Exposure unknown'" in js
    assert 'class="ac-aimark"' in js and ".ac-aimark" in read("app/static/look.css")


@pytest.fixture
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_ai_threats_says_how_current_the_curated_lists_are(client):
    from seed.ai_content import NEWEST_ENTRY

    page = client.get("/ai").text
    assert f"newest entry {NEWEST_ENTRY}" in page


# ------------------------------------------------------------ Sweeps, nav, Software, Intake

def test_sweeps_lens_and_nav_icon():
    sweeps = read("app/templates/vm/sweeps.html")
    assert 'data-v="pt" aria-pressed="true" title=' in sweeps and ">By cycle<" in sweeps
    icons = read("app/templates/_icons.html")
    pick = lambda name: icons.split(f'name == "{name}"')[1].split("{%-")[0]  # noqa: E731
    assert pick("patch_tuesday") != pick("vm_sweeps")


def test_software_says_how_old_its_data_is(session):
    from app.routes.software import _data_times

    assert _data_times(session)["inventory_at"] is None
    session.add(JobRun(job="inventory", trigger="manual", status="ok",
                       started_at=NOW - timedelta(hours=2), finished_at=NOW - timedelta(hours=1)))
    session.add(JobRun(job="inventory", trigger="manual", status="error",
                       started_at=NOW, finished_at=NOW))      # a failure does not age the data
    session.flush()
    assert _data_times(session)["inventory_at"] == (NOW - timedelta(hours=1)).isoformat()
    page = read("app/templates/vm/software.html")
    assert "function dataAge" in page and "+ dataAge()" in page


def test_software_words_not_enums_and_one_meaning_of_dependencies():
    page = read("app/templates/vm/software.html")
    assert "PackageSourceCodeNotAvailable: 'no source to check'" in page
    assert "cxWord(USAGE_WORD, r.usage)" in page and "cxWord(REPO_WORD, r.packageRepository)" in page
    assert '<option value="deps">Dependencies</option>' not in page
    assert 'table-layout:fixed' in page


def test_intake_opens_on_seven_days_and_labels_its_counts():
    page = read("app/templates/intake.html")
    assert "let SINCE = '7d';" in page
    assert '<button aria-pressed="true" data-since="7d">' in page
    assert "Dropped here" in page and "Dropped by every lane" in page
    assert "l.dropped ? num(l.dropped) : '—'" not in page
    assert 'style="color:#F08978">${num(l.actioned)}' not in page   # red only when not zero


# ------------------------------------------------------------ Collection, shared names

def test_collection_asks_before_a_vendor_or_console_step():
    page = read("app/templates/freshness.html")
    assert "const VENDOR_STEPS = new Set(" in page
    for key in ("ninja", "freshservice", "manageengine", "crowdstrike", "checkmarx"):
        assert f"'{key}'" in page.split("const VENDOR_STEPS")[1].split(")")[0]
    assert "|| pulls)" in page


def test_feeds_say_of_how_many():
    from app.jobs.morning import said

    text = said("pipeline", {"collect": {"items_new": 5, "ok": 27, "sources": 29}})
    assert "27 of 29 feeds" in text
    assert "of" not in said("pipeline", {"collect": {"items_new": 5, "ok": 29, "sources": 29}}).split("from")[1].split("feeds")[0]


def test_vm_footer_names_every_source_it_reads():
    footer = read("app/templates/vm/_base.html")
    assert "One Rapid7 tenant" not in footer
    for name in ("CrowdStrike", "Checkmarx", "OSV.dev", "US console is not collected"):
        assert name in footer


def test_kpi_rows_are_sized_by_count():
    css = read("app/static/look.css")
    assert ".kpis:has(> .kpi:nth-child(5):last-child)" in css


# ------------------------------------------------------------ the slow endpoints

def test_plane_index_is_kept_until_the_inventory_changes(session):
    from app.routes import threats

    threats._PLANE_MEMO.clear()
    session.add_all([asset("h1"), asset("h2")])
    session.flush()
    first = threats._plane_index(session, "corporate")
    assert threats._plane_index(session, "corporate") is first     # no rebuild per request
    session.add(asset("h3"))
    session.flush()
    again = threats._plane_index(session, "corporate")
    assert again is not first and len(again) == 3                   # a new estate, a new index


def test_plane_index_is_rebuilt_once_it_is_old(session, monkeypatch):
    from app.routes import threats

    threats._PLANE_MEMO.clear()
    session.add(asset("h1"))
    session.flush()
    first = threats._plane_index(session, "corporate")
    real = threats.time.monotonic
    monkeypatch.setattr(threats.time, "monotonic", lambda: real() + threats._PLANE_MEMO_S + 1)
    assert threats._plane_index(session, "corporate") is not first
