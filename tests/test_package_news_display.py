"""AI-named news packages: matching, the refresh step,
the API and the two pages.

  - matching is local, against the Checkmarx inventory, and "no inventory" is
    "unknown", never "we do not pull it";
  - the version verdict comes from the versions the ARTICLE printed;
  - an OSV hit or a GitHub malware advisory for the same name confirms it;
  - the step runs straight after collect, is skipped by --skip-collect, and
    can never fail or degrade the refresh;
  - the pages render, label every row as AI-derived, escape what came from the
    article, and their inline scripts parse (node --check).
No test here talks to OpenAI.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import package_news as pn
from app.db import get_session
from app.main import app
from app.models import AiNewsScan, AiPackageMention, Disposition, Item, ItemDisposition
from app.routes import software
from tests.test_package_news import (NOW, NPM_STORY, add, good_entry,  # noqa: F401
                                     openai, reply_of, session)

INVENTORY = [
    {"packageName": "chalk-colorz", "packageVersion": "1.0.3", "packageRepository": "Npm",
     "projectName": "svc-a", "relation": "Direct", "usage": "Used"},
    {"packageName": "chalk-colorz", "packageVersion": "1.0.3", "packageRepository": "Npm",
     "projectName": "svc-b", "relation": "Transitive", "usage": "Unused"},
    {"packageName": "debug", "packageVersion": "4.3.4", "packageRepository": "Npm",
     "projectName": "svc-c"},
    {"packageName": "@mui/material", "packageVersion": "5.0.0", "packageRepository": "Npm",
     "projectName": "svc-d"},
]


@pytest.fixture
def cache(tmp_path, monkeypatch):
    """A VM cache folder holding a small Checkmarx inventory."""
    d = tmp_path / "vm-cache"
    d.mkdir()
    (d / "checkmarx_packages.json").write_text(json.dumps(
        {"fetched_at": "2026-10-30T06:00:00+00:00", "data": {"packages": INVENTORY}}),
        encoding="utf-8")
    monkeypatch.setattr(software, "VM_CACHE", d)
    software._ADVISORY_CACHE.clear()
    yield d
    software._ADVISORY_CACHE.clear()


def mention(s, item, package, versions=(), claim="malicious", registry="npm",
            quote="The npm package was found to be malicious."):
    m = AiPackageMention(item_id=item.id, registry=registry, package=package,
                         versions=list(versions), claim=claim, quote=quote,
                         source="BleepingComputer", model="gpt-test", extracted_at=NOW)
    s.add(m)
    s.flush()
    return m


# ----------------------------------------------------------------- matching

def test_a_package_we_pull_is_matched_with_its_projects_and_versions(session, cache):
    item = add(session, *NPM_STORY)
    m = mention(session, item, "chalk-colorz", ["1.0.3", "1.0.4"])
    out = pn.match(session)
    assert (out["pulled"], out["not_pulled"]) == (1, 0)
    assert m.status == "pulled"
    assert m.matched_projects == [{"package": "chalk-colorz", "version": "1.0.3",
                                   "repository": "Npm", "projects": ["svc-a", "svc-b"],
                                   "project_count": 2}]


@pytest.mark.parametrize("package,versions,verdict", [
    ("chalk-colorz", ["1.0.3"], "ours_named"),
    ("chalk-colorz", ["v1.0.3"], "ours_named"),
    ("debug", ["4.4.1"], "ours_not_named"),
    ("debug", [], "versions_not_named"),
    ("left-pad-pro", ["1.0.0"], "not_pulled"),
    ("material", [], "not_pulled"),          # @mui/material is someone else's "material"
])
def test_the_version_verdict(session, cache, package, versions, verdict):
    item = add(session, *NPM_STORY)
    mention(session, item, package, versions)
    pn.match(session)
    (row,) = [r for k in ("pulled", "unknown", "not_pulled")
              for r in pn.listing(session)[k]]
    assert row["verdict"] == verdict


def test_no_inventory_is_unknown_not_we_do_not_pull_it(session, tmp_path, monkeypatch):
    monkeypatch.setattr(software, "VM_CACHE", tmp_path / "empty")
    software._ADVISORY_CACHE.clear()
    item = add(session, *NPM_STORY)
    m = mention(session, item, "chalk-colorz", ["1.0.3"])
    pn.match(session)
    software._ADVISORY_CACHE.clear()
    assert m.status == "unknown"
    listing = pn.listing(session)
    assert listing["unknown"][0]["verdict"] == "unknown" and listing["not_pulled"] == []


def test_an_osv_hit_or_a_github_malware_advisory_confirms_it(session, cache):
    (cache / "osv_malicious.json").write_text(json.dumps({"data": {"hits": [
        {"name": "chalk-colorz", "url": "https://osv.dev/vulnerability/MAL-2026-1"}]}}),
        encoding="utf-8")
    item = add(session, *NPM_STORY)
    gh = add(session, "Malware in left-pad-pro", lane="malicious_package",
             url="https://github.com/advisories/GHSA-aaaa-bbbb-cccc")
    gh.label = "left-pad-pro"
    bad = add(session, "Malware in evil-pkg", lane="malicious_package")
    bad.label, bad.url = "evil-pkg", "javascript:alert(1)"
    a = mention(session, item, "chalk-colorz", ["1.0.3"])
    b = mention(session, item, "Left-Pad-Pro")
    c = mention(session, item, "evil-pkg")
    d = mention(session, item, "never-advised")
    out = pn.match(session)
    assert (a.confirmed_by, a.confirmed_url) == ("OSV", "https://osv.dev/vulnerability/MAL-2026-1")
    assert (b.confirmed_by, b.confirmed_url) == \
        ("GitHub", "https://github.com/advisories/GHSA-aaaa-bbbb-cccc")
    assert c.confirmed_by is None and d.confirmed_by is None
    assert out["confirmed"] == 2


def test_matching_follows_the_inventory_on_the_next_run(session, cache):
    item = add(session, *NPM_STORY)
    m = mention(session, item, "left-pad-pro")
    pn.match(session)
    assert m.status == "not_pulled"
    (cache / "checkmarx_packages.json").write_text(json.dumps({"data": {"packages": INVENTORY + [
        {"packageName": "left-pad-pro", "packageVersion": "2.0.0", "projectName": "svc-e"}]}}),
        encoding="utf-8")
    software._ADVISORY_CACHE.clear()
    pn.match(session)
    assert m.status == "pulled"


def test_nothing_about_the_inventory_ever_goes_to_the_model(session, cache, openai):
    calls, answers = openai
    add(session, *NPM_STORY)
    answers[NPM_STORY[0]] = reply_of([good_entry()])
    pn.run(session)
    sent = json.dumps([c["body"] for c in calls])
    for private in ("svc-a", "svc-b", "svc-c", "4.3.4", "Checkmarx", "projectName"):
        assert private not in sent


# ---------------------------------------------------------------- the step

def test_the_step_asks_then_matches(session, cache, openai):
    _, answers = openai
    add(session, *NPM_STORY)
    answers[NPM_STORY[0]] = reply_of([good_entry()])
    out = pn.run(session)
    assert out["found"] == 1 and out["match"]["pulled"] == 1 and "problem" not in out


def test_the_step_never_raises(session, cache, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(pn, "scan", boom)
    out = pn.run(session)
    assert "asking: RuntimeError: disk on fire" in out["problem"] and "match" in out
    monkeypatch.setattr(pn, "match", boom)
    out = pn.run(session)
    assert "matching: RuntimeError" in out["problem"]


def test_skipped_when_off_still_rematches(session, cache, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "ai_package_news", False)
    item = add(session, *NPM_STORY)
    mention(session, item, "debug")
    out = pn.run(session)
    assert out["skipped"].startswith("Switched off") and out["match"]["pulled"] == 1


def test_it_runs_straight_after_collect():
    from app.jobs import run_all

    names = [n for n, _ in run_all.STAGES]
    assert names[:2] == ["collect", "package_news"] and names.index("enrich") == 2


def test_failed_articles_do_not_mark_the_refresh_degraded():
    from app.jobs import run_all

    summary = {"collect": {"errors": 0, "sources": 20},
               "package_news": {"asked": 5, "failed": 3, "timed_out": 2, "match": {}}}
    assert run_all._degradations(summary) == []


def test_skip_collect_also_skips_the_ai(monkeypatch, session):
    from app.jobs import run_all

    ran = []
    monkeypatch.setattr(run_all, "STAGES", tuple(
        (n, (lambda s, n=n, **k: ran.append((n, k)) or {})) for n, _ in run_all.STAGES))
    monkeypatch.setattr(run_all, "init_db", lambda: None)

    @contextmanager
    def scope():
        yield session

    monkeypatch.setattr(run_all, "session_scope", scope)
    run_all._run_all(skip_collect=True)
    # Tracked events still gathers, but asks the AI nothing.
    assert ran == [("enrich", {}), ("resolve", {}), ("score", {}), ("tracked_events", {"use_ai": False})]
    ran.clear()
    run_all._run_all()
    assert [n for n, _ in ran] == ["collect", "package_news", "enrich", "resolve", "score", "tracked_events"]
    assert all(k == {} for _, k in ran)


# ----------------------------------------------------------------- the API

@pytest.fixture
def client(session, cache):
    app.dependency_overrides[get_session] = lambda: session
    try:
        with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
            yield c
    finally:
        app.dependency_overrides.pop(get_session, None)


def test_the_api_labels_every_row_as_ai_and_files_what_we_do_not_pull(session, client):
    item = add(session, *NPM_STORY, url="https://www.bleepingcomputer.com/news/x/")
    mention(session, item, "chalk-colorz", ["1.0.3"],
            quote="Researchers found that the npm package chalk-colorz versions 1.0.3 and "
                  "1.0.4 exfiltrate environment variables.")
    mention(session, item, "left-pad-pro")
    session.add(AiNewsScan(item_id=item.id, status="ok", attempts=1, asked_at=NOW))
    pn.match(session)
    d = client.get("/api/software/ai-news-packages").json()
    (row,) = d["pulled"]
    assert row["attribution"] == f"named by AI from BleepingComputer, {NOW.strftime('%d %b %Y')}"
    assert row["url"] == "https://www.bleepingcomputer.com/news/x/"
    assert row["verdict"] == "ours_named" and row["projects"] == ["svc-a", "svc-b"]
    assert row["our_versions"] == ["1.0.3"] and "chalk-colorz" in row["quote"]
    assert [r["package"] for r in d["not_pulled"]] == ["left-pad-pro"]
    assert (d["articles_asked"], d["articles_failed"]) == (1, 0)


def test_a_link_that_is_not_http_is_never_returned(session, client):
    item = add(session, *NPM_STORY)
    item.url = "javascript:alert(1)"
    m = mention(session, item, "chalk-colorz")
    m.confirmed_by, m.confirmed_url = "GitHub", "javascript:alert(2)"
    session.flush()
    row = client.get("/api/software/ai-news-packages").json()["unknown"][0]
    assert row["url"] is None and row["confirmed_url"] is None


def test_the_intel_rows_say_which_packages_the_ai_named(session, cache):
    from app.routes.intel import intel

    item = add(session, *NPM_STORY)
    session.add(ItemDisposition(item_id=item.id, lane="general_news",
                                disposition=Disposition.FILED.value, reason="kept", score=0.5))
    mention(session, item, "left-pad-pro")
    mention(session, item, "chalk-colorz")
    pn.match(session)
    (row,) = [r for r in intel(session)["watching"] if r["item_id"] == item.id]
    assert [(p["package"], p["status"]) for p in row["ai_packages"]] == \
        [("chalk-colorz", "pulled"), ("left-pad-pro", "not_pulled")]


# ----------------------------------------------------------------- the pages

def _inline_scripts(html: str) -> list[str]:
    return re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)


@pytest.mark.parametrize("path,needles", [
    ("/vm/software", ["id=\"ainews-view\"", "renderAiNews", "esc(r.quote)", "esc(r.attribution)",
                      "esc(r.url)", "esc(r.confirmed_url)"]),
    ("/intel", ["aiPackages(row)", "esc(p.package)", "esc(p.registry)"]),
])
def test_the_pages_render_and_their_scripts_parse(client, tmp_path, path, needles):
    html = client.get(path).text
    for n in needles:
        assert n in html, n
    # No bare interpolation of the model's or the article's text anywhere.
    assert "${r.quote}" not in html and "${p.package}" not in html
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed; the markup checks above still ran")
    for n, js in enumerate(_inline_scripts(html)):
        f = tmp_path / f"inline{n}.js"
        f.write_text(js, encoding="utf-8")
        done = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert done.returncode == 0, f"{path} inline script {n}: {done.stderr[:500]}"



# ------------------------------------------------- database faults

class _Session:
    """Enough of a session for run(): counts rollbacks."""

    def __init__(self, rollback_raises=False):
        self.rollbacks, self._raise = 0, rollback_raises

    def rollback(self):
        self.rollbacks += 1
        if self._raise:
            raise RuntimeError("connection gone")


@pytest.mark.parametrize("fail", ["scan", "match", "both"])
def test_a_database_fault_is_rolled_back_so_the_next_stage_starts_clean(monkeypatch, fail):
    from sqlalchemy.exc import OperationalError

    def boom(*a, **k):
        raise OperationalError("UPDATE", {}, Exception("database is locked"))

    monkeypatch.setattr(pn, "scan", boom if fail in ("scan", "both") else lambda s: {"asked": 0})
    monkeypatch.setattr(pn, "match", boom if fail in ("match", "both") else lambda s: {"rows": 0})
    s = _Session()
    out = pn.run(s)
    assert s.rollbacks == (2 if fail == "both" else 1)
    assert "OperationalError" in out["problem"]


def test_a_rollback_that_fails_too_is_still_not_a_crash(monkeypatch):
    monkeypatch.setattr(pn, "scan", lambda s: 1 / 0)
    monkeypatch.setattr(pn, "match", lambda s: {"rows": 0})
    s = _Session(rollback_raises=True)
    out = pn.run(s)
    assert s.rollbacks == 1 and "ZeroDivisionError" in out["problem"]


def test_a_clean_run_rolls_nothing_back(monkeypatch):
    monkeypatch.setattr(pn, "scan", lambda s: {"asked": 0})
    monkeypatch.setattr(pn, "match", lambda s: {"rows": 0})
    s = _Session()
    assert "problem" not in pn.run(s) and s.rollbacks == 0


@pytest.mark.parametrize("days,window", [(99999999999, 3650), (10**30, 3650), (-5, 1),
                                         (0, 1), (14, 14)])
def test_the_listing_window_is_clamped(session, days, window):
    assert pn.listing(session, days=days)["window_days"] == window


def test_a_huge_window_on_the_api_is_not_a_500(client):
    r = client.get("/api/software/ai-news-packages", params={"days": 99999999999})
    assert r.status_code == 200 and r.json()["window_days"] == 3650
