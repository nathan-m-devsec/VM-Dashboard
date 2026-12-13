"""Software → Advisories: layout and counting fixes.

Package names ran over the title beside them, the title repeated the package
twice, "We pull" was cut to "com.fasterxml.jacks…", Direct and Used counted
inventory rows beside a Projects column, and the versions we hold were never
shown although the view's whole caveat is "version is not compared".
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Item, Source
from app.routes import software
from app.routes.software import without_label

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app" / "templates" / "vm" / "software.html").read_text(encoding="utf-8")
NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def test_the_title_drops_the_package_it_repeats():
    assert without_label("tools.jackson.core:jackson-databind: jackson-databind: Duration Parse DoS",
                         "tools.jackson.core:jackson-databind") == "Duration Parse DoS"
    assert without_label("com.hazelcast:hazelcast: Hazelcast has an authorization bypass",
                         "com.hazelcast:hazelcast") == "Hazelcast has an authorization bypass"
    # Prose that starts with the name keeps it.
    assert without_label("body-parser: body-parser vulnerable to Denial of Service",
                         "body-parser") == "body-parser vulnerable to Denial of Service"
    assert without_label("Unrelated title", "lodash") == "Unrelated title"
    assert without_label("lodash:", "lodash") == "lodash:"
    assert without_label(None, "x") == ""


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'adv.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Source(id=1, name="GitHub Advisory DB", lane="vendor_advisory", kind="api",
                     url="https://example.invalid/1", auth_kind="token_optional", enabled=True))
        s.flush()
        yield s


@pytest.fixture
def inventory(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    cache.mkdir()
    rows = [
        # One project pulling two versions, directly and used: two rows, one project.
        {"packageName": "lodash", "packageVersion": "4.17.20", "projectName": "api",
         "relation": "Direct", "usage": "Used"},
        {"packageName": "lodash", "packageVersion": "4.17.21", "projectName": "api",
         "relation": "Direct", "usage": "Used"},
        {"packageName": "lodash", "packageVersion": "4.17.21", "projectName": "web",
         "relation": "Transitive", "usage": "Unused"},
    ]
    (cache / "checkmarx_packages.json").write_text(json.dumps(
        {"fetched_at": NOW.isoformat(), "data": {"packages": rows}}), encoding="utf-8")
    monkeypatch.setattr(software, "VM_CACHE", cache)
    software._ADVISORY_CACHE.clear()
    yield cache
    software._ADVISORY_CACHE.clear()


def test_direct_and_used_count_projects_like_the_column_beside_them(session, inventory):
    session.add(Item(id=1, source_id=1, external_id="g1", label="lodash",
                     title="lodash: lodash: Prototype pollution", summary="",
                     url="https://example.invalid/g1", published_at=NOW - timedelta(days=1),
                     collected_at=NOW, content_hash="h1"))
    session.flush()
    (row,) = software.package_advisories(days=30, session=session)["items"]
    assert row["project_count"] == 2
    assert row["direct"] == 1 and row["used"] == 1      # rows would say 2 and 2
    assert row["versions"] == ["4.17.20", "4.17.21"] and row["version_count"] == 2
    assert row["title"] == "Prototype pollution"


def test_the_page_shows_what_we_pull_whole_and_our_versions():
    body = PAGE[PAGE.index("async function renderAdvisories()"):]
    body = body[:body.index("\n}\n")]
    assert "matched_packages.slice(0, 2)" not in body
    assert "a.versions" in body and "version not recorded" in body
    assert 'class="vflag warn">${num(a.used)}' not in body   # a count, not an alarm
    assert "last ${num(pkgAdvisories.window_days)} days" in body
    for col in ("Direct", "Used", "Projects"):
        assert re.search(rf'title="[^"]+">{col}</th>', body), col


def test_names_wrap_instead_of_running_over():
    css = (ROOT / "app" / "static" / "vm.css").read_text(encoding="utf-8")
    rule = re.search(r"\.advtbl \.advname \{[^}]*\}", css).group(0)
    assert "overflow-wrap:anywhere" in rule
    assert '<td class="vmono">${esc(a.advisory)}' not in PAGE


def test_registry_names_match_across_views():
    assert "cxWord(REPO_WORD, h.repository)" in PAGE
    assert 'data-v="Pip" aria-pressed="false">PyPI</button>' in PAGE
