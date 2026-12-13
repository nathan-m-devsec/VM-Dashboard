"""Software -> Advisories must distinguish malicious from merely vulnerable.

Everything else in this view is "an advisory named a package we pull": a flaw
in a legitimate dependency, which you fix by upgrading. A malicious package is
not a flaw in a dependency, it IS the attack -- the response is to pull the
build, not bump a version.

The two rendered identically and sorted by the same key, so the one row that
means "stop the release" sat wherever its transitive usage count happened to put
it, below CVEs in things fifty projects import directly.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Item, Source
from app.routes import software

NOW = datetime.now(timezone.utc).replace(tzinfo=None)

SOURCES = {
    "vendor_advisory": (1, "GitHub Advisory DB"),
    "malicious_package": (2, "GitHub Advisory DB - malicious packages"),
}


@pytest.fixture
def inventory(tmp_path, monkeypatch):
    """A three-package dependency inventory, written where the route reads it.

    `used`/`direct`/`projectName` are the fields the usage ordering reads, set so
    the malicious row would LOSE on every one of them -- which is the point: it
    has to win anyway.
    """
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "checkmarx_packages.json").write_text(json.dumps({
        "fetched_at": NOW.isoformat(),
        "data": {"packages": [
            {"packageName": "left-pad", "packageVersion": "1.3.0",
             "projectName": "tiny-service", "relation": "Transitive",
             "usage": "Unused"},
            {"packageName": "lodash", "packageVersion": "4.17.21",
             "projectName": "big-api", "relation": "Direct", "usage": "Used"},
            {"packageName": "lodash", "packageVersion": "4.17.20",
             "projectName": "web-front", "relation": "Direct", "usage": "Used"},
        ]},
    }), encoding="utf-8")
    monkeypatch.setattr(software, "VM_CACHE", cache)
    software._ADVISORY_CACHE.clear()
    yield cache
    software._ADVISORY_CACHE.clear()


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'adv.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for lane, (sid, name) in SOURCES.items():
            s.add(Source(id=sid, name=name, lane=lane, kind="api",
                         url=f"https://example.invalid/{sid}",
                         auth_kind="token_optional", enabled=True))
        s.flush()
        yield s


def add(s, item_id, label, lane, title="advisory", cve=None, days_ago=1):
    # `label` is the field the route matches on -- the package name the collector
    # put in front of the title. Without it nothing matches and every assertion
    # here passes vacuously against an empty list.
    s.add(Item(id=item_id, source_id=SOURCES[lane][0], external_id=f"x{item_id}",
               label=label, title=title, summary="",
               url=f"https://example.invalid/i{item_id}",
               published_at=NOW - timedelta(days=days_ago),
               collected_at=NOW, content_hash=f"h{item_id}", cve_id=cve))
    s.flush()


def call(session, days=120, **kw):
    """`days` is passed explicitly, always. These tests call the route function
    directly rather than over HTTP, so FastAPI never resolves `days: int =
    Query(90)` and it arrives as the Query object itself -- which then raises
    TypeError on the `max(1, days)` inside. Same trap the intel tests document.
    """
    return software.package_advisories(session=session, days=days, **kw)


# --- the flag ---

def test_a_malware_advisory_is_flagged(session, inventory):
    add(session, 1, "left-pad", "malicious_package", "left-pad: malicious package")
    rows = call(session)["items"]
    assert [r["malicious"] for r in rows] == [True]


def test_an_ordinary_advisory_is_not(session, inventory):
    add(session, 1, "lodash", "vendor_advisory", "lodash: prototype pollution",
        cve="CVE-2026-0001")
    rows = call(session)["items"]
    assert [r["malicious"] for r in rows] == [False]


def test_the_flag_comes_from_the_source_lane_not_the_title(session, inventory):
    """A news-ish title must not promote an ordinary advisory, and a dull title
    must not demote a real one. The lane is what the collector declared."""
    add(session, 1, "lodash", "vendor_advisory",
        "lodash: malicious code execution via prototype pollution")
    add(session, 2, "left-pad", "malicious_package", "left-pad 1.3.0")
    by_pkg = {r["advisory"]: r["malicious"] for r in call(session)["items"]}
    assert by_pkg == {"lodash": False, "left-pad": True}


# --- the ordering ---

def test_malicious_sorts_above_a_more_used_vulnerable_package(session, inventory):
    """left-pad is transitive, unused, in one project. lodash is direct, used,
    in two. The usage ordering alone puts lodash first; malicious must win."""
    add(session, 1, "lodash", "vendor_advisory", "lodash: prototype pollution")
    add(session, 2, "left-pad", "malicious_package", "left-pad: malicious package")
    rows = call(session)["items"]
    assert [r["advisory"] for r in rows] == ["left-pad", "lodash"]
    assert rows[0]["used"] == 0 and rows[1]["used"] == 2


def test_usage_still_orders_within_each_group(session, inventory):
    add(session, 1, "left-pad", "vendor_advisory", "left-pad: something")
    add(session, 2, "lodash", "vendor_advisory", "lodash: something")
    assert [r["advisory"] for r in call(session)["items"]] == ["lodash", "left-pad"]


# --- the count the header states ---

def test_the_malicious_count_is_reported_separately(session, inventory):
    add(session, 1, "lodash", "vendor_advisory", "lodash: prototype pollution")
    add(session, 2, "left-pad", "malicious_package", "left-pad: malicious package")
    out = call(session)
    assert out["matched"] == 2
    assert out["malicious_matched"] == 1


def test_the_count_is_zero_rather_than_absent_when_there_are_none(session, inventory):
    """The header reads `malicious_matched || 0`; a missing key would render the
    same as zero and hide a shape change."""
    add(session, 1, "lodash", "vendor_advisory")
    assert call(session)["malicious_matched"] == 0


def test_an_unmatched_malicious_package_is_not_counted(session, inventory):
    """The whole point of the lane: malicious, but nothing here pulls it."""
    add(session, 1, "some-typosquat-nobody-has", "malicious_package")
    out = call(session)
    assert out["matched"] == 0 and out["malicious_matched"] == 0
