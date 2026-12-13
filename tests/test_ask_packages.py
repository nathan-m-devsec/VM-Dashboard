"""The AI's package search.

A list of malicious npm packages pasted from the intel feed needs checking
against the code dependencies, not only installed software, Rapid7 findings
and intel. Pinned:

  - a name is found in the Checkmarx inventory exactly, or as @scope/name;
  - lookalikes are reported apart, never as a match;
  - malicious-package advisories the board collected are attached, matched as
    a whole token ("native-runner" is not "react-native-runner");
  - repository names reach the model only as REPO-n;
  - an absent package is reported with the scan dates that qualify it.
No test here talks to OpenAI.
"""
from __future__ import annotations

import json
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.config import settings
from app.core import ask_ai, ask_tools, brief_facts as bf
from app.db import Base
from app.models import Item, Source


def pkg(name, project, relation="Transitive", dev=False, version="1.0.0", repo="Npm"):
    return {"packageName": name, "packageVersion": version, "packageRepository": repo,
            "projectName": project, "projectId": project, "relation": relation,
            "isDevDependency": dev}


@pytest.fixture
def box(monkeypatch, tmp_path):
    (tmp_path / "checkmarx_packages.json").write_text(json.dumps({
        "fetched_at": "2026-10-08T07:36:00+00:00",
        "data": {"projects": 3, "malware_detection_licensed": False,
                 "project_last_scan": {"Payments-API": "2026-06-12T15:25:36Z",
                                       "Web-Portal": "2026-10-08T07:00:00Z"},
                 "packages": [pkg("lodash", "Payments-API"), pkg("lodash", "Web-Portal", "Direct"),
                              pkg("@acme/tldriver", "Web-Portal", "Direct", dev=True),
                              pkg("react-native-runner", "Web-Portal"),
                              pkg("function-flags", "Payments-API")]}}), encoding="utf-8")
    (tmp_path / "osv_malicious.json").write_text(json.dumps({"data": {"hits": [
        {"name": "lodash", "version": "1.0.0", "osv_ids": ["MAL-2026-1"]}]}}), encoding="utf-8")
    monkeypatch.setattr(settings, "vm_cache_dir", str(tmp_path))

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    mal = Source(name="GitHub Advisory DB - malicious packages", lane="malicious_package",
                 kind="api", url="https://api.github.com/advisories")
    news = Source(name="BleepingComputer", lane="general_news", kind="rss", url="https://x")
    session.add_all([mal, news])
    session.flush()
    for i, (src, title, summary) in enumerate([
            (mal, "native-runner: Malware in native-runner", ""),
            (mal, "react-native-runner-x: Malware", "nothing to do with native-runner-ish"),
            (news, "Eight malicious npm packages found", "including native-runner and tldriver")]):
        session.add(Item(source_id=src.id, external_id=f"e{i}", title=title, summary=summary,
                         content_hash=f"h{i}", published_at=datetime(2026, 10, 7)))
    session.commit()
    monkeypatch.setattr(bf, "_vm", lambda: (None, None))
    b = ask_tools.Toolbox(session=session, pack=bf.Pack(False))
    yield b
    session.close()


def items(b):
    return {i["package"]: i for i in b.pack.sections["package_search"]["items"]}


def test_pasted_names_are_cleaned_and_deduplicated(box):
    box.run("search_packages", {"names": ["* native-runner (Still live)", "Native-Runner", "lodash"]})
    assert list(items(box)) == ["native-runner", "lodash"]


def test_a_package_in_our_dependencies_says_where_and_how(box):
    box.run("search_packages", {"names": ["lodash"]})
    it = items(box)["lodash"]
    assert it["in_our_dependencies"] and it["repositories"] == 2
    assert it["direct"] == 1 and it["transitive_only"] == 1 and it["dev_dependency_only"] is False
    assert it["last_scanned"] == ["2026-10-08"]
    assert it["osv_malicious_version_hits_in_our_dependencies"] == [{"version": "1.0.0", "ids": ["MAL-2026-1"]}]


def test_a_scoped_package_counts_as_the_same_name(box):
    box.run("search_packages", {"names": ["tldriver"]})
    it = items(box)["tldriver"]
    assert it["in_our_dependencies"] and it["names_matched"] == ["@acme/tldriver"]
    assert it["dev_dependency_only"] is True


def test_a_lookalike_is_reported_apart_not_as_a_match(box):
    box.run("search_packages", {"names": ["function-flag"]})
    it = items(box)["function-flag"]
    assert it["in_our_dependencies"] is False
    assert it["lookalike_names_in_our_dependencies"] == ["function-flags"]


def test_advisories_are_matched_on_the_whole_name(box):
    box.run("search_packages", {"names": ["native-runner"]})
    it = items(box)["native-runner"]
    assert [a["title"] for a in it["malicious_package_advisories_collected"]] == \
        ["native-runner: Malware in native-runner"], "react-native-runner-x is another package"
    assert it["other_intel_naming_it"][0]["source"] == "BleepingComputer"
    assert it["in_our_dependencies"] is False, "react-native-runner is not native-runner"


def test_an_underscore_in_a_name_is_not_a_wildcard(box):
    # "_" in LIKE matches any character, so "native_runner" also pulled in
    # "nativeXrunner" -- and 45 newer such items filled the 40-row limit before
    # the real advisory was reached.
    s = box.session
    mal = s.query(Source).filter_by(lane="malicious_package").one()
    s.add(Item(source_id=mal.id, external_id="real", title="native_runner: Malware", summary="",
               content_hash="real", published_at=datetime(2026, 1, 1)))
    for i in range(45):
        s.add(Item(source_id=mal.id, external_id=f"x{i}", title=f"nativeXrunner {i}", summary="",
                   content_hash=f"x{i}", published_at=datetime(2026, 10, 1)))
    s.commit()
    adv, _other = box._intel_naming("native_runner")
    assert [a["title"] for a in adv] == ["native_runner: Malware"]


def test_repository_names_reach_the_model_only_as_placeholders(box):
    box.run("search_packages", {"names": ["lodash", "tldriver"]})
    sent = json.dumps(box.pack.sections)
    assert "Payments-API" not in sent and "Web-Portal" not in sent
    assert "REPO-1" in sent


def test_absence_comes_with_the_scan_dates_that_qualify_it(box):
    box.run("search_packages", {"names": ["tlxbnhd"]})
    sec = box.pack.sections["package_search"]
    assert sec["project_scans_oldest"] == "2026-06-12" and sec["project_scans_newest"] == "2026-10-08"
    assert "does not cover developer machines" in sec["about"]
    assert items(box)["tlxbnhd"]["in_our_dependencies"] is False


def test_no_inventory_is_said_plainly(box, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "vm_cache_dir", str(tmp_path / "empty"))
    box._packages = None
    assert "Checkmarx refresh has not run" in box.run("search_packages", {"names": ["x-y"]})["note"]


def test_the_model_is_told_to_use_it_and_not_to_overclaim():
    assert "search_packages" in ask_ai.SYSTEM and "never \"we are safe\"" in ask_ai.SYSTEM
    assert "search_packages" in ask_tools.NAMES
