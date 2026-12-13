"""Not re-reading ALAS pages that have not changed.

Amazon publishes no machine-readable index, so the builds carrying a fix come
from each advisory's HTML page - one request per advisory. That is 96 requests
every nightly run and ~6,400 for a full backfill, nearly all of them re-reading
pages that had not changed since the last run.
"""
from __future__ import annotations

import json

import pytest

from app.collectors.alas_cache import SCHEMA, AlasCache

PUBLISHED = "2026-08-31T18:58:00+00:00"
BUILDS = ["iperf3-3.19.1-1.amzn2023.0.1.x86_64"]


@pytest.fixture
def cache(tmp_path):
    return AlasCache(path=tmp_path / "alas_builds.json")


def test_a_miss_before_anything_is_stored(cache):
    assert cache.get("ALAS2023-2026-2070", PUBLISHED) is None


def test_what_was_stored_comes_back(cache):
    cache.put("ALAS2023-2026-2070", PUBLISHED, BUILDS)
    assert cache.get("ALAS2023-2026-2070", PUBLISHED) == BUILDS


def test_a_republished_advisory_misses_the_cache(cache):
    """The publication date from the RSS is the only free signal that a page's
    content moved. A cache that had to fetch the page to find out whether the
    page had changed would save nothing."""
    cache.put("ALAS2023-2026-2070", PUBLISHED, BUILDS)
    assert cache.get("ALAS2023-2026-2070", "2026-09-01T10:00:00+00:00") is None


def test_it_survives_a_restart(tmp_path):
    first = AlasCache(path=tmp_path / "c.json")
    first.put("ALAS2-2026-1", PUBLISHED, BUILDS)
    first.save()

    assert AlasCache(path=tmp_path / "c.json").get("ALAS2-2026-1", PUBLISHED) == BUILDS


def test_a_schema_change_discards_everything(tmp_path):
    """The stored value is the OUTPUT of the page parser, so a parser that
    learns to read something new must not keep serving what the old one
    missed."""
    path = tmp_path / "c.json"
    path.write_text(json.dumps({
        "schema": SCHEMA + 1,
        "entries": {"ALAS2-2026-1": {"published": PUBLISHED, "builds": BUILDS}},
    }), encoding="utf-8")

    assert AlasCache(path=path).get("ALAS2-2026-1", PUBLISHED) is None


def test_a_corrupt_file_is_ignored_rather_than_fatal(tmp_path):
    path = tmp_path / "c.json"
    path.write_text("{not json at all", encoding="utf-8")
    assert len(AlasCache(path=path)) == 0


def test_a_missing_file_is_simply_empty(tmp_path):
    assert len(AlasCache(path=tmp_path / "nothing-here.json")) == 0


def test_saving_creates_the_directory(tmp_path):
    cache = AlasCache(path=tmp_path / "deep" / "nested" / "c.json")
    cache.put("ALAS2-2026-1", PUBLISHED, BUILDS)
    cache.save()
    assert (tmp_path / "deep" / "nested" / "c.json").exists()


def test_an_unwritable_cache_is_a_speed_problem_not_a_failure(tmp_path):
    """The next run just fetches the pages again."""
    cache = AlasCache(path=tmp_path)          # a directory, so the write fails
    cache.put("ALAS2-2026-1", PUBLISHED, BUILDS)
    cache.save()                              # must not raise


def test_an_advisory_with_no_builds_is_still_remembered(cache):
    """Some advisories list none. Storing the empty answer stops us fetching
    that page again on every run for ever."""
    cache.put("ALAS2-2026-9", PUBLISHED, [])
    assert cache.get("ALAS2-2026-9", PUBLISHED) == []


def test_the_stored_list_cannot_be_mutated_through_the_cache(cache):
    builds = list(BUILDS)
    cache.put("ALAS2-2026-1", PUBLISHED, builds)
    builds.append("something-else.x86_64")
    assert cache.get("ALAS2-2026-1", PUBLISHED) == BUILDS
