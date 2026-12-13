"""A console sweep that could not read part of the estate is not stored over a
complete one, and a sweep nearing its cap says so."""
from __future__ import annotations

import pytest

import server


@pytest.fixture
def previous(monkeypatch):
    held = {}
    monkeypatch.setattr(server.cache, "load", lambda key: (None, held.get(key)))
    return held


def test_a_sweep_with_unreadable_assets_is_refused(previous):
    with pytest.raises(RuntimeError, match="Partial sweep"):
        server._complete_sweep("k", {"scanned_assets": 1000, "unreadable_assets": 40}, "n", 100)


def test_a_few_unreadable_assets_are_normal(previous):
    assert server._complete_sweep("k", {"scanned_assets": 1000, "unreadable_assets": 5,
                                        "n": 10}, "n", 100) is None


def test_a_sweep_of_under_half_the_last_one_is_refused(previous):
    previous["k"] = {"scanned_assets": 1500}
    with pytest.raises(RuntimeError, match="under half"):
        server._complete_sweep("k", {"scanned_assets": 600}, "n", 100)


def test_a_sweep_near_its_cap_warns(previous):
    previous["k"] = {"scanned_assets": 1000}
    out = server._complete_sweep("k", {"scanned_assets": 1000, "n": 19000}, "n", 20000)
    assert "cap of 20,000" in out
