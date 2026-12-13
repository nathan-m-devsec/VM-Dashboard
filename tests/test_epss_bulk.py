"""EPSS from the daily file rather than 286 requests.

Asking the API for scores 60 CVEs at a time meant 286 sequential requests per
run for the ~17,000 CVEs on the board - minutes of a nightly job spent
re-fetching a 2.6 MB file that downloads in two seconds.

The API path is kept as a fallback rather than deleted. EPSS drives the movers
panel and part of the score, so a bulk endpoint that moves or 404s must degrade
to a slower run, never to no EPSS at all.
"""
from __future__ import annotations

import gzip
from datetime import date

import pytest

from app.collectors.epss import BATCH, EpssCollector

CSV = (
    "#model_version:v2026.06.15,score_date:2026-09-07T12:00:22Z\n"
    "cve,epss,percentile\n"
    "CVE-1999-0001,0.03351,0.87889\n"
    "CVE-2021-44228,0.94363,0.99982\n"
    "CVE-2026-0001,0.00042,0.10000\n"
)


def collector(monkeypatch, payload=None, boom=False):
    c = EpssCollector(cve_ids=["CVE-2021-44228"])

    def fake_get(url, params=None, headers=None, expect="json"):
        if boom:
            raise RuntimeError("bulk endpoint moved")
        return gzip.compress((CSV if payload is None else payload).encode())

    monkeypatch.setattr(c, "get", fake_get)
    return c


# ------------------------------------------------------------ reading the file


def test_only_the_tracked_cves_come_back(monkeypatch):
    c = collector(monkeypatch)
    rows = c._from_bulk(["CVE-2021-44228"])
    assert [r["cve_id"] for r in rows] == ["CVE-2021-44228"]
    assert rows[0]["score"] == pytest.approx(0.94363)
    assert rows[0]["percentile"] == pytest.approx(0.99982)


def test_the_score_date_comes_from_the_file_not_from_today(monkeypatch):
    """The movers panel is a time series; stamping every row with today's date
    would flatten a history collected from an older file."""
    c = collector(monkeypatch)
    assert c._from_bulk(["CVE-2021-44228"])[0]["as_of_date"] == date(2026, 9, 7)


def test_several_tracked_cves_are_all_returned(monkeypatch):
    c = collector(monkeypatch)
    rows = c._from_bulk(["CVE-1999-0001", "CVE-2026-0001", "CVE-NOT-PRESENT"])
    assert {r["cve_id"] for r in rows} == {"CVE-1999-0001", "CVE-2026-0001"}


def test_the_header_rows_are_not_read_as_scores(monkeypatch):
    c = collector(monkeypatch)
    rows = c._from_bulk(["cve", "#model_version:v2026.06.15"])
    assert rows == []


def test_a_malformed_row_is_skipped_rather_than_crashing(monkeypatch):
    bad = ("#score_date:2026-09-07T12:00:22Z\ncve,epss,percentile\n"
           "CVE-2021-44228,notanumber,0.5\nCVE-1999-0001,0.1,0.2\n")
    c = collector(monkeypatch, payload=bad)
    rows = c._from_bulk(["CVE-2021-44228", "CVE-1999-0001"])
    assert [r["cve_id"] for r in rows] == ["CVE-1999-0001"]


# ------------------------------------------------- unavailable is not empty


def test_a_failed_download_returns_none_not_an_empty_list(monkeypatch):
    """The distinction the fallback depends on: None means "the bulk path is
    unavailable", [] would mean "these CVEs genuinely have no score today" and
    would silently drop EPSS for the whole board."""
    c = collector(monkeypatch, boom=True)
    assert c._from_bulk(["CVE-2021-44228"]) is None


def test_a_truncated_file_is_treated_as_unavailable(monkeypatch):
    c = collector(monkeypatch, payload="#score_date:2026-09-07T00:00:00Z\n")
    assert c._from_bulk(["CVE-2021-44228"]) is None


def test_a_file_with_no_score_date_still_parses(monkeypatch):
    """Better a score stamped today than no score at all."""
    c = collector(monkeypatch, payload="#model_version:v1\ncve,epss,percentile\n"
                                       "CVE-2021-44228,0.5,0.9\n")
    rows = c._from_bulk(["CVE-2021-44228"])
    assert rows and rows[0]["as_of_date"] == date.today()


def test_the_api_batch_size_is_unchanged_for_the_fallback():
    """The fallback must stay usable, so its batching is still asserted."""
    assert BATCH == 60
