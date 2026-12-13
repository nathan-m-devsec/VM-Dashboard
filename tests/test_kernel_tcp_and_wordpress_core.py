"""A Linux kernel TCP flaw, and WordPress core.

The Hacker News: "Linux Kernel TCP Flaw With 9.8 CVSS Score Affects Ubuntu,
Red Hat and Other Distributions" (CVE-2026-98432). The board had it, on 26
corporate and 30 product hosts, but:
  - it read "not scored", ranked 0.52, because the NVD had not scored it and
    Red Hat's 9.8 was never stored;
  - it read "Amazon Bpftool6.12", the first package build its ALAS advisory
    happened to list;
  - the article was tagged "estate runs Anthropic", because Anthropic's AI
    wrote the exploit and "Anthropic" sorts before "Red Hat".

And WordPress: the SOC declared it runs WordPress CORE, not plugins. Every
core advisory and news story was dropped as "no host runs this".
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors import redhat, rpm
from app.collectors.base import RawItem
from app.core import declared_estate
from app.core.lanes import GateContext, relevance_score, situational_gate
from app.db import Base
from app.jobs import enrich
from app.jobs.collect import _upsert_cve_from_extra
from app.models import Cve, Finding

ROOT = Path(__file__).resolve().parents[1]
DECLARED = ROOT / "config" / "declared_estate.json"


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        yield s


# ------------------------------------------------------------- WordPress core

CORE = [
    "GHSA-p6jj-qrp3-7m4g: WordPress Core is vulnerable to Remote Code Execution in versions 4.7 through 7.1.3",
    "WordPress RCE Flaw Draws Nearly 63,000 Attack Attempts in Just 24 Hours\n"
    "Threat actors have been observed attempting to exploit a high-severity security flaw in WordPress Core",
    "WordPress Core: WordPress Core Remote File Inclusion Vulnerability",
]
PLUGINS = [
    # Real GitHub advisories that mention core in passing.
    "The SiteOrigin CSS plugin for WordPress is vulnerable to Stored DOM-Based Cross-Site Scripting "
    "via the 'url (comment_author_url)' parameter, which WordPress core renders",
    "Rara One Click Demo Import plugin for WordPress before 1.3.5 lets an administrator upload PHP "
    "files outside what WordPress core allows",
    "Unauthenticated Cross Site Scripting (XSS) in WordPress Social Login and Register <= 7.8.2 versions",
    "Bricks Builder WordPress theme 2.4.3 bypasses a WordPress core capability check",
]


@pytest.mark.parametrize("text", CORE)
def test_wordpress_core_advisories_name_the_declared_product(text):
    entry = declared_estate.match_text(text, DECLARED)
    assert entry and (entry["vendor"], entry["product"]) == ("WordPress", "Core")


@pytest.mark.parametrize("text", PLUGINS)
def test_plugin_and_theme_advisories_do_not(text):
    assert declared_estate.match_text(text, DECLARED) is None


def test_the_cisco_kit_is_still_declared():
    assert declared_estate.match_text("Cisco NX-OS Software BGP Denial of Service", DECLARED)["product"] == "NX-OS"


def test_news_naming_declared_kit_counts_as_the_estate():
    """The relevance gate scored "estate runs" only for Rapid7 vendors, so news
    about declared kit - with no agent to report it - scored nothing for it."""
    title, summary = CORE[1].split("\n")
    label = declared_estate.label(declared_estate.match_text(CORE[1], DECLARED))
    ctx = GateContext(title=title, summary=summary, estate_vendors=set(), watchlist={},
                      watchlist_tiers={}, declared=label)
    _score, hits = relevance_score(ctx)
    assert "estate runs WordPress Core" in hits
    assert "estate runs WordPress Core" in situational_gate(ctx).reason


def test_short_name_drops_the_models_note():
    assert declared_estate.short_name("WordPress Core (core only)") == "WordPress Core"
    assert declared_estate.short_name(None) is None


# --------------------------------------------------------- ALAS product name

def test_an_alas_advisory_is_filed_under_its_own_package():
    ranges = rpm.ranges("Amazon", [
        "bpftool6.12-6.12.40-63.114.amzn2023.x86_64",
        "kernel6.12-6.12.40-63.114.amzn2023.x86_64",
        "kernel6.12-tools-6.12.40-63.114.amzn2023.x86_64",
    ])
    assert ranges[0]["product"] == "Bpftool6.12"           # the old pick
    assert rpm.headline_product("kernel6.12", ranges) == "Kernel6.12"
    # Nothing named like the package: unchanged.
    assert rpm.headline_product("perl", ranges) == "Bpftool6.12"


# ------------------------------------------------------- Red Hat's CVSS score

def _cve(session, cve_id, score=None, checked=None, open_finding=True):
    session.add(Cve(cve_id=cve_id, vendor="Amazon", product="Bpftool6.12", origin="redhat",
                    cvss_score=score, cvss_checked_at=checked))
    if open_finding:
        session.add(Finding(cve_id=cve_id, plane="corporate", confidence="vulnerable", asset_count=26))
    session.flush()


def test_an_unscored_cve_takes_red_hats_score_labelled_as_red_hats(session):
    _cve(session, "CVE-2026-98432")
    _cve(session, "CVE-2026-11111")                         # Red Hat does not rate it
    _cve(session, "CVE-2026-22222", score=5.0)              # NVD already did
    _cve(session, "CVE-2026-33333", open_finding=False)     # nothing on the board
    asked = []

    def fetch(ids):
        asked.extend(ids)
        return {"CVE-2026-98432": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")}, set(ids)

    assert enrich._vendor_cvss(session, fetch) == 1
    assert sorted(asked) == ["CVE-2026-11111", "CVE-2026-98432"]
    row = session.get(Cve, "CVE-2026-98432")
    assert (row.cvss_score, row.cvss_source) == (9.8, "Red Hat")
    assert row.cvss_vector.startswith("CVSS:3.1/")
    assert session.get(Cve, "CVE-2026-11111").cvss_checked_at is not None
    # Asked this week: not asked again tomorrow.
    asked.clear()
    assert enrich._vendor_cvss(session, fetch) == 0 and asked == []


def test_a_failed_lookup_is_asked_again_and_never_raises(session):
    _cve(session, "CVE-2026-98432")
    assert enrich._vendor_cvss(session, lambda ids: ({}, set())) == 0
    assert session.get(Cve, "CVE-2026-98432").cvss_checked_at is None

    def boom(ids):
        raise RuntimeError("network down")

    assert enrich._vendor_cvss(session, boom) == 0


def test_a_week_on_it_is_asked_again(session):
    _cve(session, "CVE-2026-98432", checked=enrich._utcnow() - timedelta(days=8))
    assert enrich._vendor_cvss(session, lambda ids: ({ids[0]: (9.8, None)}, set(ids))) == 1


def test_the_records_own_score_replaces_red_hats(session):
    _cve(session, "CVE-2026-98432")
    enrich._vendor_cvss(session, lambda ids: ({"CVE-2026-98432": (9.8, "v")}, set(ids)))
    _upsert_cve_from_extra(session, RawItem(
        external_id="CVE-2026-98432", title="CVE-2026-98432", cve_id="CVE-2026-98432",
        published_at=datetime(2026, 10, 27),
        extra={"origin": "nvd", "vendor": "linux", "product": "linux_kernel", "cvss_score": 9.1,
               "cvss_vector": "CVSS:3.1/AV:N"}), "vendor_advisory")
    row = session.get(Cve, "CVE-2026-98432")
    assert (row.cvss_score, row.cvss_source) == (9.1, None)


def test_the_red_hat_list_endpoint_is_read(monkeypatch):
    body = [
        {"CVE": "CVE-2026-98432", "cvss3_score": "9.8", "cvss3_scoring_vector": "CVSS:3.1/AV:N"},
        {"CVE": "CVE-2026-11111", "cvss3_score": None},
        {"CVE": "CVE-2026-99999", "cvss3_score": "7.0"},     # not asked for
    ]
    seen = []

    def handler(request):
        seen.append(request.url.params["ids"])
        return httpx.Response(200, json=body)

    real = httpx.Client
    monkeypatch.setattr(redhat.httpx, "Client",
                        lambda **kw: real(transport=httpx.MockTransport(handler)))
    scores, asked = redhat.cvss3_scores(["cve-2026-98432", "CVE-2026-11111"])
    assert scores == {"CVE-2026-98432": (9.8, "CVSS:3.1/AV:N")}
    assert asked == {"CVE-2026-98432", "CVE-2026-11111"}
    assert seen == ["CVE-2026-11111,CVE-2026-98432"]


def test_a_red_hat_outage_is_not_an_error(monkeypatch):
    real = httpx.Client
    monkeypatch.setattr(redhat.httpx, "Client", lambda **kw: real(
        transport=httpx.MockTransport(lambda r: httpx.Response(503))))
    assert redhat.cvss3_scores(["CVE-2026-98432"]) == ({}, set())


def test_the_drawer_says_whose_score_it_is():
    from app.core.confidence import CveView, _cvss_by
    assert _cvss_by(CveView(cve_id="x", vendor=None, product=None, cvss_source="Red Hat")) == {
        "cvss_scored_by": "Red Hat"}
    assert _cvss_by(CveView(cve_id="x", vendor=None, product=None)) == {}
