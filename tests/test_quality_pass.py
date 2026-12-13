"""A quality pass: counts that were display caps, labels that
said "30 days" over all-time numbers, demo rows on the live board, text cut
mid-word, and a raw JSON 404.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.matching import clean_summary, shorten, supplier_aliases
from app.db import Base
from app.models import (Disposition, Item, ItemDisposition, Referral, Source, Vendor,
                        VendorMatch)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'q.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Source(id=1, name="News", lane="general_news", kind="rss",
                     url="https://example.invalid/f", auth_kind="none", enabled=True,
                     last_run_at=NOW - timedelta(hours=3)))
        s.flush()
        yield s


def _item(s, i, title, published, lane="general_news", disposition=Disposition.ACTIONED.value):
    s.add(Item(id=i, source_id=1, external_id=f"x{i}", title=title, summary="",
               url=f"https://example.invalid/{i}", published_at=published,
               collected_at=published, content_hash=f"h{i}"))
    s.add(ItemDisposition(item_id=i, lane=lane, disposition=disposition,
                          reason="r", score=0.5, decided_at=published))
    s.flush()


# ------------------------------------------------------------------ Intel

def test_intel_counts_the_whole_set_not_the_display_cap(session):
    from app.routes.intel import intel

    for i in range(1, 46):
        _item(session, i, f"Exploited thing {i}", NOW - timedelta(hours=i))
    d = intel(session, since="all", org="all", limit=None)
    assert len(d["exploited"]) == 40            # the cap still keeps the paint quick
    assert d["counts"]["exploited"] == 45       # but the count is the real one
    assert d["shown"]["exploited"] == 40


def test_intel_says_when_the_feeds_last_ran(session):
    from app.routes.intel import intel

    d = intel(session, since="all", org="all", limit=None)
    assert d["collected_at"].startswith(str((NOW - timedelta(hours=3)).date()))


def test_the_page_says_nothing_collected_is_not_quiet():
    page = (ROOT / "app/templates/intel.html").read_text(encoding="utf-8")
    assert "Run the refresh before reading this as quiet" in page
    assert "showing ${num(d.shown[name])}" in page


# ------------------------------------------------------------------ Supply chain

def test_microsoft_is_not_an_office_365_alias():
    assert supplier_aliases("Office 365", ["microsoft 365", "microsoft"]) == ["Office 365", "microsoft 365"]
    # The generic word stays when it IS the supplier.
    assert supplier_aliases("Microsoft", ["microsoft"]) == ["Microsoft", "microsoft"]


def test_supplier_states_cover_thirty_days_only(session):
    from app.routes.vendors import vendor_matches, vendors

    session.add(Vendor(id=1, name="Acme", aliases=["acme"], tier=1, active=True))
    session.add(Vendor(id=2, name="Office 365", aliases=["o365"], tier=1, active=True))
    for i, age in enumerate((2, 5, 9, 400), start=1):
        _item(session, i, f"Acme item {i}", NOW - timedelta(days=age))
        session.add(VendorMatch(item_id=i, vendor_id=1, matched_on="acme",
                                in_published_text=True, created_at=NOW))
    # An old match on the generic alias no longer counts for anyone.
    _item(session, 9, "Microsoft Patch Tuesday", NOW - timedelta(days=1))
    session.add(VendorMatch(item_id=9, vendor_id=2, matched_on="microsoft",
                            in_published_text=True, created_at=NOW))
    session.flush()

    rows = {r["name"]: r for r in vendors(session)["vendors"]}
    assert rows["Acme"]["matches"] == 3 and rows["Acme"]["matches_all_time"] == 4
    assert rows["Acme"]["state"] == "matched" and "30d" in rows["Acme"]["state_label"]
    assert rows["Office 365"]["matches"] == 0 and rows["Office 365"]["state"] == "quiet"
    m = vendor_matches("Acme", session)
    assert m["total"] == 4 and m["matches"][0]["title"] == "Acme item 1"


# ------------------------------------------------------------------ AI threats

def test_seeded_demo_referrals_are_not_shown(session):
    from app.routes.ai import referrals
    from seed.mock_assets import SEEDED_REFERRALS

    session.add(Referral(title=SEEDED_REFERRALS[0][0], team="Legal + Product", state="open", raised_at=NOW))
    session.add(Referral(title="A real one", team="Platform Ops", state="open", raised_at=NOW))
    session.flush()
    assert [r["title"] for r in referrals(session)] == ["A real one"]


def test_the_ai_lane_names_its_cap(session):
    from app.routes.ai import live_total

    for i in range(1, 4):
        _item(session, i, f"AI item {i}", NOW, lane="ai_intel", disposition=Disposition.FILED.value)
    assert live_total(session)["total"] == 3
    page = (ROOT / "app/templates/ai.html").read_text(encoding="utf-8")
    assert "highest-scoring of" in page


# ------------------------------------------------------------------ text

def test_shorten_cuts_at_a_word_and_says_so():
    out = shorten("Remote code execution in the print spooler service lets an attacker", 40)
    assert out.endswith("…") and len(out) <= 40 and not out[:-1].endswith(" ")
    assert out[:-1] in "Remote code execution in the print spooler service"
    assert shorten("short", 40) == "short"


def test_the_kernel_opener_is_dropped():
    s = clean_summary("In the Linux kernel, the following vulnerability has been resolved: tcp: fix a race.")
    assert s == "tcp: fix a race."


# ------------------------------------------------------------------ 404

@pytest.fixture
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_a_missing_page_is_a_page_in_the_shell(client):
    r = client.get("/no-such-page", headers={"Accept": "text/html"})
    assert r.status_code == 404
    assert "Page not found" in r.text and "nx-title" in r.text and "/collection" in r.text


def test_a_missing_api_path_is_still_json(client):
    r = client.get("/api/no-such-thing", headers={"Accept": "text/html"})
    assert r.status_code == 404 and r.json() == {"detail": "Not Found"}
