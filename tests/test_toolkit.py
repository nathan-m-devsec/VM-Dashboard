"""The share card (app/routes/toolkit.py) and the tool overlap
(static/toolkit.js): what each says, and what it will not claim."""
from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Asset, Cve, Finding, KevEntry
from app.routes.toolkit import cve_card, cve_card_api

ROOT = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 20)
SEEN = datetime(2026, 12, 13, 21)


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Asset(hostname="edi-uk-0001", vendor="Example", product="Widget", version="1.0", plane="corporate",
                    site="Site A", source_system="rapid7"))
        s.add(Cve(cve_id="CVE-2026-1", vendor="Example", product="Widget", description="A flaw. More."))
        s.add(Finding(cve_id="CVE-2026-1", plane="corporate", confidence="vulnerable", state="open", asset_count=1,
                      first_seen=SEEN, last_seen=SEEN))
        s.flush()
        yield s


def test_the_share_card_says_what_is_not_known_and_names_no_machine(session):
    session.add(KevEntry(cve_id="CVE-2026-1", date_added=date(2026, 12, 1), source="cisa", known_ransomware=True))
    session.flush()
    card = cve_card(session, "CVE-2026-1", today=TODAY)
    assert card["exploited"] and card["ransomware"] and card["checked"] == "2026-12-13"
    assert card["due"] is card["days_left"] is card["epss"] is None
    assert "edi-uk" not in json.dumps(card)


def test_the_share_card_counts_days_past_the_deadline(session):
    session.add(KevEntry(cve_id="CVE-2026-1", date_added=date(2026, 12, 1), due_date=date(2026, 12, 10), source="cisa"))
    session.flush()
    assert cve_card(session, "CVE-2026-1", today=TODAY)["days_left"] == -10


def test_a_cve_not_held_here_has_no_card(session):
    assert cve_card_api("cve-2026-1", session)["cve_id"] == "CVE-2026-1"
    with pytest.raises(HTTPException) as err:
        cve_card_api("CVE-2026-404", session)
    assert err.value.status_code == 404


def test_the_demo_writer_refuses_to_run_elsewhere():
    assert "if not HOME_DEMO" in (ROOT / "seed" / "tool_coverage_demo.py").read_text(encoding="utf-8")


def test_a_tool_not_read_is_left_out_of_the_overlap_never_counted_as_missing():
    js = (ROOT / "app" / "static" / "toolkit.js").read_text(encoding="utf-8")
    assert "tools.filter((t) => t.read() && t.has(row))" in js and "Not read, so left out" in js
