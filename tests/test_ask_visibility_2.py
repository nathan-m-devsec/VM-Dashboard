"""What the AI can see, part 2: the supplier watchlist, the AI
threats page and the software register's verdicts.

Before this the AI could not answer "is Chrome allowed on servers?", "which
suppliers have been in the news?" or "what's on the AI threats page?", though
each is on a page of the dashboard. Pinned here: each tool returns what its
page shows; a verdict from the baseline job is marked automated; a
dependency's host list never leaves the server; the watchlist never claims a
breach. No test here talks to OpenAI.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import ask_tools, brief_facts as bf
from app.db import Base
from app.models import (Asset, Item, ItemDisposition, Referral, SoftwareClassification,
                        SoftwareDependency, Source, Vendor, VendorMatch)

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


class FakeCache:
    def load(self, name):
        return (None, None)


def asset(host, vendor, product, os_release="Microsoft Windows Server 2022"):
    return Asset(hostname=host, site="UK", plane="corporate", vendor=vendor, product=product,
                 version="1.0", source_system="rapid7", last_scanned_at=NOW, agent_present=True,
                 credentialed_scan=True, os_release=os_release)


@pytest.fixture
def box(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'v2.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    s.add_all([asset("DEMO-DC-DB-01", "Google", "Chrome"), asset("DEMO-DC-DB-02", "Google", "Chrome"),
               asset("DEMO-DC-DB-01", "7-Zip", "7-Zip"),
               asset("ACMEUK-LAP-DEMO-101", "Valve Corporation", "Steam", "Microsoft Windows 11")])
    s.add(SoftwareClassification(vendor_key="google", product_key="chrome", vendor="Google",
                                 product="Chrome", host_kind="server", verdict="questionable",
                                 reason="Only NiFi needs it", decided_by="Alex Analyst",
                                 decided_at=datetime(2026, 10, 1)))
    s.add(SoftwareClassification(vendor_key="7zip", product_key="7zip", vendor="7-Zip",
                                 product="7-Zip", host_kind="all", verdict="acceptable",
                                 decided_by="baseline (automated)", decided_at=datetime(2026, 9, 30)))
    s.add(SoftwareDependency(vendor_key="google", product_key="chrome", vendor="Google",
                             product="Chrome", required_by="Apache NiFi", note="UI tests",
                             host_list=["demo-dc-db-01"], recorded_by="Alex Analyst"))
    src = Source(name="BleepingComputer", lane="general_news", kind="rss", url="https://x")
    s.add(src)
    s.flush()
    news = Item(source_id=src.id, external_id="n1", content_hash="h", url="https://x/1",
                title="Okta support system breached", published_at=NOW)
    ai = Item(source_id=src.id, external_id="n2", content_hash="h2", url="https://x/2",
              title="Prompt injection hits coding agents", summary="Agents read poisoned READMEs.",
              published_at=NOW)
    s.add_all([news, ai])
    s.flush()
    s.add(ItemDisposition(item_id=ai.id, lane="ai_intel", disposition="filed",
                          reason="AI lane", score=0.5))
    okta = Vendor(name="Okta", aliases=["okta"], tier=1, touches="Staff SSO",
                  owner_team="IT", category="saas")
    quiet = Vendor(name="Zendesk", aliases=["zendesk"], tier=3, touches="Support desk")
    s.add_all([okta, quiet])
    s.flush()
    s.add(VendorMatch(item_id=news.id, vendor_id=okta.id, matched_on="Okta"))
    s.add(Referral(title="Review Copilot data access", team="IT", state="no_response",
                   raised_at=NOW))
    s.commit()
    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache(), {}))
    tb = ask_tools.Toolbox(s, bf.Pack(send_real_names=False))
    tb._found, tb.sweep_at = {}, None
    yield tb
    s.close()


def section(box, tool, args, name):
    box.run(tool, args)
    return box.pack.sections[name]


def test_software_decisions_lists_the_teams_verdicts(box):
    sec = section(box, "software_decisions", {"text": "", "verdict": "any"}, "software_decisions")
    chrome, zip_ = sec["items"]                       # a person's decision first
    assert chrome["product"] == "Chrome"
    assert chrome["team_verdicts"]["server"]["verdict"] == "questionable"
    assert chrome["team_verdicts"]["server"]["decided_by"] == "Alex Analyst"
    assert chrome["dependencies"][0]["required_by"] == "Apache NiFi"
    assert chrome["dependencies"][0]["applies_to"] == "named hosts"
    assert zip_["team_verdicts"]["all"]["automated"] is True
    assert sec["verdicts_by_people"] == {"questionable": 1}


def test_a_verdict_filter_and_text_narrow_it(box):
    sec = section(box, "software_decisions", {"text": "zip", "verdict": "questionable"},
                  "software_decisions")
    assert sec["items"] == []


def test_search_software_carries_the_verdict_too(box):
    sec = section(box, "search_software", {"text": "steam"}, "software_search")
    assert sec["items"][0]["team_verdicts"] == "not reviewed"


def test_no_hostname_leaves_from_a_dependency(box):
    box.run("software_decisions", {"text": "chrome"})
    box.run("search_software", {"text": "chrome"})
    blob = json.dumps(box.pack.sections, default=str).lower()
    assert "demo-dc-db" not in blob and "acmeuk" not in blob


def test_the_watchlist_says_who_feeds_named_never_a_breach(box):
    sec = section(box, "supplier_watchlist", {"text": ""}, "supplier_watchlist")
    assert [i["supplier"] for i in sec["items"]] == ["Okta"]          # quiet ones left out
    okta = sec["items"][0]
    assert okta["named_in"][0]["title"] == "Okta support system breached"
    assert "never that the supplier was breached" in sec["about"]
    assert sec["suppliers_on_watchlist"] == 2


def test_a_named_supplier_is_found_even_when_quiet(box):
    sec = section(box, "supplier_watchlist", {"text": "zendesk"}, "supplier_watchlist")
    assert sec["items"][0]["feed_items_naming_it"] == 0


def test_the_ai_threats_page_in_parts(box):
    sec = section(box, "ai_threats", {"part": "all"}, "ai_threats")
    kinds = {i["kind"] for i in sec["items"]}
    assert kinds == {"AI attack vector (curated)", "AI security incident (curated)",
                     "AI news collected", "referral to another team"}
    assert not any("<b>" in json.dumps(i) for i in sec["items"])
    referral = next(i for i in sec["items"] if i["kind"] == "referral to another team")
    assert referral["state"] == "No response"


def test_the_ai_is_told_when_to_use_them():
    from app.core.ask_ai import SYSTEM

    for tool in ("supplier_watchlist", "ai_threats", "software_decisions"):
        assert tool in ask_tools.NAMES and tool in SYSTEM
