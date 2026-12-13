"""Tracked events: one flaw followed across every source, with
the team's notes. See app/core/tracked_events.py."""
from __future__ import annotations

import itertools
from datetime import date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core import tracked_events as te
from app.db import Base
from app.jobs import retention
from app.models import (Cve, EpssScore, ExternalVerdict, Finding, Item, ItemCve, KevEntry, Source,
                        TrackedAiCheck, TrackedDevelopment, TrackedEvent, TrackedNote)

NOW = datetime(2026, 11, 14, 17, 0)
CVE = "CVE-2026-111497"


@pytest.fixture
def session(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    monkeypatch.setattr(te, "_who", lambda: ("alice@example.com", "alice"))
    monkeypatch.setattr(te, "configured", lambda: False)
    # Items are dated from NOW, and create() looks back LOOKBACK_DAYS on the
    # module clock: on the real clock they would age out as the calendar
    # moves on. The module's clock starts at NOW and ticks a second
    # per read, so "seen, then something new" still orders as it would.
    tick = itertools.count()
    monkeypatch.setattr(te, "_utcnow", lambda: NOW + timedelta(seconds=next(tick)))
    with Session(engine) as s:
        s.add_all([Source(id=1, name="BleepingComputer", lane="general_news", kind="rss", url="https://b"),
                   Source(id=2, name="The Hacker News", lane="general_news", kind="rss", url="https://t"),
                   Source(id=3, name="SecurityWeek", lane="general_news", kind="rss", url="https://s"),
                   Source(id=4, name="NVD", lane="vendor_advisory", kind="api", url="https://n"),
                   Source(id=5, name="Microsoft MSRC", lane="vendor_advisory", kind="api", url="https://m")])
        s.add(Cve(cve_id=CVE, published_at=NOW - timedelta(days=20), cvss_score=9.8,
                  product="brotli", description="Brotli decompression overflow."))
        s.flush()
        yield s


def _item(s, ext, title, source=1, cve=None, days_ago=1, summary=None, listed=()):
    i = Item(source_id=source, external_id=ext, title=title, summary=summary, content_hash=ext,
             url=f"https://example.com/{ext}", published_at=NOW - timedelta(days=days_ago),
             collected_at=NOW - timedelta(days=days_ago), cve_id=cve)
    s.add(i)
    s.flush()
    for c in listed:
        s.add(ItemCve(item_id=i.id, cve_id=c))
    return i


# ------------------------------------------------------------------ notes


def test_ticket_refs_are_picked_out_of_a_note_but_cve_ids_are_not():
    assert te.tickets_in("Raised to Workplace IT #INC123456, CHG-7781 and #workplace-it; RITM0012345") == [
        "#INC123456", "CHG-7781", "#workplace-it", "RITM0012345"]
    assert te.tickets_in("see #CVE-2026-111497 and email@host#frag") == []
    assert te.tickets_in("#INC123456 then #inc123456 again") == ["#INC123456"]


def test_notes_are_kept_and_only_their_author_can_change_them(session, monkeypatch):
    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE.lower()}])
    out = te.add_note(session, ev["id"], "Raised to Workplace IT #INC123456")
    note = next(r for r in out["timeline"] if r["type"] == "note")
    assert note["tickets"] == ["#INC123456"] and note["mine"]

    monkeypatch.setattr(te, "_who", lambda: ("bob@example.com", "bob"))
    with pytest.raises(te.TrackedError) as exc:
        te.edit_note(session, ev["id"], note["id"], "changed")
    assert exc.value.status == 403

    monkeypatch.setattr(te, "_who", lambda: ("alice@example.com", "alice"))
    te.edit_note(session, ev["id"], note["id"], "Raised to Workplace IT #INC123456, patched CHG-1001")
    assert te.search_tickets(session, "chg-1001")[0]["event_id"] == ev["id"]
    te.delete_note(session, ev["id"], note["id"])
    row = session.get(TrackedNote, note["id"])
    assert row.deleted_at is not None and row.text      # hidden, not erased
    assert not [r for r in te.detail(session, ev["id"])["timeline"] if r["type"] == "note"]
    assert te.search_tickets(session, "INC123456") == []


def test_bad_anchors_are_refused_not_dropped(session):
    with pytest.raises(te.TrackedError):
        te.create(session, "x", [{"kind": "cve", "value": "Brotli"}])
    with pytest.raises(te.TrackedError):
        te.create(session, "", [{"kind": "alias", "value": "HTTP2Shell"}])
    assert session.execute(select(TrackedEvent)).first() is None


# ------------------------------------------------------------------ gathering


def test_gathers_articles_by_cve_records_and_exposure(session, monkeypatch):
    _item(session, "a", "Brotli flaw patched", cve=CVE)
    _item(session, "b", "Microsoft ships emergency .NET patches", source=5, listed=[CVE])
    _item(session, "c", "Unrelated story", cve="CVE-2026-1")
    _item(session, "old", "Ancient", cve=CVE, days_ago=200)
    session.add(KevEntry(cve_id=CVE, source="cisa", date_added=date(2026, 10, 24), known_ransomware=False))
    for d, sc in ((5, 0.04), (4, 0.06), (3, 0.31), (2, 0.33)):
        session.add(EpssScore(cve_id=CVE, as_of_date=NOW.date() - timedelta(days=d), score=sc, percentile=.9))
    session.add_all([Finding(cve_id=CVE, plane="corporate", confidence="vulnerable", asset_count=135),
                     Finding(cve_id=CVE, plane="product", confidence="vulnerable", asset_count=56)])
    session.add_all([ExternalVerdict(source="r7", hostname=h, cve_id=CVE, status="vulnerable")
                     for h in ("A", "a", "B")])
    session.commit()

    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    kinds = sorted(r["kind"] for r in ev["timeline"])
    assert kinds == ["advisory", "epss", "exposure", "kev", "news", "nvd"]
    epss = next(r for r in ev["timeline"] if r["kind"] == "epss")
    assert "passed 10%" in epss["title"]       # crossed 10% and jumped 25 points
    assert ev["exposure"]["board_total"] == 191 and ev["exposure"]["rapid7"] == 2

    # A second gather adds nothing; a change in exposure adds one row.
    event = session.get(TrackedEvent, ev["id"])
    assert te.gather(session, event, now=NOW)["added"] == {}
    session.execute(select(Finding).where(Finding.plane == "product")).scalar_one().asset_count = 10
    out = te.gather(session, event, now=NOW + timedelta(days=1))
    assert out["added"] == {"exposure": 1}
    latest = session.execute(select(TrackedDevelopment).where(TrackedDevelopment.kind == "exposure")
                             .order_by(TrackedDevelopment.at.desc())).scalars().first()
    assert "was 191" in latest.title


def test_without_ai_an_alias_counts_only_in_a_title(session):
    _item(session, "t", "HTTP2Shell exploited in the wild")
    _item(session, "s", "Weekly recap", summary="... HTTP2Shell ...")
    _item(session, "p", "HTTP2Shells-are-different")
    ev = te.create(session, "Brotli", [{"kind": "alias", "value": "HTTP2Shell"}])
    titles = [r["title"] for r in ev["timeline"] if r["type"] == "development"]
    assert titles == ["HTTP2Shell exploited in the wild"]


# ------------------------------------------------------------------ AI


def _ai(monkeypatch, replies):
    calls = []

    def respond(prompt, message, max_tokens):
        calls.append(message)
        r = replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(te, "_respond", respond)
    return calls


def test_ai_match_needs_a_verbatim_quote_and_is_asked_once(session, monkeypatch):
    yes = _item(session, "y", "HTTP2Shell: attackers hit Brotli servers",
                summary="Attackers are exploiting the Brotli decompression flaw in HTTP/2 servers.")
    made_up = _item(session, "m", "HTTP2Shell scanning grows", summary="Scanning seen.")
    no = _item(session, "n", "HTTP2Shell is not the same as PolyShell", summary="Different bug.")
    monkeypatch.setattr(te, "configured", lambda: True)     # so create() leaves aliases to the AI
    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE},
                                       {"kind": "alias", "value": "HTTP2Shell"}], )
    event = session.get(TrackedEvent, ev["id"])
    calls = _ai(monkeypatch, [
        {"about": True, "quote": "Attackers are exploiting the Brotli decompression flaw in HTTP/2 servers."},
        {"about": False, "quote": ""},
        {"about": True, "quote": "Scanning for the flaw grew tenfold overnight."},   # not in the article
    ])
    out = te.ai_match(session, [event], cap=10)
    assert out == {"asked": 3, "matched": 1, "failed": 0, "not_asked": 0}
    assert all("hostname" not in c.lower() for c in calls)
    dev = session.execute(select(TrackedDevelopment).where(TrackedDevelopment.item_id == yes.id)).scalar_one()
    assert dev.matched_by == "ai" and dev.quote.startswith("Attackers are exploiting")
    assert session.execute(select(TrackedDevelopment).where(
        TrackedDevelopment.item_id.in_([made_up.id, no.id]))).first() is None
    # Asked once: a second run has nothing to ask.
    assert te.ai_match(session, [event], cap=10)["asked"] == 0


def test_ai_errors_are_retried_then_given_up_and_cap_holds(session, monkeypatch):
    for n in range(4):
        _item(session, f"i{n}", f"HTTP2Shell part {n}")
    ev = te.create(session, "Brotli", [{"kind": "alias", "value": "HTTP2Shell"}])
    # create() with the AI off took the title matches; take them back to test the AI path.
    session.query(TrackedDevelopment).delete()
    session.commit()
    event = session.get(TrackedEvent, ev["id"])
    _ai(monkeypatch, [RuntimeError("boom")] * 20)
    out = te.ai_match(session, [event], cap=2)
    assert out == {"asked": 2, "matched": 0, "failed": 2, "not_asked": 2}
    for _ in range(4):
        te.ai_match(session, [event], cap=10)
    checks = session.execute(select(TrackedAiCheck)).scalars().all()
    assert len(checks) == 4 and all(c.attempts == te.MAX_ATTEMPTS for c in checks)
    assert te.ai_match(session, [event], cap=10)["asked"] == 0


def test_summary_keeps_only_points_quoting_their_article(session, monkeypatch):
    _item(session, "a", "Brotli flaw under attack", cve=CVE,
          summary="CISA added the Brotli flaw to its KEV catalog on Friday.")
    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    event = session.get(TrackedEvent, ev["id"])
    _ai(monkeypatch, [{"headline": "CISA lists the Brotli flaw as exploited.", "points": [
        {"text": "CISA lists it.", "article": 1, "quote": "CISA added the Brotli flaw to its KEV catalog on Friday."},
        {"text": "Invented.", "article": 1, "quote": "Patches are available for every version today."},
        {"text": "Bad index.", "article": 9, "quote": "CISA added the Brotli flaw to its KEV catalog on Friday."},
    ]}])
    assert te.ai_summaries(session, [event], now=NOW) == {"written": 1, "failed": 0}
    assert [p["text"] for p in event.summary["points"]] == ["CISA lists it."]
    # Nothing new since: no second call (the stub would raise IndexError).
    assert te.ai_summaries(session, [event], now=NOW + timedelta(hours=1)) == {"written": 0, "failed": 0}


def test_run_never_raises(session, monkeypatch):
    te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    monkeypatch.setattr(te, "gather", lambda *a, **k: 1 / 0)
    out = te.run(session)
    assert "ZeroDivisionError" in out["problem"]


# ------------------------------------------------------------------ reading


def test_trending_needs_three_news_sources_and_skips_tracked(session):
    for src in (1, 2, 3):
        _item(session, f"x{src}", "Hot bug", source=src, cve="CVE-2026-9999", days_ago=0.5)
    _item(session, "nvd", "record", source=4, cve="CVE-2026-8888", days_ago=0.5)
    for src in (1, 2):
        _item(session, f"y{src}", "Warm bug", source=src, cve="CVE-2026-8888", days_ago=0.5)
    _item(session, "old", "Old", source=3, cve="CVE-2026-9999", days_ago=5)
    session.commit()
    assert [t["cve_id"] for t in te.trending(session, now=NOW)] == ["CVE-2026-9999"]
    te.create(session, "Hot", [{"kind": "cve", "value": "CVE-2026-9999"}])
    assert te.trending(session, now=NOW) == []


def test_new_until_seen_and_closed_events_never_count(session):
    _item(session, "a", "Brotli flaw patched", cve=CVE)
    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    assert te.new_count(session) == 0          # its creator has just seen it all
    event = session.get(TrackedEvent, ev["id"])
    _item(session, "b", "Brotli flaw exploited", cve=CVE, days_ago=0)
    te.gather(session, event)
    session.commit()
    assert te.new_count(session) == 1 and te.wall_summary(session)["first_new"] == ev["id"]
    assert [r["title"] for r in te.detail(session, ev["id"])["timeline"] if r.get("new")] == [
        "Brotli flaw exploited"]
    te.mark_seen(session, ev["id"])
    assert te.new_count(session) == 0
    event.last_development_at = te._utcnow() + timedelta(minutes=1)
    session.commit()
    assert te.new_count(session) == 1
    te.update(session, ev["id"], status="closed")
    assert te.new_count(session) == 0 and te.wall_summary(session) is None


def test_quiet_events_with_no_exposure_suggest_closing(session):
    _item(session, "a", "Old news", cve=CVE, days_ago=30)
    te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    assert te.listing(session, now=NOW)["events"][0]["suggest_close"] is True
    session.add(Finding(cve_id=CVE, plane="corporate", confidence="vulnerable", asset_count=3))
    session.commit()
    assert te.listing(session, now=NOW)["events"][0]["suggest_close"] is False


# ------------------------------------------------------------------ keeping


def test_retention_keeps_items_on_a_timeline(session):
    old = _item(session, "old", "Old Brotli story", cve=CVE, days_ago=400)
    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    session.add(TrackedDevelopment(event_id=ev["id"], key="item:manual", kind="news", at=NOW,
                                   found_at=NOW, title="x", item_id=old.id))
    session.commit()
    retention.prune_items(session, NOW)
    session.commit()
    assert session.get(Item, old.id) is not None


def test_transfer_treats_tracked_notes_as_decisions():
    from app.core import transfer

    tables = {t for t, *_ in transfer.DECISION_TIMES}
    assert {"tracked_event", "tracked_note"} <= tables


# ------------------------------------------------------------------ pages


def test_page_api_and_rail_badge():
    from app.main import app

    with TestClient(app) as c:
        html = c.get("/tracked").text
        assert 'id="tk-main"' in html and "/static/tracked.js?v=" in html
        assert '<a class="nx-link" href="/tracked"' in html
        assert c.get("/api/tracked/badge").json().keys() == {"new"}
        assert c.post("/api/tracked", json={"name": "x", "anchors": []}).status_code in (400, 403)
        assert c.get("/api/tracked/999999").status_code == 404


def test_bundles_and_record_feeds_stay_off_the_timeline(session):
    many = [f"CVE-2026-{n}000" for n in range(1, 6)]
    bundle = _item(session, "rhsa", "RHSA-2026:92510 - Critical - 321 platform package updates",
                   source=5, listed=[CVE, *many])
    named = _item(session, "usn", "USN-8956-1 - Brotli vulnerability", source=5, listed=[CVE, *many])
    _item(session, "nvdrow", "Node.js: buffer overflow in the Brotli decoder", source=4, cve=CVE)
    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE}, {"kind": "alias", "value": "Brotli"}])
    items = {d.item_id for d in session.execute(select(TrackedDevelopment)).scalars() if d.item_id}
    assert items == {named.id} and bundle.id not in items
    assert {r["kind"] for r in ev["timeline"]} == {"advisory", "nvd", "exposure"}


def test_a_quote_with_our_label_on_it_still_counts():
    text = "Brotli flaw\nMicrosoft released emergency .NET security updates to patch it."
    assert te.quote_in("Summary: Microsoft released emergency .NET security updates to patch it.", text)
    assert te.quote_in('"Microsoft released emergency .NET security updates to patch it."', text)
    assert te.quote_in("Microsoft released emergency patches.", text) is None


def test_three_distro_advisories_are_not_a_trend(session):
    for src in (3, 5, 2):
        session.get(Source, src).lane = "vendor_advisory"
    for src in (3, 5, 2):
        _item(session, f"d{src}", "brotli security update", source=src, cve="CVE-2026-7777", days_ago=0.5)
    session.commit()
    assert te.trending(session, now=NOW) == []


# ------------------------------------------------------------------ suggestions


def test_suggest_offers_this_weeks_cves_as_you_type(session):
    _item(session, "a", "Brotli flaw exploited", cve=CVE, days_ago=2)
    _item(session, "b", "Brotli flaw patched", source=2, cve=CVE, days_ago=1)
    _item(session, "old", "Old bug", cve="CVE-2026-111400", days_ago=20)
    session.add(Cve(cve_id="CVE-2026-111455", published_at=NOW - timedelta(days=3), product="zlib"))
    session.add(KevEntry(cve_id=CVE, source="cisa", name="Google Brotli Unchecked Return Value Vulnerability"))
    session.commit()

    by_id = te.suggest(session, "2026-1114", now=NOW)
    assert [o["cve_id"] for o in by_id] == [CVE, "CVE-2026-111455"]     # not the 20-day-old one
    top = by_id[0]
    assert top["name"] == "Google Brotli Unchecked Return Value Vulnerability" and top["kev"]
    assert top["news"] == 2 and top["product"] == "brotli" and top["tracked"] is None
    assert [o["cve_id"] for o in te.suggest(session, "cve-2026-11149", now=NOW)] == [CVE]
    assert [o["cve_id"] for o in te.suggest(session, "brotli", now=NOW)] == [CVE]
    assert [o["cve_id"] for o in te.suggest(session, "zlib", now=NOW)] == ["CVE-2026-111455"]
    # Empty: the week's written-about ones only, not everything published.
    assert [o["cve_id"] for o in te.suggest(session, "", now=NOW)] == [CVE]
    assert te.suggest(session, "zl", now=NOW) == []

    ev = te.create(session, "Brotli", [{"kind": "cve", "value": CVE}])
    assert te.suggest(session, "brotli", now=NOW)[0]["tracked"] == ev["id"]


def test_suggest_route():
    from app.main import app

    with TestClient(app) as c:
        assert c.get("/api/tracked/suggest?q=cve-2026").json().keys() == {"options"}
