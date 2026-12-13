"""The page for intel that carries no CVE.

Three lanes collect it - `situational`, `general_news` and `malicious_package`.
The first two had nowhere to show an item individually: one row on the wall's
caught tile, and a number on the Intake page. That did not matter while both lanes only filed.
It started mattering when the gates began RAISING things: "Critical Gitea RCE
Actively Exploited" and "Attackers Exploit Two SonicWall SMA 1000 Zero-Days"
were correctly marked urgent and then displayed nowhere, with `in_queue=0`.

The dropped block is on this page for a specific reason, and it is general news
ONLY -- which is narrower than "the lanes that may drop" now that
malicious_package drops too. On the old surfaces a RESCUED news item left the
Intake dropped list and appeared on no other, so being saved made it harder to
see; its drops therefore sit beside what it kept. A dropped malicious package is
not an editorial judgement anyone would want to overturn -- it is "nothing here
pulls this" -- so it stays on Intake as part of the day's count.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Disposition, Item, ItemDisposition, Source
from app.routes.intel import INTEL_LANES, _why, intel

# Relative, not a fixed date. These fixtures used to be pinned to 2026-09-09,
# which was harmless only while the page had no date range: the moment one
# existed, every fixture item would have aged out of the default window and the
# suite would have started failing on the calendar rather than on the code.
NOW = datetime.now(timezone.utc).replace(tzinfo=None)
LAST_WEEK = NOW - timedelta(days=3)
LAST_YEAR = NOW - timedelta(days=200)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'intel.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Source(id=1, name="BleepingComputer", lane="general_news", kind="rss",
                     url="https://example.invalid/f", auth_kind="none", enabled=True))
        s.add(Source(id=2, name="CISA advisories", lane="situational", kind="rss",
                     url="https://example.invalid/c", auth_kind="none", enabled=True))
        s.add(Source(id=3, name="GitHub Advisory DB - malicious packages",
                     lane="malicious_package", kind="api",
                     url="https://example.invalid/g", auth_kind="token_optional",
                     enabled=True))
        s.flush()
        yield s


def add(s, item_id, title, lane, disposition, reason="", score=0.5, source_id=1,
        cve_id=None, published=None):
    s.add(Item(id=item_id, source_id=source_id, external_id=f"x{item_id}",
               title=title, summary="", url=f"https://example.invalid/{item_id}",
               published_at=NOW if published is None else published,
               collected_at=NOW, content_hash=f"h{item_id}",
               cve_id=cve_id))
    s.add(ItemDisposition(item_id=item_id, lane=lane, disposition=disposition,
                          reason=reason, score=score, decided_at=NOW))
    s.flush()


# ------------------------------------------------------------- the blocks

def test_raised_items_are_the_first_block(session):
    add(session, 1, "Critical Gitea RCE Actively Exploited", "general_news",
        Disposition.ACTIONED.value, "Relevance 0.70 - actively exploited", 0.7)
    add(session, 2, "Annual threat report", "situational",
        Disposition.FILED.value, "Situational awareness", 0.2, source_id=2)

    out = intel(session)
    assert [r["title"] for r in out["exploited"]] == ["Critical Gitea RCE Actively Exploited"]
    assert [r["title"] for r in out["watching"]] == ["Annual threat report"]


def test_every_intel_lane_appears(session):
    """Asserted against INTEL_LANES itself, so adding a lane to the tuple
    without giving it a row here fails rather than passing vacuously."""
    add(session, 1, "news item", "general_news", Disposition.ACTIONED.value, score=0.7)
    add(session, 2, "cisa item", "situational", Disposition.ACTIONED.value,
        score=0.95, source_id=2)
    add(session, 3, "left-pad: malicious package", "malicious_package",
        Disposition.ACTIONED.value, reason="We pull 1 package(s) matching this "
        "malicious package: left-pad", score=1.0, source_id=3)
    lanes = {r["lane_key"] for r in intel(session)["exploited"]}
    assert lanes == set(INTEL_LANES)


def test_a_malicious_package_we_pull_counts_as_estate_relevant(session):
    """The gate writes "We pull ...", not "estate runs ...". Before _is_org knew
    that phrasing, the most estate-specific row the board can produce sorted
    below a story that merely mentions a vendor we run -- and the "Acme only"
    filter hid it completely."""
    add(session, 1, "left-pad: malicious package", "malicious_package",
        Disposition.ACTIONED.value, reason="We pull 1 package(s) matching this "
        "malicious package: left-pad", score=1.0, source_id=3)
    rows = intel(session, org="only")["exploited"]
    assert [r["title"] for r in rows] == ["left-pad: malicious package"]
    assert rows[0]["org"] is True


def test_the_packages_we_pull_become_the_evidence_chips(session):
    """Every other row on this page shows WHY it is there without being opened.
    The malicious-package row arrived with no chips at all -- the one row whose
    evidence is a concrete list of things we ship was the only one that could
    not say what they were."""
    add(session, 1, "lodash: malicious code", "malicious_package",
        Disposition.ACTIONED.value, reason="We pull 2 package(s) matching this "
        "malicious package: @types/lodash, lodash", score=1.0, source_id=3)
    assert intel(session)["exploited"][0]["why"] == ["@types/lodash", "lodash"]


def test_the_other_reason_phrasings_still_produce_their_own_chips(session):
    """The new pattern must not shadow the ones already there."""
    assert _why("Reported as being exploited now - matched 'zero-day'") == ["zero-day"]
    assert _why("Relevance 0.85 - estate runs Citrix") == ["estate runs Citrix"]


def test_dropped_malicious_packages_stay_off_this_page(session):
    """~100 a day that nobody pulls would bury the news block they would share."""
    add(session, 1, "nobody-pulls-this", "malicious_package",
        Disposition.DROPPED.value, reason="Known-malicious package, but no "
        "project in the dependency inventory pulls anything matching it",
        score=0.1, source_id=3)
    assert intel(session)["dropped"] == []


def test_the_worst_is_first(session):
    add(session, 1, "lower", "general_news", Disposition.ACTIONED.value, score=0.70)
    add(session, 2, "higher", "situational", Disposition.ACTIONED.value,
        score=0.95, source_id=2)
    assert [r["title"] for r in intel(session)["exploited"]] == ["higher", "lower"]


# ------------------------------------------------- what belongs in dropped

def test_only_items_no_lane_kept_are_shown_as_dropped(session):
    """An item the watchlist filed is not a dropped item - it is a filed item
    that general news happened to score low."""
    add(session, 1, "kept by another lane", "general_news",
        Disposition.DROPPED.value, "relevance 0.25", 0.25)
    session.add(ItemDisposition(item_id=1, lane="watchlist",
                                disposition=Disposition.FILED.value,
                                reason="names Okta", score=0.6, decided_at=NOW))
    add(session, 2, "nothing kept this", "general_news",
        Disposition.DROPPED.value, "relevance 0.20", 0.2)
    session.flush()

    assert [r["title"] for r in intel(session)["dropped"]] == ["nothing kept this"]


def test_situational_drops_are_not_shown_because_it_cannot_drop(session):
    """If one ever appears, the lane contract has been broken elsewhere and the
    Intake page is where that argument belongs."""
    add(session, 1, "impossible", "situational", Disposition.DROPPED.value,
        score=0.1, source_id=2)
    assert intel(session)["dropped"] == []


def test_counts_match_the_blocks(session):
    add(session, 1, "a", "general_news", Disposition.ACTIONED.value, score=0.8)
    add(session, 2, "b", "situational", Disposition.FILED.value, score=0.2, source_id=2)
    add(session, 3, "c", "general_news", Disposition.DROPPED.value, score=0.1)
    out = intel(session)
    assert out["counts"] == {"exploited": 1, "watching": 1, "dropped": 1,
                             "exploited_org": 0, "org": 0,
                             # The vendor-advisory block: none in this fixture.
                             "vendor": 0, "vendor_exploited": 0}


def test_an_empty_board_returns_empty_blocks(session):
    out = intel(session)
    assert out["exploited"] == [] and out["watching"] == [] and out["dropped"] == []


# --------------------------------------------------------- the why chips

@pytest.mark.parametrize("reason,expected", [
    ("Reported as being exploited now - matched 'active exploitation'. No CVE required",
     "active exploitation"),
    ("Relevance 0.85 - carries CVE-1, leveraged in attacks, estate runs Citrix",
     "estate runs Citrix"),
    ("Relevance 0.70 - credential, names AWS", "names AWS"),
])
def test_the_evidence_is_pulled_out_of_the_gate_reason(reason, expected):
    """A reader should see WHY a row is here without opening the item."""
    assert expected in _why(reason)


def test_a_reason_with_no_evidence_yields_no_chips(session):
    assert _why("Situational awareness - no drop rule on this lane") == []
    assert _why(None) == []


def test_chips_are_capped_so_a_row_stays_readable():
    busy = ("Relevance 1.00 - carries CVE-1, actively exploited, zero-day, "
            "ransomware, breach, compromise, supply chain, estate runs Cisco, "
            "names Okta")
    assert len(_why(busy)) <= 4


def test_a_cve_is_carried_but_is_not_why_the_row_is_here(session):
    """An item here may happen to name a CVE. That is not what put it on this
    page, so it does not get a column."""
    add(session, 1, "Gitea RCE", "general_news", Disposition.ACTIONED.value,
        "Relevance 0.70 - carries CVE-2026-60004, actively exploited", 0.7,
        cve_id="CVE-2026-60004")
    row = intel(session)["exploited"][0]
    assert row["cve_id"] == "CVE-2026-60004"
    assert "CVE" not in " ".join(row["why"])


# --------------------------------------------------- Acme-relevant goes first

def test_org_relevant_rows_sort_above_the_rest(session):
    """"We run this" is the difference between something to act on and
    something to be aware of, so it decides the order - not the raw score."""
    add(session, 1, "SonicWall zero-day exploited", "situational",
        Disposition.ACTIONED.value,
        "Reported as being exploited now - matched 'zero-day'", 0.85, source_id=2)
    add(session, 2, "Cisco flaw exploited", "situational",
        Disposition.ACTIONED.value,
        "Reported as being exploited now - matched 'zero-day', estate runs Cisco",
        0.95, source_id=2)

    titles = [r["title"] for r in intel(session)["exploited"]]
    assert titles == ["Cisco flaw exploited", "SonicWall zero-day exploited"]


def test_org_wins_even_when_the_other_row_scored_higher(session):
    """Explicit ordering, not a score coincidence."""
    add(session, 1, "high score, nothing of ours", "general_news",
        Disposition.ACTIONED.value, "Relevance 0.99 - actively exploited", 0.99)
    add(session, 2, "lower score, names ours", "general_news",
        Disposition.ACTIONED.value, "Relevance 0.70 - estate runs Cisco", 0.70)

    assert intel(session)["exploited"][0]["title"] == "lower score, names ours"


@pytest.mark.parametrize("reason,expected", [
    ("Relevance 0.70 - carries CVE-1, estate runs Cisco", True),
    ("Relevance 0.70 - credential, names AWS", True),
    ("Reported as being exploited now - matched 'zero-day'", False),
    ("Situational awareness - no drop rule on this lane", False),
    (None, False),
])
def test_the_org_flag_reads_the_gate_rather_than_recomputing(reason, expected):
    """Read back from the reason the gate wrote, so the page cannot disagree
    with the decision that put the row there."""
    from app.routes.intel import _is_org
    assert _is_org(reason) is expected


def test_the_counts_report_how_much_is_ours(session):
    add(session, 1, "ours", "general_news", Disposition.ACTIONED.value,
        "Relevance 0.70 - estate runs Cisco", 0.7)
    add(session, 2, "theirs", "general_news", Disposition.ACTIONED.value,
        "Relevance 0.70 - actively exploited", 0.7)
    add(session, 3, "ours, filed", "situational", Disposition.FILED.value,
        "Situational awareness - estate runs Citrix", 0.45, source_id=2)

    counts = intel(session)["counts"]
    assert counts["exploited_org"] == 1
    assert counts["org"] == 2


# ------------------------------------------------------- the two page filters

def test_the_endpoint_answers_for_all_time_unless_asked_otherwise(session):
    """The PAGE opens on today. The endpoint must not, because an
    unparameterised call would then quietly answer for a week."""
    add(session, 1, "old exploitation story", "general_news",
        Disposition.ACTIONED.value, "Relevance 0.70 - actively exploited", 0.7,
        published=LAST_YEAR)
    assert intel(session)["since"] == "all"
    assert len(intel(session)["exploited"]) == 1


def test_the_range_narrows_the_blocks(session):
    add(session, 1, "this week", "general_news", Disposition.ACTIONED.value,
        score=0.7, published=LAST_WEEK)
    add(session, 2, "months ago", "general_news", Disposition.ACTIONED.value,
        score=0.9, published=LAST_YEAR)

    out = intel(session, since="7d")
    assert [r["title"] for r in out["exploited"]] == ["this week"]
    assert out["hidden"]["exploited"] == {"range": 1, "org": 0, "cap": 0, "total": 2}


def test_an_undated_item_survives_every_range(session):
    """The same rule `published_since` applies. A feed that omits the field is
    not evidence that the story is old, and this is the page whose whole point
    is not losing things."""
    add(session, 1, "no date on this feed", "general_news",
        Disposition.ACTIONED.value, score=0.7, published=None)
    session.query(Item).filter(Item.id == 1).update({"published_at": None})
    session.flush()

    for key in ("today", "7d", "30d", "all"):
        assert len(intel(session, since=key)["exploited"]) == 1, key


def test_org_only_keeps_just_the_rows_that_name_something_we_run(session):
    add(session, 1, "Cisco flaw exploited", "general_news",
        Disposition.ACTIONED.value, "Relevance 0.70 - estate runs Cisco", 0.7)
    add(session, 2, "SonicWall flaw exploited", "general_news",
        Disposition.ACTIONED.value, "Relevance 0.99 - actively exploited", 0.99)

    out = intel(session, org="only")
    assert out["org_only"] is True
    assert [r["title"] for r in out["exploited"]] == ["Cisco flaw exploited"]
    assert out["hidden"]["exploited"]["org"] == 1


def test_org_only_uses_the_same_flag_the_page_badges(session):
    """One definition. If the filter and the badge could disagree, "Acme only"
    would hide a row wearing an Acme badge."""
    add(session, 1, "names a sub-processor", "situational",
        Disposition.FILED.value, "Situational awareness - names Okta", 0.45,
        source_id=2)
    shown = intel(session, org="only")["watching"]
    assert len(shown) == 1 and shown[0]["org"] is True


def test_the_filters_run_before_the_cap_not_after_it(session):
    """The reason both filters are server-side.

    Sixty higher-scoring rows fill the Watching cap exactly, and the one row
    naming something we run scores below all of them. Filtering the RESPONSE
    would return nothing - the cap would have thrown it away first - so "Acme
    only" would report an empty page on a day with an Acme item on it.
    """
    for n in range(1, 61):
        add(session, n, f"noise {n}", "general_news", Disposition.FILED.value,
            "Relevance 0.34 - software vendor", 0.34)
    add(session, 99, "Cisco advisory", "general_news", Disposition.FILED.value,
        "Relevance 0.30 - estate runs Cisco", 0.30)

    everything = intel(session)
    assert len(everything["watching"]) == 60
    # It is on the page at all only because Acme sorts above score.
    assert everything["watching"][0]["title"] == "Cisco advisory"

    only = intel(session, org="only")
    assert [r["title"] for r in only["watching"]] == ["Cisco advisory"]
    assert only["hidden"]["watching"] == {"range": 0, "org": 60, "cap": 0,
                                          "total": 61}


def test_what_the_cap_hides_is_counted(session):
    """A capped block that does not say so reads as the whole picture."""
    for n in range(1, 46):
        add(session, n, f"raised {n}", "general_news",
            Disposition.ACTIONED.value, "Relevance 0.70 - actively exploited", 0.7)
    out = intel(session)
    assert len(out["exploited"]) == 40
    assert out["hidden"]["exploited"]["cap"] == 5


def test_every_hidden_row_is_accounted_for(session):
    """range + org + cap + shown = total, for each block. The arithmetic is the
    guarantee that a filter cannot lose a row without reporting it."""
    add(session, 1, "old, ours", "general_news", Disposition.ACTIONED.value,
        "Relevance 0.70 - estate runs Cisco", 0.7, published=LAST_YEAR)
    add(session, 2, "recent, ours", "general_news", Disposition.ACTIONED.value,
        "Relevance 0.70 - estate runs Citrix", 0.7)
    add(session, 3, "recent, theirs", "general_news", Disposition.ACTIONED.value,
        "Relevance 0.70 - actively exploited", 0.7)

    out = intel(session, since="7d", org="only")
    h = out["hidden"]["exploited"]
    assert h["range"] + h["org"] + h["cap"] + len(out["exploited"]) == h["total"]
    assert [r["title"] for r in out["exploited"]] == ["recent, ours"]


def test_the_dropped_block_takes_the_filters_too(session):
    add(session, 1, "old drop", "general_news", Disposition.DROPPED.value,
        "relevance 0.20", 0.2, published=LAST_YEAR)
    add(session, 2, "recent drop", "general_news", Disposition.DROPPED.value,
        "relevance 0.20", 0.2)

    out = intel(session, since="7d")
    assert [r["title"] for r in out["dropped"]] == ["recent drop"]
    assert out["hidden"]["dropped"]["range"] == 1


def test_the_offered_ranges_are_the_shared_ones(session):
    """The page must not offer a window the filter cannot honour."""
    from app.core.timerange import TIME_RANGES
    assert intel(session)["ranges"] == list(TIME_RANGES)


@pytest.mark.parametrize("value,expected", [
    ("only", True), ("1", True), ("true", True),
    ("all", False), ("", False), (None, False), ("nonsense", False),
])
def test_anything_but_an_explicit_yes_shows_everything(session, value, expected):
    """A filter that fails ON would hide intel because a query string was
    malformed. It fails OFF."""
    assert intel(session, org=value)["org_only"] is expected


def test_an_unknown_range_falls_back_rather_than_erroring(session):
    add(session, 1, "something", "general_news", Disposition.ACTIONED.value,
        score=0.7, published=LAST_YEAR)
    assert intel(session, since="last-tuesday")["since"] == "all"
    assert len(intel(session, since="last-tuesday")["exploited"]) == 1


def test_the_estate_chip_stops_at_the_sentence_end():
    """The reason runs on past the vendor -- "estate runs Citrix. No CVE
    required and none assumed" -- and the chip took all of it."""
    assert _why("Exploited now - estate runs Citrix. No CVE required and none assumed") \
        == ["estate runs Citrix"]


def test_a_vendor_name_with_a_dot_survives():
    assert "estate runs Node.js" in _why("Relevance 0.8 - estate runs Node.js, carries CVE-1")


def test_a_reason_the_old_pattern_could_not_match_still_gets_its_chip():
    """Text after the vendor with a character outside the class stopped the
    lazy group reaching a comma or the end, so the chip vanished entirely."""
    assert "estate runs Fortinet" in _why("estate runs Fortinet. (FortiOS) exploited")


def test_the_page_opens_on_today():
    """The Intel page is read each morning for what is new, so it opens on today."""
    from pathlib import Path

    page = (Path(__file__).resolve().parents[1] / "app" / "templates" / "intel.html").read_text(
        encoding="utf-8")
    assert "let SINCE = 'today';" in page
    assert '<button aria-pressed="true"  data-since="today">' in page
