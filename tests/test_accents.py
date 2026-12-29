"""The KEV calendar and the spotlight (app/routes/accents.py)."""
from __future__ import annotations

from datetime import date, datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import Action, Confidence, Cve, EpssScore, Finding, KevEntry, Source
from app.routes.accents import kev_calendar, spotlight

TODAY = date(2026, 12, 29)                     # a Tuesday
VULN = Confidence.VULNERABLE.value
UNKNOWN = Confidence.PRESENT_VERSION_UNKNOWN.value


@pytest.fixture
def s():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def kev(s, cve, added=date(2026, 12, 1), **kw):
    s.add(KevEntry(cve_id=cve, date_added=added, **kw))


def finding(s, cve, plane="corporate", confidence=VULN, state="open", hosts=1, score=0.0):
    f = Finding(cve_id=cve, plane=plane, confidence=confidence, state=state,
                asset_count=hosts, score=score, evidence={})
    s.add(f)
    s.flush()
    return f


def action(s, f, priority="P1"):
    s.add(Action(finding_id=f.id, priority=priority, title="t", state="open"))
    s.flush()


def source(s, name, status, ran):
    s.add(Source(name=name, lane="x", kind="json", url="https://example.com", last_status=status, last_run_at=ran))


# ---------------------------------------------------------------- calendar


def test_calendar_counts_per_day_and_names_at_most_five(s):
    for i in range(7):
        kev(s, f"CVE-2026-100{i}")
    kev(s, "CVE-2026-2000", date(2026, 12, 2))
    kev(s, "CVE-2020-0001", date(2020, 1, 1))              # before the window
    finding(s, "CVE-2026-1006")
    out = kev_calendar(s, today=TODAY)
    assert out["start"] == "2026-01-05" and out["end"] == out["today"] == "2026-12-29"
    assert date.fromisoformat(out["start"]).weekday() == 0
    first, second = out["days"]
    assert (first["date"], first["count"], len(first["cves"])) == ("2026-12-01", 7, 5)
    assert first["cves"][0] == "CVE-2026-1006" and first["ours"] == ["CVE-2026-1006"]
    assert second["count"] == 1
    assert out["total"] == 8 and out["ours_total"] == 1


def test_ours_excludes_accepted_and_unknown(s):
    for cve in ("CVE-2026-1", "CVE-2026-2", "CVE-2026-3"):
        kev(s, cve)
    finding(s, "CVE-2026-1", state="accepted")
    finding(s, "CVE-2026-2", confidence=UNKNOWN)
    finding(s, "CVE-2026-3")
    out = kev_calendar(s, today=TODAY)
    assert out["days"][0]["ours"] == ["CVE-2026-3"] and out["ours_total"] == 1


def test_collected_to_is_the_newest_successful_run(s):
    source(s, "CISA KEV", "ok", datetime(2026, 12, 13, 21, 0))
    source(s, "VulnCheck KEV", "ok", datetime(2026, 12, 15, 6, 0))
    s.flush()
    out = kev_calendar(s, today=TODAY)
    assert (out["collected_to"], out["collected_basis"]) == ("2026-12-15", "source")


def test_never_collected_is_not_zero(s):
    source(s, "CISA KEV", "error", datetime(2026, 12, 13))
    source(s, "VulnCheck KEV", "disabled", None)
    s.flush()
    out = kev_calendar(s, today=TODAY)
    assert out["collected_to"] is None and out["days"] == []


def test_a_failed_latest_run_falls_back_to_the_newest_entry(s):
    source(s, "CISA KEV", "error", datetime(2026, 12, 20))
    kev(s, "CVE-2026-1", date(2026, 12, 11))
    s.flush()
    out = kev_calendar(s, today=TODAY)
    assert (out["collected_to"], out["collected_basis"]) == ("2026-12-11", "entries")


def test_patch_tuesdays_are_the_second_tuesday(s):
    assert kev_calendar(s, today=TODAY)["patch_tuesdays"] == [
        "2026-01-13", "2026-02-10", "2026-03-10", "2026-04-14", "2026-05-12", "2026-06-09",
        "2026-07-14", "2026-08-11", "2026-09-08", "2026-10-13", "2026-11-10", "2026-12-08"]


# ---------------------------------------------------------------- spotlight


def test_spotlight_takes_the_first_open_p1_that_is_still_vulnerable(s):
    action(s, finding(s, "CVE-2026-1", state="accepted"))
    action(s, finding(s, "CVE-2026-2"), priority="P2")
    action(s, finding(s, "CVE-2026-3"))
    action(s, finding(s, "CVE-2026-4", score=99))
    got = spotlight(s, today=TODAY)["spotlight"]
    assert (got["cve_id"], got["reason"]) == ("CVE-2026-3", "p1")


def test_spotlight_falls_back_to_the_highest_scoring_kev(s):
    finding(s, "CVE-2026-1", score=10)
    finding(s, "CVE-2026-2", score=50)
    finding(s, "CVE-2026-3", score=90)                     # not on the list
    kev(s, "CVE-2026-1")
    kev(s, "CVE-2026-2", due_date=date(2026, 12, 19), known_ransomware=True)
    s.flush()
    got = spotlight(s, today=TODAY)["spotlight"]
    assert (got["cve_id"], got["reason"]) == ("CVE-2026-2", "kev")
    assert got["overdue_days"] == 10 and got["ransomware"] is True
    assert got["url"].startswith("https://")


def test_spotlight_empty_states(s):
    assert spotlight(s, today=TODAY) == {"spotlight": None, "assessed": False}
    finding(s, "CVE-2026-1", confidence=UNKNOWN)
    assert spotlight(s, today=TODAY) == {"spotlight": None, "assessed": True}


def test_spotlight_adds_up_both_planes(s):
    action(s, finding(s, "CVE-2026-1", hosts=4))
    finding(s, "CVE-2026-1", plane="product", hosts=3)
    got = spotlight(s, today=TODAY)["spotlight"]
    assert got["hosts"] == 7
    assert [(e["plane"], e["hosts"]) for e in got["estates"]] == [("corporate", 4), ("product", 3)]


def test_missing_scores_stay_null(s):
    action(s, finding(s, "CVE-2026-1"))
    got = spotlight(s, today=TODAY)["spotlight"]
    for key in ("cvss", "epss", "epss_pct", "due_date", "overdue_days", "description", "product"):
        assert got[key] is None, key
    assert got["history"] == []


def test_spotlight_history_and_trimmed_description(s):
    action(s, finding(s, "CVE-2026-1"))
    s.add(Cve(cve_id="CVE-2026-1", description="overflow " * 60, cvss_score=9.8))
    for day, score in ((2, 0.2), (1, 0.1)):
        s.add(EpssScore(cve_id="CVE-2026-1", as_of_date=date(2026, 12, day), score=score, percentile=0.5))
    s.flush()
    got = spotlight(s, today=TODAY)["spotlight"]
    assert [h["date"] for h in got["history"]] == ["2026-12-01", "2026-12-02"]
    assert got["epss"] == 0.2 and got["epss_pct"] == "20.0%" and got["cvss"] == 9.8
    assert got["description"].endswith("overflow…") and len(got["description"]) <= 181
