"""ManageEngine on the threat-intel pages: servers missing a fix
for a CVE, and Patch Tuesday's ManageEngine-against-Rapid7 comparison. Display
only: nothing here changes a verdict. See app/core/server_patch.py."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import article_check as ac, brief_facts, patch_tuesday as pt, server_patch, tracked_events as te
from app.db import Base
from app.jobs import morning
from app.models import PatchTuesdayMonth, TrackedAnchor, TrackedEvent

brief_facts._vm()
import manage_engine as me  # noqa: E402 - vm/ is on sys.path now

pytestmark = pytest.mark.real_manageengine
RELEASED = datetime(2026, 11, 10, 18)


class FakeCache:
    def __init__(self):
        self.files = {}

    def load(self, name):
        return self.files.get(name, (None, None))

    def save(self, name, data):
        self.files[name] = ("2026-11-16T07:00:00+00:00", data)

    def stat(self, name):
        return (self.files[name][0], 1) if name in self.files else (None, None)


def _srv(rid, name, scanned="2026-11-15T06:00:00+00:00", reboot=False, platform="Windows", agent="installed"):
    return {"resource_id": rid, "name": name, "fqdn": f"{name}.corp.test", "platform": platform,
            "agent": agent, "last_good_scan": scanned, "reboot_pending": reboot}


def _row(kb, status="missing"):
    return {"id": "p-" + kb, "kb": kb, "status": status, "counted": True}


@pytest.fixture
def fake(monkeypatch):
    c = FakeCache()
    monkeypatch.setattr(server_patch, "_vm", lambda: (c, me))
    monkeypatch.setattr(me, "available", lambda: True)
    monkeypatch.setattr(me.time, "sleep", lambda s: None)
    monkeypatch.setattr(me, "_session", lambda: object())
    c.save(me.CACHE_KEY, {"systems": [_srv("1", "srv-a"), _srv("2", "srv-b")]})
    c.save(me.CACHE_KEY + "_patches", {"1": [_row("KB1", "failed")], "2": [_row("KB2")]})
    asked = []

    def lookup(sess, cve, calls):
        asked.append(cve)
        return {"CVE-2026-0001": [{"id": "p-KB1", "kb": "KB1"}],
                "CVE-2026-0002": [{"id": "p-KB2", "kb": "KB2"}]}.get(cve, [])

    monkeypatch.setattr(me, "lookup_cve", lookup)
    c.asked = asked
    return c


def test_a_page_view_reads_stored_answers_and_never_asks(fake):
    assert server_patch.for_cves(["CVE-2026-0001"])["by_cve"] == {}
    assert fake.asked == []
    got = server_patch.for_cves(["cve-2026-0001", "CVE-2026-0001"], live=True)
    a = got["by_cve"]["CVE-2026-0001"]
    assert a["servers"] == 1 and a["hosts"] == ["srv-a.corp.test"] and a["failed"] == 1
    assert fake.asked == ["CVE-2026-0001"]
    # Stored: a page view now reads it without asking.
    assert server_patch.for_cves(["CVE-2026-0001"])["by_cve"]["CVE-2026-0001"]["kbs"] == ["KB1"]
    assert fake.asked == ["CVE-2026-0001"]


def test_live_lookups_before_the_first_pull_or_without_credentials_say_so(fake, monkeypatch):
    monkeypatch.setattr(me, "available", lambda: False)
    assert "credentials" in server_patch.for_cves(["CVE-2026-0001"], live=True)["problem"]
    assert fake.asked == []
    fake.files.pop(me.CACHE_KEY)
    assert "not been pulled" in server_patch.for_cves(["CVE-2026-0001"], live=True)["problem"]


def test_a_failed_lookup_is_a_problem_not_an_exception(fake, monkeypatch):
    def boom(sess, cve, calls):
        raise me.ManageEngineError("HTTP 429 from ManageEngine")

    monkeypatch.setattr(me, "lookup_cve", boom)
    got = server_patch.for_cves(["CVE-2026-0001"], live=True)
    assert got["by_cve"] == {} and "429" in got["problem"]


@pytest.fixture
def db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 's.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_the_watch_list_is_recent_zero_days_and_open_events(db):
    now = datetime(2026, 11, 16, 7)
    rows = [{"cve": "CVE-2026-0001", "exploited": True}, {"cve": "CVE-2026-0002", "disclosed": True},
            {"cve": "CVE-2026-0003"}]
    db.add(PatchTuesdayMonth(id="2026-Nov", released_at=RELEASED, data={"rows": rows}))
    db.add(PatchTuesdayMonth(id="2026-Jul", released_at=now - timedelta(days=120),
                             data={"rows": [{"cve": "CVE-2026-0009", "exploited": True}]}))
    db.add_all([TrackedEvent(id=1, name="open", created_by="a"),
                TrackedEvent(id=2, name="done", status="closed", created_by="a")])
    db.add_all([TrackedAnchor(event_id=1, kind="cve", value="cve-2026-0004", added_by="a"),
                TrackedAnchor(event_id=1, kind="alias", value="BrotliBomb", added_by="a"),
                TrackedAnchor(event_id=2, kind="cve", value="CVE-2026-0005", added_by="a")])
    db.commit()
    assert server_patch.watch_list(db, now=now) == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004"]


def test_the_refresh_looks_up_the_watch_list_and_drops_old_answers(fake, db, monkeypatch):
    old = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat(timespec="seconds")
    fake.save(me.CVE_CACHE_KEY, {"CVE-2025-9999": {"at": old, "patches": []}})
    monkeypatch.setattr(server_patch, "watch_list", lambda s: ["CVE-2026-0001", "CVE-2026-0002"])
    out = server_patch.refresh_watch(db)
    assert out["looked_up"] == 2 and out["problem"] is None
    kept = fake.load(me.CVE_CACHE_KEY)[1]
    assert set(kept) == {"CVE-2026-0001", "CVE-2026-0002"}
    assert kept["CVE-2026-0002"]["answer"]["hosts"] == ["srv-b.corp.test"]


# ----------------------------------------------------- Patch Tuesday: me_side


def test_each_server_they_disagree_on_carries_its_likeliest_reason(monkeypatch):
    monkeypatch.setattr(server_patch, "_vm", lambda: (FakeCache(), me))
    before, after = "2026-11-01T00:00:00+00:00", "2026-11-14T00:00:00+00:00"
    systems = [_srv("1", "srv-a"), _srv("2", "srv-b"), _srv("3", "srv-c"), _srv("4", "srv-d"),
               _srv("5", "srv-e", scanned=before), _srv("6", "srv-f", reboot=True), _srv("7", "srv-g"),
               _srv("8", "lnx-h", platform="Linux"), _srv("9", "srv-i", agent="install failed")]
    patches = {r: [_row("KB5131080")] for r in ("1", "2", "3", "4")}
    me_data = {"systems": systems, "patches": patches}
    data = {"rows": [{"cve": "CVE-2026-0001", "kbs": ["KB5131080"], "exploited": True},
                     {"cve": "CVE-2026-0002", "kbs": ["KB5131080"]}]}
    sweep = ({"CVE-2026-0001": {"srv-a", "srv-e", "srv-f"}, "CVE-2026-0002": {"srv-g", "prod-x", "lap-1", "srv-i"}},
             RELEASED, {"prod-x": "PROD-X.corp.test", "srv-e": "SRV-E.corp.test"})
    assessed = {"srv-a": after, "srv-c": before, "srv-d": after}
    kinds = {"prod-x": "server", "lap-1": "endpoint", "srv-i": "server"}
    out = pt.me_side(data, RELEASED, sweep, me_data, assessed, kinds)
    assert out["servers"] == 7 and out["missing"] == 4 and out["agree"] == 1
    assert {x["host"]: x["reason"] for x in out["me_only"]} == {
        "srv-b.corp.test": "not_in_rapid7", "srv-c.corp.test": "r7_not_rescanned", "srv-d.corp.test": "r7_clean"}
    assert {x["host"]: x["reason"] for x in out["r7_only"]} == {
        "SRV-E.corp.test": "me_not_rescanned", "srv-f.corp.test": "me_reboot", "srv-g.corp.test": "me_installed"}
    # A server Rapid7 has open whose agent is not working counts as not in ManageEngine.
    assert out["not_in_me"] == ["PROD-X.corp.test", "srv-i"]
    assert out["by_cve"] == {"CVE-2026-0001": 4}
    assert set(out["me_only_by"]) | set(out["r7_only_by"]) <= set(pt.ME_REASONS)
    assert pt.me_side(data, RELEASED, sweep, None, assessed, kinds) is None


# --------------------------------------------- tracked events, article check


def test_a_tracked_event_shows_servers_missing_any_of_its_fixes(monkeypatch):
    by = {"CVE-2026-0001": {"known": True, "hosts": ["b.corp", "A.corp"], "kbs": ["KB1"], "checked_at": "2026-11-16T07:00"},
          "CVE-2026-0002": {"known": True, "hosts": ["a.corp"], "kbs": ["KB2"], "checked_at": "2026-11-16T07:01"},
          "CVE-2026-0003": {"known": False, "hosts": [], "kbs": [], "checked_at": "2026-11-16T07:02"}}
    monkeypatch.setattr(server_patch, "for_cves", lambda cves, live=False: {"by_cve": {c: by[c] for c in cves if c in by}})
    got = te.servers_missing(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"])
    assert got["servers"] == 2 and got["hosts"] == ["A.corp", "b.corp"]
    assert got["kbs"] == ["KB1", "KB2"] and got["known"] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert got["unknown"] == ["CVE-2026-0003", "CVE-2026-0004"] and got["checked_at"] == "2026-11-16T07:02"
    assert te.servers_missing(["CVE-2026-0009"]) is None

    def broken(cves, live=False):
        raise OSError("cache unreadable")

    monkeypatch.setattr(server_patch, "for_cves", broken)
    assert te.servers_missing(["CVE-2026-0001"]) is None


def test_the_article_check_asks_only_about_confirmed_cves(monkeypatch):
    seen = []

    def lookup(cves, live=False):
        seen.append((list(cves), live))
        return {"at": "x", "by_cve": {"CVE-2026-0001": {"servers": 2}}}

    monkeypatch.setattr(server_patch, "for_cves", lookup)
    got = ac.servers_for({"cves": ["CVE-2026-0001", "CVE-2026-0002"], "cves_unconfirmed": ["CVE-2026-0002"]})
    assert got["by_cve"]["CVE-2026-0001"]["servers"] == 2 and seen == [(["CVE-2026-0001"], True)]
    assert ac.servers_for({"cves": ["CVE-2026-0002"], "cves_unconfirmed": ["CVE-2026-0002"]}) is None
    monkeypatch.setattr(server_patch, "for_cves", lambda cves, live=False: {"at": None, "by_cve": {}})
    assert ac.servers_for({"cves": ["CVE-2026-0001"]}) is None


# ------------------------------------------------------------ the refresh step


def test_a_failed_cve_lookup_is_a_warning_on_a_pull_that_worked(monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def scope():
        yield None

    monkeypatch.setattr(morning, "_vm_refresh", lambda key: {"devices": 1045, "count": 11900})
    monkeypatch.setattr(morning, "session_scope", scope)
    monkeypatch.setattr(server_patch, "refresh_watch", lambda s: {"looked_up": 3, "problem": "HTTP 429"})
    out = morning.APP_STAGES["manageengine"]()
    assert out["cves_checked"] == 3 and "429" in out["warning"] and out["devices"] == 1045

    def boom(s):
        raise RuntimeError("x")

    monkeypatch.setattr(server_patch, "refresh_watch", boom)
    assert "RuntimeError" in morning.APP_STAGES["manageengine"]()["warning"]
    monkeypatch.setattr(morning, "_vm_refresh", lambda key: {"skipped": True})
    assert morning.APP_STAGES["manageengine"]() == {"skipped": True}


def test_the_patching_page_leads_servers_with_what_is_overdue():
    from pathlib import Path

    page = (Path(__file__).resolve().parents[1] / "app/templates/vm/patching.html").read_text(encoding="utf-8")
    assert "const OVERDUE_DAYS = 30;" in page and "Overdue (${OVERDUE_DAYS} days+)" in page
    assert 'data-by="patch"' in page and 'id="ptbl"' in page          # one row per patch
    assert 'id="t-rings"' in page and "lists its first 25 only" in page
    assert "data-build=" in page and "fetch('/api/raising'" in page


def test_server_patching_splits_into_tabs_so_nothing_sits_below_the_table():
    from pathlib import Path

    page = (Path(__file__).resolve().parents[1] / "app/templates/vm/patching.html").read_text(encoding="utf-8")
    for tab, panel in (("tab-triage", "t-triage"), ("tab-rings", "t-rings"), ("tab-deploy", "t-deploy")):
        assert f'id="{tab}"' in page and f'aria-controls="{panel}"' in page
        assert f'aria-labelledby="{tab}"' in page
    assert "tab: 'triage'" in page                 # remembered like the other filters


def test_coverage_shows_whether_the_agent_works_not_patch_counts():
    from pathlib import Path

    page = (Path(__file__).resolve().parents[1] / "app/templates/vm/coverage.html").read_text(encoding="utf-8")
    assert "ok: ['ok', 'Agent'," in page
    assert "critical`, " not in page and "'Up to date'" not in page
