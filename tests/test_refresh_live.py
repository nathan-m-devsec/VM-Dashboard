"""The full refresh as it happens.

User: "a cool visual loading bar with what's being run and collected as it
happens ... just have this loading bar as the main feature". So the Freshness
page's centrepiece is /api/run/live: every step with its state and what it
got in words, the step in flight -- inside the fifteen-minute pipeline, which
phase and how many feeds it has polled -- and a log of every step and feed as
it lands. When nothing runs it describes the last run, so the panel is never
empty.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base, get_session
from app.jobs import morning
from app.main import app
from app.models import JobRun, Source

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app" / "templates" / "freshness.html").read_text(encoding="utf-8")
NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def client(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'live.db'}")
    Base.metadata.create_all(engine)
    session = Session(engine)
    app.dependency_overrides[get_session] = lambda: session
    with TestClient(app) as c:
        yield c, session
    app.dependency_overrides.pop(get_session, None)
    session.close()


def live(c):
    r = c.get("/api/run/live")
    assert r.status_code == 200, r.text
    return r.json()


def by_key(body):
    return {s["key"]: s for s in body["stages"]}


# ------------------------------------------------------------ what each got

@pytest.mark.parametrize("key, out, words", [
    ("ninja", {"count": 759, "devices": 513}, "759 patches · 513 devices"),
    ("inventory", {"hosts_stored": 1326, "software_rows": 194970}, "1,326 hosts · 194,970 software rows"),
    ("checkmarx", {"packages": 40216, "projects": 216}, "40,216 packages · 216 projects"),
    ("pipeline", {"collect": {"items_new": 389, "ok": 22}, "resolve": {"findings": 35097},
                  "score": {"queue": 12}}, "389 new items from 22 feeds · 35,097 findings · 12 in the queue"),
    ("aged", {"vulns": 9002, "scanned": 1393}, "9,002 vulns · 1,393 assets"),
    ("solutions", {"resolved_vids": 18618, "unique_rollups": 5061}, "18,618 checks → 5,061 fixes"),
    ("audit-absent", {"needs_review": 95, "corroborated_pct": 97.0}, "95 to review · 97.0% corroborated"),
    ("freshservice", {"skipped": "already refreshing"}, "skipped: already refreshing"),
    ("inventory", {"hosts_stored": 1326, "software_rows": 194970, "exposure_cache": {"count": 1270}},
     "1,326 hosts · 194,970 software rows · 1,270 assets"),
    ("inventory", {"hosts_stored": 1326, "software_rows": 194970, "exposure_cache": {"error": "x"}},
     "1,326 hosts · 194,970 software rows · estate pages not updated"),
])
def test_each_step_says_what_it_got_in_words(key, out, words):
    assert morning.said(key, out) == words


def test_a_summary_line_never_fails_a_stage():
    assert morning.said("pipeline", {"collect": "not a dict"}) is None


def test_the_running_job_records_what_each_finished_step_got(monkeypatch):
    """The page reads `done` off the job's own row while it runs."""
    seen: list[dict] = []

    class Rec:
        id = 1
        summary = None
        status = error = finished_at = None

    rec = Rec()

    class Scope:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            if isinstance(rec.summary, dict) and "done" in rec.summary:
                seen.append({"progress": rec.summary["progress"],
                             "done": [d["stage"] for d in rec.summary["done"]],
                             "said": [d.get("said") for d in rec.summary["done"]]})
            return False

        def add(self, obj):
            obj.id = 1

        def flush(self):
            pass

        def get(self, _m, _i):
            return rec

    monkeypatch.setattr(morning, "session_scope", Scope)
    monkeypatch.setattr(morning, "init_db", lambda: None)
    monkeypatch.setattr(morning, "_vm_refresh", lambda key: {"count": 5, "devices": 2})
    monkeypatch.setattr(morning, "APP_STAGES", {
        n: (lambda: {}) for n in ("inventory", "pipeline", "reconcile")})
    morning.run_morning()
    assert seen[0]["done"] == []
    assert seen[1]["done"] == ["ninja"] and seen[1]["said"] == ["5 patches · 2 devices"]
    assert seen[2]["said"][-1] == "5 assets"
    assert all(s["progress"]["stage_started_at"] for s in seen)
    final = rec.summary
    assert final["ninja"]["finished_at"] and final["ninja"]["said"] == "5 patches · 2 devices"


def test_the_pipeline_records_which_phase_it_is_in(monkeypatch):
    from app.jobs import run_all

    calls = []

    class Rec:
        summary = None

    rec = Rec()

    class Scope:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            calls.append(dict(rec.summary or {}))
            return False

        def get(self, _m, _i):
            return rec

    monkeypatch.setattr(run_all, "session_scope", Scope)
    run_all._phase(1, "resolve")
    assert calls == [{"phase": "resolve"}]


def test_recording_a_phase_can_never_fail_the_pipeline(monkeypatch):
    from app.jobs import run_all

    def boom():
        raise RuntimeError("database is locked")

    monkeypatch.setattr(run_all, "session_scope", boom)
    run_all._phase(1, "collect")            # no exception


# ---------------------------------------------------------------- the feed

def test_nothing_ever_run_is_fourteen_steps_not_run(client):
    c, _ = client
    body = live(c)
    assert body["job"] is None and body["running"] is False
    assert len(body["stages"]) == len(morning.FULL_STAGES)
    assert {s["state"] for s in body["stages"]} == {"not_run"}
    assert body["events"] == []


def test_idle_describes_the_last_full_refresh(client):
    c, s = client
    t0 = NOW - timedelta(hours=2)
    summary = {k: {"stage": k, "label": l, "ok": True, "elapsed_s": 10.0,
                   "finished_at": (t0 + timedelta(seconds=10 * i)).isoformat(),
                   "said": f"{k} words"}
               for i, (k, l, _f) in enumerate(morning.FULL_STAGES)}
    summary["aged"] = {"stage": "aged", "label": "Old vulns sweep", "ok": False,
                       "error": "ConnectTimeout: console", "elapsed_s": 10.0,
                       "finished_at": (t0 + timedelta(seconds=95)).isoformat()}
    s.add(JobRun(job="full", status="error", trigger="dashboard", started_at=t0,
                 finished_at=t0 + timedelta(minutes=30), summary=summary,
                 error="stages failed: aged"))
    s.commit()
    body = live(c)
    st = by_key(body)
    assert body["job"] is None and body["running"] is False
    assert body["last_full"]["status"] == "error"
    assert st["ninja"]["state"] == "done" and st["ninja"]["said"] == "ninja words"
    assert st["aged"]["state"] == "failed" and "ConnectTimeout" in st["aged"]["error"]
    ats = [e["at"] for e in body["events"]]
    assert ats == sorted(ats, reverse=True)                     # newest first
    assert body["events"][0]["text"].startswith("Full refresh finished")


def test_steps_no_run_has_reached_say_so(client):
    c, s = client
    s.add(JobRun(job="morning", status="ok", trigger="dashboard", started_at=NOW - timedelta(hours=1),
                 finished_at=NOW, summary={"freshservice": {"stage": "freshservice", "ok": True, "elapsed_s": 40.0,
                                                            "detail": {"count": 1360}}}))
    s.commit()
    st = by_key(live(c))
    assert st["aged"]["state"] == "not_run" and st["audit-absent"]["state"] == "not_run"
    # Recorded before `said` existed: the words are rebuilt from `detail`.
    assert st["freshservice"]["said"] == "1,360 assets" and st["freshservice"]["run"] == "morning"
    assert st["inventory"]["state"] == "not_run"


def test_a_running_refresh_shows_its_step_its_feeds_and_its_phase(client):
    c, s = client
    stage_start = NOW - timedelta(minutes=3)
    s.add(JobRun(job="full", status="running", trigger="dashboard",
                 started_at=NOW - timedelta(minutes=9),
                 summary={"progress": {"index": 6, "total": 14, "stage": "pipeline",
                                       "label": "Collect and re-resolve",
                                       "stage_started_at": stage_start.isoformat()},
                          "done": [{"stage": "ninja", "label": "NinjaOne patches", "ok": True,
                                    "elapsed_s": 45.0, "said": "1,360 assets",
                                    "finished_at": (NOW - timedelta(minutes=8)).isoformat()}]}))
    s.add(JobRun(job="pipeline", status="running", trigger="morning", started_at=stage_start,
                 summary={"phase": "collect"}))
    for i, (name, at) in enumerate((("BleepingComputer", NOW - timedelta(minutes=1)),
                                    ("The Hacker News", NOW - timedelta(seconds=20)),
                                    ("Polled yesterday", NOW - timedelta(days=1)))):
        s.add(Source(id=i + 1, name=name, lane="general_news", kind="rss", url=f"https://f/{i}",
                     auth_kind="none", enabled=True, last_run_at=at, last_status="ok",
                     last_item_count=15))
    s.commit()
    body = live(c)
    st = by_key(body)
    assert body["running"] is True and body["job"] == "full"
    assert st["ninja"]["state"] == "done" and st["pipeline"]["state"] == "running"
    assert st["aged"]["state"] == "pending"
    assert body["current"]["sub"] == "collecting feeds · 2 of 3"
    feeds = [e["text"] for e in body["events"] if e["kind"] == "feed"]
    assert feeds == ["The Hacker News · 15 items", "BleepingComputer · 15 items"]


def test_past_collect_the_pipeline_says_its_phase(client):
    c, s = client
    stage_start = NOW - timedelta(minutes=10)
    s.add(JobRun(job="full", status="running", trigger="dashboard", started_at=NOW - timedelta(minutes=20),
                 summary={"progress": {"index": 6, "total": 14, "stage": "pipeline",
                                       "label": "Collect and re-resolve",
                                       "stage_started_at": stage_start.isoformat()}, "done": []}))
    s.add(JobRun(job="pipeline", status="running", trigger="morning", started_at=stage_start,
                 summary={"phase": "resolve"}))
    s.commit()
    assert live(c)["current"]["sub"] == "matching against the estate"


def test_an_orphaned_running_row_is_not_described_as_running(client):
    """A refresh killed with the server leaves a "running" row behind; past the
    stale window it is history, not a run in progress."""
    c, s = client
    s.add(JobRun(job="full", status="running", trigger="dashboard",
                 started_at=NOW - timedelta(hours=9), summary={"done": []}))
    s.commit()
    assert live(c)["running"] is False


def test_step_lengths_come_from_the_last_run_that_finished_them(client):
    c, s = client
    s.add(JobRun(job="morning", status="ok", trigger="dashboard", started_at=NOW - timedelta(hours=1),
                 finished_at=NOW, summary={"pipeline": {"stage": "pipeline", "ok": True,
                                                        "elapsed_s": 612.0}}))
    s.commit()
    st = by_key(live(c))
    assert st["pipeline"]["expected_s"] == 612.0
    assert st["aged"]["expected_s"] > 0                     # the typical figure


# ----------------------------------------------------------------- the page

def test_the_page_draws_from_the_live_feed_and_polls_it():
    assert "api('/api/run/live')" in PAGE
    assert 'id="fx-track"' in PAGE and 'id="fx-steps"' in PAGE and 'id="fx-log"' in PAGE


def test_every_source_is_folded_away_under_the_panel():
    """Every source is folded into a drop-down."""
    fold = PAGE.index('id="fx-srcdetails"')
    assert PAGE.rfind("<details", 0, fold) > PAGE.index('id="fx-track"')
    assert 'id="fx-sources"' in PAGE[fold:PAGE.index("</details>", fold)]


def test_the_panel_is_updated_in_place_not_rebuilt_every_poll():
    """Rebuilding would restart the running step's animation every 2s."""
    assert "function ensurePanel" in PAGE
    assert "track.children.length === stages.length" in PAGE


# ------------------------------------------- one step, from its tile
#
# User: "can we use the buttons on the progress track to start the process for
# instance - clicking Aged vulns sweep box starts it and does that bit of the
# progress bar".

@pytest.fixture
def starts(client, monkeypatch):
    c, s = client
    launched: list[str] = []
    monkeypatch.setattr("app.routes.jobs._launch_stage", lambda key: launched.append(key))
    monkeypatch.setattr("app.routes.jobs._too_soon", lambda key: None)
    return c, s, launched


def post(c, key):
    return c.post(f"/api/run/stage/{key}", headers={"X-Requested-With": "fetch"})


@pytest.mark.parametrize("key", [k for k, _l, _f in morning.FULL_STAGES])
def test_every_step_can_be_started_on_its_own(starts, key):
    c, _, launched = starts
    r = post(c, key)
    assert r.status_code == 200, r.text
    assert launched == [key] and r.json()["job"] == "stage"


def test_an_unknown_step_is_refused(starts):
    c, _, launched = starts
    assert post(c, "everything").status_code == 404 and launched == []


def test_one_step_waits_for_anything_already_running(starts):
    c, s, launched = starts
    s.add(JobRun(job="full", status="running", trigger="dashboard", started_at=NOW))
    s.commit()
    r = post(c, "aged")
    assert r.status_code == 409 and launched == []


def test_while_one_step_runs_nothing_else_starts(starts):
    c, s, launched = starts
    s.add(JobRun(job="stage", status="running", trigger="dashboard", started_at=NOW))
    s.commit()
    assert post(c, "ninja").status_code == 409
    assert c.post("/api/run/full", headers={"X-Requested-With": "fetch"}).status_code == 409


def test_a_vendor_source_pulled_minutes_ago_is_not_pulled_again(client, monkeypatch):
    """The same once-per-30-minutes guard the vuln-management Refresh has, so
    a tile cannot be used to hammer a vendor API."""
    c, _ = client
    launched = []
    monkeypatch.setattr("app.routes.jobs._launch_stage", lambda key: launched.append(key))
    monkeypatch.setattr("app.routes.jobs._too_soon", lambda key: 12 if key == "ninja" else None)
    r = post(c, "ninja")
    assert r.status_code == 429 and "Try again in ~12 min" in r.json()["detail"]
    assert launched == []


def test_the_rate_limit_reads_the_cache_age_never_the_payload():
    """A sweep's cache is 40-50 MB; loading it to read a timestamp would make
    every click take seconds."""
    import inspect

    from app.routes import jobs

    src = inspect.getsource(jobs._too_soon)
    assert "cache.stat(" in src and "cache.load(" not in src


def test_run_stage_runs_exactly_that_step(monkeypatch):
    ran = []
    monkeypatch.setattr(morning, "_run_stages",
                        lambda job, stages, trigger: ran.append((job, [k for k, _l, _f in stages])))
    morning.run_stage("aged")
    assert ran == [("stage", ["aged"])]


def test_a_running_step_draws_on_the_track_and_the_rest_keep_their_last_result(client):
    c, s = client
    t0 = NOW - timedelta(hours=3)
    s.add(JobRun(job="full", status="ok", trigger="dashboard", started_at=t0,
                 finished_at=t0 + timedelta(minutes=35),
                 summary={k: {"stage": k, "label": l, "ok": True, "elapsed_s": 5.0,
                              "said": f"{k} then", "finished_at": (t0 + timedelta(minutes=30)).isoformat()}
                          for k, l, _f in morning.FULL_STAGES}))
    s.add(JobRun(job="stage", status="running", trigger="dashboard", started_at=NOW - timedelta(seconds=40),
                 summary={"progress": {"index": 1, "total": 1, "stage": "aged", "label": "Old vulns sweep",
                                       "stage_started_at": (NOW - timedelta(seconds=40)).isoformat()},
                          "done": []}))
    s.commit()
    body = live(c)
    st = by_key(body)
    assert body["running"] is True and body["job"] == "stage" and body["in_run"] == ["aged"]
    assert st["aged"]["state"] == "running"
    assert st["ninja"]["state"] == "done" and st["ninja"]["said"] == "ninja then"
    assert body["current"]["label"] == "Old vulns sweep"


def test_a_step_rerun_on_its_own_replaces_its_tile_and_is_counted(client):
    c, s = client
    t0 = NOW - timedelta(hours=3)
    s.add(JobRun(job="full", status="ok", trigger="dashboard", started_at=t0,
                 finished_at=t0 + timedelta(minutes=35),
                 summary={k: {"stage": k, "label": l, "ok": True, "elapsed_s": 5.0,
                              "said": f"{k} then", "finished_at": (t0 + timedelta(minutes=30)).isoformat()}
                          for k, l, _f in morning.FULL_STAGES}))
    s.add(JobRun(job="stage", status="error", trigger="dashboard", started_at=NOW - timedelta(minutes=5),
                 finished_at=NOW - timedelta(minutes=3),
                 summary={"aged": {"stage": "aged", "label": "Old vulns sweep", "ok": False,
                                   "error": "ConnectTimeout: off the VPN", "elapsed_s": 10.0,
                                   "finished_at": (NOW - timedelta(minutes=3)).isoformat()}}))
    s.commit()
    body = live(c)
    st = by_key(body)
    assert st["aged"]["state"] == "failed" and st["aged"]["run"] == "stage"
    assert st["pt"]["said"] == "pt then"
    assert body["rerun_since_full"] == ["aged"]
    assert body["events"][0]["text"].startswith("Old vulns sweep · ConnectTimeout")


def test_the_page_starts_steps_from_tiles_segments_and_rows():
    assert "/api/run/stage/" in PAGE
    assert 'data-stage="${esc(s.key)}" role="button" tabindex="0"' in PAGE   # tiles
    assert "data-stage=\"${esc(s.key)}\" title=" in PAGE                    # segments
    assert "closest('[data-act], [data-stage]')" in PAGE                    # one handler
    assert "e.key === 'Enter' || e.key === ' '" in PAGE                      # keyboard


def test_a_long_step_asks_before_it_starts_from_one_click():
    # The prompt now also covers vendor and console steps of any length.
    assert "ASK_OVER_S = 300" in PAGE and "(st.expected_s || 0) >= ASK_OVER_S" in PAGE
    assert "on its own? ${pulls" in PAGE and "'It usually'" in PAGE
