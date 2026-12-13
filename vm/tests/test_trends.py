"""
trends.py -- first-seen tracking (enrich_first_seen), the Workplace IT "behind
schedule" rule (_behind_schedule), history capping, and the _patch_tuesday
implementation shared (independently) with rapid7_console.py.
"""
import calendar
import datetime

import cache
import rapid7_console
import trends


# ---------------------------------------------------------------------------
# enrich_first_seen
# ---------------------------------------------------------------------------

def test_enrich_first_seen_preserves_earlier_date_for_persisting_keys(seed_cache):
    old_date = "2026-01-01"
    seed_cache("first_seen_ninjaone", {"ninjaone|missed|KB111|host-a": old_date})
    records = [{"source": "ninjaone", "status": "missed", "patch": "KB111", "asset": "host-a"}]

    trends.enrich_first_seen(records, "ninjaone")

    assert records[0]["first_seen"] == old_date
    today = datetime.date.fromisoformat(trends._today())
    expected_days = (today - datetime.date.fromisoformat(old_date)).days
    assert records[0]["days_outstanding"] == expected_days


def test_enrich_first_seen_new_key_gets_todays_date():
    records = [{"source": "ninjaone", "status": "missed", "patch": "KB999", "asset": "host-z"}]

    trends.enrich_first_seen(records, "ninjaone")

    assert records[0]["first_seen"] == trends._today()
    assert records[0]["days_outstanding"] == 0


def test_enrich_first_seen_carries_forward_keys_absent_from_the_current_batch(seed_cache):
    # FIXED (was REGRESSION-PIN): a key that existed before but is absent from
    # this batch -- e.g. a partial/failed vendor pull that returned fewer records,
    # not an actually-resolved item -- must NOT be dropped. enrich_first_seen now
    # carries the store forward (merge), so a partial refresh can't erase history
    # and can't reset days_outstanding to 0 on reappearance.
    old_date = "2026-01-01"
    seed_cache("first_seen_ninjaone", {
        "ninjaone|missed|KB111|host-a": old_date,
        "ninjaone|missed|KB222|host-b": old_date,
    })
    # This batch only carries host-a's record -- host-b is (for whatever
    # reason) missing from it, but was never reported resolved.
    records = [{"source": "ninjaone", "status": "missed", "patch": "KB111", "asset": "host-a"}]
    trends.enrich_first_seen(records, "ninjaone")

    _, persisted = cache.load("first_seen_ninjaone")
    assert persisted["ninjaone|missed|KB222|host-b"] == old_date  # carried forward, not dropped
    assert persisted["ninjaone|missed|KB111|host-a"] == old_date  # present key still preserved

    # And when host-b reappears in a later batch, it RESUMES from its true
    # original first-seen date instead of resetting to today -- the fix.
    records2 = [{"source": "ninjaone", "status": "missed", "patch": "KB222", "asset": "host-b"}]
    trends.enrich_first_seen(records2, "ninjaone")
    assert records2[0]["first_seen"] == old_date  # true age preserved, not reset to today


# ---------------------------------------------------------------------------
# _behind_schedule -- boundary at exactly rollout + grace working days.
# ---------------------------------------------------------------------------

def test_behind_schedule_returns_none_when_patch_name_has_no_month():
    assert trends._behind_schedule({"patch": "npp.8.9.6.4.exe"}, datetime.date.today()) is None


def test_behind_schedule_boundary_edge():
    year, month = 2026, 1
    rollout = trends._patch_tuesday(year, month) + datetime.timedelta(days=trends.PATCH_CYCLE["rollout_offset"])
    boundary = trends._add_working_days(rollout, trends.PATCH_CYCLE["grace_working_days"])
    patch = {"patch": f"{year}-{month:02d} Cumulative Update"}

    assert trends._behind_schedule(patch, boundary) is False  # exactly on the edge -> not yet
    assert trends._behind_schedule(patch, boundary + datetime.timedelta(days=1)) is True  # one day past -> behind


# ---------------------------------------------------------------------------
# record_metric -- history capped at 400 entries.
# ---------------------------------------------------------------------------

def test_history_is_capped_at_400_entries(seed_cache):
    dates = [(datetime.date(2020, 1, 1) + datetime.timedelta(days=i)).isoformat()
             for i in range(401)]
    seed_cache("history", [{"date": d, "ninja": {}} for d in dates])

    trends.record_metric("ninja", {"missed": 1})

    _, new_hist = cache.load("history")
    assert len(new_hist) == 400
    assert new_hist[-1]["date"] == trends._today()
    assert new_hist[0]["date"] == dates[2]  # the two oldest entries dropped


# ---------------------------------------------------------------------------
# _patch_tuesday -- parity with rapid7_console's independent implementation
# (reciprocal of test_rapid7_console_dates.py's parity test).
# ---------------------------------------------------------------------------

def _expected_second_tuesday(year, month):
    days_in_month = calendar.monthrange(year, month)[1]
    tuesdays = [d for d in range(1, days_in_month + 1)
                if datetime.date(year, month, d).weekday() == 1]
    return datetime.date(year, month, tuesdays[1])


def test_patch_tuesday_matches_independent_calculation():
    for year, month in [(2024, 2), (2025, 12), (2026, 1), (2026, 7)]:
        assert trends._patch_tuesday(year, month) == _expected_second_tuesday(year, month)


def test_patch_tuesday_parity_with_rapid7_console():
    y, m = 2022, 1
    for _ in range(36):
        assert trends._patch_tuesday(y, m) == rapid7_console._patch_tuesday(y, m)
        m += 1
        if m == 13:
            y, m = y + 1, 1


# ---------------------------------------------------------------------------
# on_rapid7 / _r7_agg
#
# These exist because _r7_agg was deleted as collateral when ManageEngine was
# removed -- the cut ran from `def on_manageengine` to `def on_rapid7` and took
# the helper sitting between them. Nothing caught it: on_rapid7 is called AFTER
# the assets are cached, so a refresh still pulled and stored fresh data, then
# raised NameError on the snapshot. The cache advanced, the history row was
# silently skipped, and the endpoint reported the refresh as failed.
#
# The first test is deliberately blunt about calling the real thing end to end:
# a unit test of _r7_agg alone would have passed throughout the outage.
# ---------------------------------------------------------------------------

ASSETS = [
    {"instance": "eu", "has_agent": True, "critical_vulns": 3, "severe_vulns": 5,
     "exploits": 1, "risk_score": 100},
    {"instance": "eu", "has_agent": False, "critical_vulns": 0, "severe_vulns": 2,
     "exploits": 0, "risk_score": 50},
]


def test_on_rapid7_records_a_snapshot_rather_than_raising(seed_cache):
    """The whole path, because the break was between the helpers, not inside one."""
    trends.on_rapid7(list(ASSETS))

    _, history = cache.load("history")
    assert history, "on_rapid7 wrote no history row"
    assert history[-1].get("rapid7"), "history row has no rapid7 snapshot"


def test_snapshot_keeps_the_shape_the_stored_history_already_uses(seed_cache):
    """Renaming or dropping a key splits the Reports trend lines in two."""
    trends.on_rapid7(list(ASSETS))
    _, history = cache.load("history")
    snap = history[-1]["rapid7"]

    assert set(snap) >= {"assets", "with_agent", "agentless", "critical_findings",
                         "severe_findings", "exploited", "risk", "by_region"}
    assert snap["assets"] == 2
    assert snap["with_agent"] == 1
    assert snap["agentless"] == 1          # assets - with_agent, stored not derived
    assert snap["critical_findings"] == 3
    assert snap["severe_findings"] == 7
    assert snap["exploited"] == 1
    assert snap["risk"] == 150


def test_single_tenant_still_reports_by_region(seed_cache):
    """UK-only left one tenant; the key stays so old history reads back unchanged."""
    trends.on_rapid7(list(ASSETS))
    _, history = cache.load("history")

    assert history[-1]["rapid7"]["by_region"]["eu"]["assets"] == 2


def test_the_snapshot_splits_endpoints_from_servers(seed_cache):
    """So a per-type trend can be answered (the AI's vuln_trends). Rapid7's own
    os_type decides; anything it does not name is 'other', never guessed."""
    assets = [
        {"instance": "eu", "os_type": "Workstation", "critical_vulns": 3, "exploits": 1},
        {"instance": "eu", "os_type": "Server", "critical_vulns": 5, "exploits": 0},
        {"instance": "eu", "os_type": "Domain controller", "critical_vulns": 1, "exploits": 1},
        {"instance": "eu", "os_type": "", "critical_vulns": 7, "exploits": 0},
    ]
    trends.on_rapid7(assets)
    _, history = cache.load("history")
    by_type = history[-1]["rapid7"]["by_type"]
    assert by_type["endpoint"]["critical_findings"] == 3
    assert by_type["server"]["assets"] == 2 and by_type["server"]["exploited"] == 1
    assert by_type["other"]["critical_findings"] == 7


def test_an_empty_estate_is_never_recorded(seed_cache):
    """A source that writes 0 assets (a revoked key, say) is a failed pull."""
    trends.on_rapid7([])
    _, history = cache.load("history")
    assert not any(h.get("rapid7") for h in history or [])


def test_zero_points_already_recorded_are_dropped_by_the_next_real_one(seed_cache):
    seed_cache("history", [
        {"date": "2026-11-11", "rapid7": {"assets": 1263}},
        {"date": "2026-11-12", "rapid7": {"assets": 0}, "ninja": {"devices": 500}},
        {"date": "2026-11-13", "rapid7": {"assets": 0}},
    ])
    trends.on_rapid7(list(ASSETS))
    _, history = cache.load("history")
    by_date = {h["date"]: h for h in history}
    assert by_date["2026-11-11"]["rapid7"]["assets"] == 1263
    assert "rapid7" not in by_date["2026-11-12"] and by_date["2026-11-12"]["ninja"]
    assert all((h.get("rapid7") or {}).get("assets") != 0 for h in history)


def test_the_past_cycle_list_is_the_rows_the_daily_figure_counts(seed_cache, client):
    """Posture's "patches past the Workplace IT cycle" opens its rows.
    The list and the daily count share trends.past_cycle, so they agree."""
    rows = [
        {"asset": "A", "patch": "npp.8.9.6.4.exe", "status": "failed", "age": 10, "days_outstanding": 10},   # failed a week+
        {"asset": "B", "patch": "npp.8.9.6.4.exe", "status": "failed", "age": 2, "days_outstanding": 2},     # too soon
        {"asset": "C", "patch": "npp.8.9.6.4.exe", "status": "missed", "age": 40, "days_outstanding": 40},   # no month: not judged
        {"asset": "D", "patch": "2020-01 Cumulative Update", "status": "missed", "age": 900, "days_outstanding": 900},
        {"asset": "E", "patch": "2020-01 Cumulative Update", "status": "reboot", "age": 900, "days_outstanding": 900},
    ]
    seed_cache("ninja_patches", rows)
    today = datetime.date.today()
    want = [r["asset"] for r in rows if trends.past_cycle(r, {}, today)]
    assert want == ["A", "D"]
    got = client.get("/api/patches/past-cycle").get_json()
    assert [r["asset"] for r in got["patches"]] == want
    # The Patching page reads the same rule from /api/patches (with a
    # "failed 7 days+" rule of its own it read 33 to raise beside Posture's 58).
    flagged = client.get("/api/patches").get_json()["patches"]
    assert [r["asset"] for r in flagged if r["past_cycle"]] == want



def _snap(**hosts):
    """name -> (critical, severe, all) as stored rows."""
    return {k: [k.upper(), c, s, a, 0, "server"] for k, (c, s, a) in hosts.items()}


def test_estate_change_splits_leaving_from_patching():
    """Did findings fall because hosts were patched, or because
    hosts left with their findings? Start - left + new - fixed + appeared = end."""
    snaps = {
        "2026-11-10": _snap(a=(10, 0, 20), b=(5, 0, 9), gone1=(7, 1, 7), gone2=(3, 0, 3)),
        "2026-11-17": _snap(a=(4, 0, 20), b=(8, 0, 9), new1=(2, 0, 2)),
    }
    got = trends.estate_change(snaps, 7, retired={"gone1"})
    m = got["metrics"]["critical"]
    assert (m["start"], m["end"]) == (25, 14)
    assert (m["gone_retired"], m["gone_unseen"], m["new_assets"]) == (7, 3, 2)
    assert (m["fixed"], m["added"], m["hosts_fixed"], m["hosts_added"]) == (6, 3, 1, 1)
    assert m["start"] - m["gone_retired"] - m["gone_unseen"] + m["new_assets"] - m["fixed"] + m["added"] == m["end"]
    assert got["assets"] == {"start": 4, "end": 3, "gone": 2, "retired": 1, "new": 1, "moved": 0}
    assert {g["name"]: g["retired"] for g in got["gone"]} == {"GONE1": True, "GONE2": False}
    assert [c["name"] for c in got["changed"]] == ["A", "B"]


def test_a_reregistered_host_is_counted_once_as_moved_never_as_fixed():
    """A host that gets a new console asset id must not read as one asset
    leaving and another arriving, with its findings counted twice. Paired by short
    name only when unambiguous, and counted apart from fixed."""
    snaps = {
        "2026-11-20": {"1": ["LAP-1.corp", 100, 0, 200, 0, "endpoint"],
                       "2": ["dup", 5, 0, 5, 0, "server"], "3": ["dup", 6, 0, 6, 0, "server"],
                       "4": ["OLD", 7, 0, 7, 0, "server"], "9": ["keep", 1, 0, 1, 0, "server"]},
        "2026-11-21": {"11": ["lap-1", 30, 0, 50, 0, "endpoint"],        # same host, new id
                       "12": ["dup", 4, 0, 4, 0, "server"],              # ambiguous: two "dup" left
                       "13": ["NEW", 2, 0, 2, 0, "server"], "9": ["keep", 1, 0, 1, 0, "server"]},
    }
    got = trends.estate_change(snaps, 1)
    m = got["metrics"]["critical"]
    assert got["assets"] == {"start": 5, "end": 4, "gone": 3, "retired": 0, "new": 2, "moved": 1}
    assert (m["moved_before"], m["moved_after"]) == (100, 30)
    assert (m["gone_unseen"], m["new_assets"], m["fixed"], m["added"]) == (18, 6, 0, 0)
    assert (m["start"] - m["gone_retired"] - m["gone_unseen"] + m["new_assets"]
            - m["moved_before"] + m["moved_after"] - m["fixed"] + m["added"]) == m["end"]
    assert got["moved"] == [{"name": "lap-1", "type": "endpoint", "critical": 30, "severe": 0, "all": 50,
                             "exploits": 0, "before": {"critical": 100, "severe": 0, "all": 200}}]
    assert sorted(g["name"] for g in got["gone"]) == ["OLD", "dup", "dup"]


def test_estate_change_needs_two_days_and_picks_the_period_start():
    assert trends.estate_change({"2026-11-17": _snap(a=(1, 1, 1))})["ready"] is False
    snaps = {d: _snap(a=(1, 1, 1)) for d in ("2026-10-01", "2026-11-09", "2026-11-12", "2026-11-17")}
    assert trends.estate_change(snaps, 7)["start"] == "2026-11-12"
    assert trends.estate_change(snaps, 99999)["start"] == "2026-10-01"
    # A period shorter than the gap between snapshots still compares two days.
    assert trends.estate_change(snaps, 1)["start"] == "2026-11-12"


def test_each_rapid7_pull_keeps_a_small_row_per_asset(seed_cache, monkeypatch):
    monkeypatch.setattr(trends, "HOST_SNAP_DAYS", 2)
    assets = [{"rapid7_id": 7, "host_name": "srv-a.corp", "critical_vulns": 3, "severe_vulns": 2,
               "total_vulns": 9, "exploits": 1, "os_type": "Server"},
              {"host_name": "ws-1.corp", "critical_vulns": 0, "total_vulns": 1}]
    for day in ("2026-11-15", "2026-11-16", "2026-11-17"):
        trends.record_hosts(assets, day=day)
    trends.record_hosts([], day="2026-11-18")                 # a failed pull is never a snapshot
    _, snaps = cache.load("host_snapshots")
    assert sorted(snaps) == ["2026-11-16", "2026-11-17"]
    assert snaps["2026-11-17"] == {"7": ["srv-a.corp", 3, 2, 9, 1, "server"], "h:ws-1": ["ws-1.corp", 0, 0, 1, 0, "other"]}


def test_the_estate_route_seeds_today_and_marks_freshservice_retirements(seed_cache, client):
    seed_cache("rapid7_assets", [{"rapid7_id": 1, "host_name": "srv-a", "critical_vulns": 2}])
    seed_cache("freshservice_assets", [{"hostname": "OLD-1.corp", "asset_state": "Retired"}])
    first = client.get("/api/estate-change?days=7").get_json()
    assert first["ready"] is False and len(first["dates"]) == 1     # seeded from the pull on disk
    _, snaps = cache.load("host_snapshots")
    snaps["2026-01-01"] = {"9": ["OLD-1.corp", 5, 0, 5, 0, "server"], "1": ["srv-a", 4, 0, 4, 0, "server"]}
    seed_cache("host_snapshots", snaps)
    got = client.get("/api/estate-change?days=99999").get_json()
    m = got["metrics"]["critical"]
    assert (m["gone_retired"], m["fixed"], m["end"]) == (5, 2, 2)
    assert got["gone"][0]["retired"] is True
