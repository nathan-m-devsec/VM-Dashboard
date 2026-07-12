import datetime

import trends


# ---------------------------------------------------------------- _key() ----

def test_key_for_a_reboot_record_ignores_the_patch_name():
    """Two reboot records for the same asset are the same issue, no matter which
    update actually triggered the reboot."""
    a = trends._key({"source": "ninjaone", "status": "reboot", "asset": "WS-01", "patch": "KB1"})
    b = trends._key({"source": "ninjaone", "status": "reboot", "asset": "WS-01", "patch": "KB2"})
    assert a == b == "ninjaone|reboot|WS-01"


def test_key_extracts_and_uppercases_the_kb_number():
    p = {"source": "ninjaone", "status": "missed", "asset": "WS-01",
         "patch": "2024-07 Cumulative Update for Windows 11 (kb5040442)"}
    assert trends._key(p) == "ninjaone|missed|KB5040442|WS-01"


def test_key_falls_back_to_bulletin_when_patch_name_has_no_kb():
    """ManageEngine third-party patch names are versioned installer filenames, so a
    version bump must NOT reset first-seen - the stable bulletin id should be used."""
    p_v1 = {"source": "manageengine", "status": "missed", "asset": "SRV-01",
            "patch": "npp.8.9.6.4.exe", "bulletin": "TU-034"}
    p_v2 = {"source": "manageengine", "status": "missed", "asset": "SRV-01",
            "patch": "npp.8.9.7.0.exe", "bulletin": "TU-034"}
    assert trends._key(p_v1) == trends._key(p_v2) == "manageengine|missed|TU-034|SRV-01"


def test_key_falls_back_to_the_raw_patch_name_when_no_bulletin_either():
    p = {"source": "rapid7", "status": "missed", "asset": "X", "patch": "Some Vendor Fix"}
    assert trends._key(p) == "rapid7|missed|Some Vendor Fix|X"


# --------------------------------------------------------- enrich_first_seen ----

def test_enrich_first_seen_stamps_new_records_with_today(tmp_cache):
    records = [{"source": "ninjaone", "status": "missed", "asset": "WS-01", "patch": "KB111"}]
    trends.enrich_first_seen(records, "ninjaone")
    assert records[0]["first_seen"] == datetime.date.today().isoformat()
    assert records[0]["days_outstanding"] == 0


def test_enrich_first_seen_keeps_the_original_date_on_a_later_call(tmp_cache):
    key = "ninjaone|missed|KB111|WS-01"
    ten_days_ago = (datetime.date.today() - datetime.timedelta(days=10)).isoformat()
    tmp_cache.save("first_seen_ninjaone", {key: ten_days_ago})

    records = [{"source": "ninjaone", "status": "missed", "asset": "WS-01", "patch": "KB111"}]
    trends.enrich_first_seen(records, "ninjaone")

    assert records[0]["first_seen"] == ten_days_ago
    assert records[0]["days_outstanding"] == 10


def test_enrich_first_seen_drops_resolved_items_from_the_persisted_store(tmp_cache):
    stale_key = "ninjaone|missed|KB999|WS-99"
    tmp_cache.save("first_seen_ninjaone", {stale_key: "2020-01-01"})

    # WS-99/KB999 is no longer in this refresh - it's been resolved.
    records = [{"source": "ninjaone", "status": "missed", "asset": "WS-01", "patch": "KB111"}]
    trends.enrich_first_seen(records, "ninjaone")

    _, persisted = tmp_cache.load("first_seen_ninjaone")
    assert stale_key not in persisted


# --------------------------------------------------------- record_metric ----

def test_record_metric_creates_and_updates_todays_entry(tmp_cache):
    trends.record_metric("ninja", {"missed": 5})
    trends.record_metric("ninja", {"missed": 7})  # same-day refresh should overwrite, not duplicate

    _, hist = tmp_cache.load("history")
    todays = [h for h in hist if h["date"] == datetime.date.today().isoformat()]
    assert len(todays) == 1
    assert todays[0]["ninja"] == {"missed": 7}


# ------------------------------------------------- patch-cycle date logic ----

def test_patch_tuesday_is_the_second_tuesday_of_the_month():
    # Well-known reference dates (Microsoft's actual Patch Tuesday releases).
    assert trends._patch_tuesday(2023, 10) == datetime.date(2023, 10, 10)
    assert trends._patch_tuesday(2024, 1) == datetime.date(2024, 1, 9)


def test_add_working_days_skips_the_weekend():
    friday = datetime.date(2024, 1, 5)
    assert trends._add_working_days(friday, 1) == datetime.date(2024, 1, 8)  # the following Monday


def test_behind_schedule_is_none_when_the_patch_name_has_no_dated_month():
    p = {"patch": "Google Chrome 126 (enterprise MSI)"}
    assert trends._behind_schedule(p, datetime.date(2026, 1, 1)) is None


def test_behind_schedule_true_once_past_rollout_plus_grace():
    p = {"patch": "2024-01 Cumulative Update for Windows 11 (KB5034123)"}
    # Patch Tuesday 2024-01-09 + 9d rollout + 5 working days grace -> 2024-01-25
    assert trends._behind_schedule(p, datetime.date(2024, 1, 20)) is False
    assert trends._behind_schedule(p, datetime.date(2024, 2, 1)) is True


def test_ann_suppressed_true_for_a_raised_kb():
    p = {"patch": "... (KB5034123)"}
    ann = {"kb:KB5034123": {"status": "raised"}}
    assert trends._ann_suppressed(p, ann) is True


def test_ann_suppressed_true_for_a_risk_accepted_asset():
    p = {"asset": "WS-01", "patch": "no kb here"}
    ann = {"asset:WS-01": {"status": "risk_accepted"}}
    assert trends._ann_suppressed(p, ann) is True


def test_ann_suppressed_false_when_no_matching_annotation():
    p = {"asset": "WS-01", "patch": "... (KB5034123)"}
    assert trends._ann_suppressed(p, {}) is False
