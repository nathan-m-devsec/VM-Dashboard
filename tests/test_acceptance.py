"""Definition of done, section 15 - checked against a running instance.

These are not unit tests. They ask the live app the questions a manager will
ask in the demo, and they skip rather than fail when nothing is listening, so
`pytest tests/` stays green offline.

    python -m app.main                             # in another shell
    python -m pytest tests/test_acceptance.py -v

Two of them WRITE to the board and are marked `mutates_live_data`, which
pytest.ini deselects by default. They are not disabled - they are the only
tests that prove the reinstate and decide paths work end to end - but they must
be an explicit choice, because their writes are real and permanent:

    python -m pytest -m mutates_live_data
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

import pytest

from app.config import settings

# Read the port from the app's own settings rather than repeating it. When this
# was a literal it kept pointing at 8010 after the app moved to 8020, so every
# test in this file skipped itself -- "no instance on :8010" reads like nothing
# is running, not like the suite is asking the wrong door. Worse, 8010 is the
# original standalone dashboard's port: had that still been up, these tests
# would have passed or failed against a different application entirely.
BASE = f"http://127.0.0.1:{settings.port}"

# The CSRF guard rejects a write without this, so a request that omits it never
# reaches the validation these tests are actually about -- the reason-required
# check was asserting 400 and getting 403. The browser sends it on every write
# (wall.js adds it centrally); these are the only callers that speak raw HTTP.
FETCH = {"X-Requested-With": "fetch"}


def _get(path: str):
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return json.load(r)


def _text(path: str) -> str:
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


try:
    urllib.request.urlopen(BASE + "/healthz", timeout=3).close()
    LIVE = True
except Exception:  # noqa: BLE001 - any failure to reach it means "not running"
    LIVE = False

pytestmark = pytest.mark.skipif(LIVE is False, reason=f"no instance on {BASE}")


# 1 -----------------------------------------------------------------------


def test_runs_on_its_configured_port():
    """Reachable on the port the app says it uses, and reporting healthy."""
    assert _get("/healthz")["ok"] is True


# 2 -----------------------------------------------------------------------


def test_real_nvd_epss_kev_and_redhat_data_is_flowing():
    names = {s["name"]: s for s in _get("/healthz")["sources"]}
    for required in ("NVD CVE API", "FIRST EPSS", "CISA KEV", "Red Hat Security Data"):
        assert required in names, f"{required} has never run"
        assert names[required]["last_run_at"], f"{required} has no last_run_at"

    estate = _get("/api/wall")["estate"]
    assert estate["cves_tracked"] > 100
    assert estate["kev_entries"] > 500


def test_epss_history_accumulates_rather_than_being_overwritten():
    """More than one day of scores per CVE is the whole movers panel."""
    assert _get("/api/wall")["estate"]["epss_days"] > 1
    movers = _get("/api/movers")
    assert movers, "no EPSS movement recorded"
    assert all(len(m["series"]) > 1 for m in movers)


# 3 -----------------------------------------------------------------------


def test_answerable_is_reported_per_plane_and_never_pooled():
    planes = {p["plane"]: p for p in _get("/api/wall")["planes"]}
    assert set(planes) == {"corporate", "product"}
    for p in planes.values():
        assert p["tracked"] > 0
        assert 0 <= p["answerable_pct"] <= 100
        # Every percentage must be reproducible from its own two counts.
        assert round(p["answered"] / p["tracked"] * 100, 1) == p["answerable_pct"]


def test_the_confidence_states_produced_are_real_and_varied():
    """Both answers and unknowns must appear, and each must be reachable.

    This used to assert all five states were non-zero, which held against the
    seeded estate because the seed was built to exercise every branch. Against
    the real estate it does not: NOT_SCANNED needs a vendor whose hosts are ALL
    stale, and this estate is ~98% Insight Agent reporting well inside the
    window. Its absence is a fact about the estate, not a broken resolver, and
    a test that forces it would push us to manufacture staleness.
    """
    states = {c["state"]: c["count"] for c in _get("/api/wall")["confidence"]}
    assert len(states) == 5, "all five states must be defined even when unused"

    produced = {k: v for k, v in states.items() if v > 0}
    assert len(produced) >= 3, f"suspiciously few states in use: {produced}"

    # An answer of each kind, and at least one honest unknown.
    assert states.get("vulnerable", 0) > 0
    assert states.get("confirmed_absent", 0) > 0
    assert (
        states.get("present_version_unknown", 0)
        + states.get("outside_toolset", 0)
        + states.get("not_scanned", 0)
    ) > 0


def test_unknowns_are_not_quietly_disappearing():
    """The board's whole thesis is how much of it is unknown.

    If unknowns ever fell to near zero it would almost certainly mean the
    resolver had started guessing rather than that the estate became knowable.
    """
    states = {c["state"]: c["count"] for c in _get("/api/wall")["confidence"]}
    total = sum(states.values()) or 1
    unknown = (
        states.get("present_version_unknown", 0)
        + states.get("outside_toolset", 0)
        + states.get("not_scanned", 0)
    )
    assert unknown / total > 0.05, (
        f"only {unknown}/{total} findings are unknown - check the resolver is not "
        "inferring coverage it cannot evidence"
    )


# 4 -----------------------------------------------------------------------


def test_a_rhel_advisory_arrived_from_red_hat_not_from_news():
    caught = _get("/api/wall")["caught"]
    inventory_rows = [c for c in caught if c["tag"] == "INVENTORY"]
    assert inventory_rows, "nothing on the board arrived by inventory"

    row = inventory_rows[0]
    assert "RHSA" in row["title"], row["title"]
    assert "access.redhat.com" in (row["url"] or "")
    assert "news" in row["miss"].lower()


# 5 -----------------------------------------------------------------------


def test_intake_lists_dropped_items_with_reasons():
    intake = _get("/api/intake")
    assert intake["dropped_total"] > 0
    assert intake["dropped"], "dropped items exist but none are rendered"
    for item in intake["dropped"]:
        assert item["reason"].strip(), f"item {item['item_id']} dropped with no reason"
        assert item["lane"]


@pytest.mark.mutates_live_data
def test_reinstate_moves_an_item_back_and_keeps_the_original_reason():
    """Reinstates a real dropped item and does NOT undo it.

    Nothing here can undo it: there is no un-reinstate, by design - the record
    of the correction is meant to survive. So this is a deliberate write to the
    board, not a test fixture.
    """
    intake = _get("/api/intake")
    candidates = [d for d in intake["dropped"] if not d["reinstated"]]
    if not candidates:
        pytest.skip("everything dropped has already been reinstated")

    target = candidates[0]
    before = intake["dropped_total"]

    req = urllib.request.Request(
        f"{BASE}/api/intake/{target['item_id']}/reinstate", method="POST",
        headers=FETCH,
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        result = json.load(r)
    assert result["ok"] is True

    after = _get("/api/intake")
    assert after["dropped_total"] == before - 1
    assert target["item_id"] not in {d["item_id"] for d in after["dropped"]}
    assert after["reinstated_count"] >= 1


def test_no_drop_lane_never_records_a_drop():
    for lane in _get("/api/intake")["lanes"]:
        if not lane["may_drop"]:
            assert lane["dropped"] == 0, f"{lane['label']} dropped {lane['dropped']}"


# 6 -----------------------------------------------------------------------


def test_advisory_coverage_names_the_unwired_vendors():
    coverage = {c["vendor"]: c for c in _get("/api/coverage")}

    for vendor in ("BeyondTrust Corporation", "Pure Storage", "Veeam"):
        assert vendor in coverage, f"{vendor} missing from the coverage panel"
        assert coverage[vendor]["feed_wired"] is False, f"{vendor} is shown as wired"
        assert coverage[vendor]["notes"].strip(), f"{vendor} has no reason recorded"

    # Vendor PSIRT feeds. The panel says what each is cut
    # down to, so "wired" never reads as "every product covered".
    for vendor in ("Cisco", "Oracle", "Palo Alto Networks", "SonicWall Inc."):
        assert coverage[vendor]["feed_wired"] is True, f"{vendor} is shown as unwired"
        assert coverage[vendor]["notes"].strip()

    # Red Hat is the deliberate exception: milestone 6 wired it. The panel still
    # names it, and says it was the gap, rather than silently going green.
    assert coverage["Red Hat"]["feed_wired"] is True
    assert "WIRED IN THIS BUILD" in coverage["Red Hat"]["notes"]


# 7 -----------------------------------------------------------------------


def test_every_finding_opens_a_drawer_carrying_its_evidence():
    rows = _get("/api/threats?limit=400")["rows"]
    assert rows

    # One of each state, so no branch of the resolver ships an empty drawer.
    by_state: dict[str, int] = {}
    for row in rows:
        by_state.setdefault(row["confidence"], row["id"])

    for state, finding_id in by_state.items():
        detail = _get(f"/api/threats/{finding_id}")
        assert detail["evidence"], f"{state} has no evidence"
        assert detail["why"].strip(), f"{state} has no why-this-state text"
        assert detail["recommended_action"].strip(), f"{state} has no action"
        for entry in detail["evidence"]:
            assert entry["label"] and entry["value"] != ""


def test_confirmed_absent_always_shows_its_coverage_evidence():
    """Guardrail 5: never a green tick without the proof behind it."""
    # Every age: the list opens on the last 7 days, and an absent finding is
    # rarely new (often no rows at all in a week).
    rows = _get("/api/threats?confidence=confirmed_absent&since=all&limit=50")["rows"]
    assert rows, "no confirmed-absent findings to check"

    for row in rows[:15]:
        evidence = {e["label"] for e in _get(f"/api/threats/{row['id']}")["evidence"]}
        assert evidence & {
            "Hosts with coverage",
            "Product family matches",
        }, f"{row['cve_id']} claims absent with no coverage evidence: {evidence}"


# 8 -----------------------------------------------------------------------


def test_every_view_states_where_its_data_came_from():
    """Guardrail 1, both directions.

    Seeded data must carry the mock badge; real data must say it is real and
    name its source. The original test asserted the badge was always present,
    which silently became wrong the moment the inventory became real - a board
    that says nothing about provenance is the failure this guards against.
    """
    mock = _get("/healthz")["mock_inventory"]

    for path in ("/", "/intake", "/analyst", "/supply", "/ai"):
        html = _text(path)
        if mock:
            assert "mockbadge" in html, f"{path} has seeded data but no mock badge"
            assert "What is mock" in html, f"{path} does not say what is seeded"
        else:
            assert "mockbadge" not in html, f"{path} shows a mock badge over real data"
            assert "Live inventory" in html, f"{path} does not state its data is live"
            assert "Rapid7" in html, f"{path} does not name the inventory source"
            # Partial scope stated plainly: this is UK/EU only.
            assert "UK/EU only" in html, f"{path} does not state its scope"


def test_no_seeded_hosts_remain_when_the_board_claims_to_be_live():
    """Real and invented hosts must never share the table."""
    if _get("/healthz")["mock_inventory"]:
        pytest.skip("board is in seeded mode")

    # Every asset should come from the console collector, nothing else.
    estate = _get("/api/wall")["estate"]
    assert estate["hosts"] > 0
    assert estate["corporate_hosts"] + estate["product_hosts"] == estate["hosts"]


ACCUSATIONS = ("breach", "compromis", "hacked", "victim", "ransomed", "attacked")


def test_no_vendor_is_ever_depicted_as_compromised():
    from app.routes.vendors import STATES

    payload = _get("/api/vendors")
    # Derived from the state table, not a copy of it. The copy went stale the
    # moment a legitimate fourth state was added ("Not watchable by name"), and
    # a list that breaks on every honest change trains people to widen it
    # without reading it. The property that actually matters is checked
    # directly below: no state label may ACCUSE a vendor of anything.
    allowed = {s["label"] for s in STATES.values()}
    for label in allowed:
        assert not any(word in label.lower() for word in ACCUSATIONS), (
            f"the state label {label!r} accuses a vendor"
        )

    for vendor in payload["vendors"]:
        assert vendor["state_label"] in allowed, (
            f"{vendor['name']} carries an unexpected state: {vendor['state_label']}"
        )
        # Only the vendor's OWN fields, not the payload-level disclaimer, which
        # necessarily contains the word "breached" in order to disclaim it.
        own = " ".join(
            str(vendor.get(f) or "")
            for f in ("name", "touches", "state_label", "category", "owner_team")
        ).lower()
        for word in ACCUSATIONS:
            assert word not in own, f"{vendor['name']} row contains '{word}'"


LEAK_TITLE = re.compile(
    r"^Leak-site activity: \d+ claims? against .+ organisations in \S+$"
)


def test_leak_site_data_is_aggregated_and_carries_no_victim():
    """ransomware.live publishes real named victims of unverified claims.

    The rendered title is checked against the aggregate shape rather than
    searched for keywords - the summary deliberately explains that victim names
    were discarded, so a naive keyword search matches its own disclaimer.
    """
    rows = [d for d in _get("/api/intake")["dropped"] if "Leak-site" in d["title"]]
    rows += [c for c in _get("/api/wall")["caught"] if "Leak-site" in c["title"]]
    if not rows:
        pytest.skip("no leak-site items in this window")

    for row in rows:
        assert LEAK_TITLE.match(row["title"]), (
            f"leak-site title is not the aggregate shape: {row['title']!r}"
        )


# Provenance ---------------------------------------------------------------


def test_every_queue_row_links_to_its_source():
    for row in _get("/api/wall")["queue"]:
        assert row["url"], f"queue row has no source link: {row['title'][:60]}"
        assert row["url"].startswith("https://")


def test_every_collection_health_row_links_to_the_endpoint_it_polls():
    for source in _get("/healthz")["sources"]:
        assert source["url"].startswith("http"), f"{source['name']} has no endpoint"


def test_every_wired_vendor_links_to_the_feed_that_covers_it():
    for row in _get("/api/coverage"):
        if row["feed_wired"]:
            assert row["feed_url"], f"{row['vendor']} is wired to nothing"
            assert row["feed_url"].startswith("http")


def test_every_finding_offers_a_way_to_check_it():
    rows = _get("/api/threats?limit=60")["rows"]
    for row in rows:
        detail = _get(f"/api/threats/{row['id']}")
        assert detail["links"], f"{row['cve_id']} offers no external reference"
        for link in detail["links"]:
            assert link["url"].startswith("https://"), link
        # Whatever is labelled a vendor advisory must actually be one.
        from app.jobs.enrich import ADVISORY_HOSTS

        for link in detail["links"]:
            if link["label"] == "Vendor advisory":
                assert any(h in link["url"] for h in ADVISORY_HOSTS), (
                    f"{row['cve_id']} labels a non-advisory URL as the vendor advisory: "
                    f"{link['url']}"
                )


def test_dropped_and_caught_items_link_to_the_article():
    for item in _get("/api/intake")["dropped"][:20]:
        assert item["url"], f"dropped item {item['item_id']} has no link"
    for row in _get("/api/wall")["caught"]:
        assert row["url"], f"caught row has no link: {row['title'][:60]}"


def test_movers_link_to_both_the_cve_and_the_score():
    for m in _get("/api/movers"):
        assert m["nvd_url"] and m["url"]
        assert "first.org" in m["url"]


# Advisory only ------------------------------------------------------------


def test_nothing_is_ticketed_or_assigned_automatically():
    """Guardrail 3: the board advises, it does not act."""
    for row in _get("/api/threats?limit=100")["rows"]:
        assert row["ticket"] == "—", f"{row['cve_id']} carries a ticket reference"


# Human decisions on findings ----------------------------------------------


def test_accepting_risk_requires_a_reason():
    """A decision with no reason is indistinguishable from a mistake later."""
    rows = _get("/api/threats?limit=5")["rows"]
    if not rows:
        pytest.skip("no findings")

    req = urllib.request.Request(
        f"{BASE}/api/threats/{rows[0]['id']}/decide",
        method="POST",
        data=json.dumps({"state": "accepted", "reason": ""}).encode(),
        headers={"Content-Type": "application/json", **FETCH},
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=30)
    assert exc.value.code == 400


@pytest.mark.mutates_live_data
def test_an_accepted_finding_is_filtered_not_hidden():
    """Accepting risk must never delete evidence or make a finding vanish.

    That would rebuild the failure this whole board exists to fix, one level
    up from the dropped-items problem.

    The `finally` reopens the finding, but reopening deliberately keeps the
    audit trail: `state_by` stays set and the reason grows another "REOPENED.
    Previous decision: ..." prefix. So this does not fully clean up after
    itself, and cannot without defeating the thing it is testing.
    """
    rows = _get("/api/threats?limit=5")["rows"]
    if not rows:
        pytest.skip("no findings")
    finding_id = rows[0]["id"]

    def decide(state, reason):
        req = urllib.request.Request(
            f"{BASE}/api/threats/{finding_id}/decide",
            method="POST",
            data=json.dumps({"state": state, "reason": reason}).encode(),
            headers={"Content-Type": "application/json", **FETCH},
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)

    try:
        result = decide("accepted", "test acceptance")
        assert result["state"] == "accepted"
        # An acceptance must expire, or it silently becomes permanent.
        assert result["review_at"], "acceptance carries no review date"

        in_default = {r["id"] for r in _get("/api/threats?limit=400")["rows"]}
        in_accepted = {r["id"] for r in _get("/api/threats?state=accepted&limit=100")["rows"]}
        assert finding_id not in in_default, "accepted findings clutter the working view"
        assert finding_id in in_accepted, "an accepted finding disappeared entirely"

        # The evidence survives the decision.
        detail = _get(f"/api/threats/{finding_id}")
        assert detail["evidence"], "accepting risk destroyed the evidence"
        assert detail["state_reason"]
    finally:
        decide("open", "")
