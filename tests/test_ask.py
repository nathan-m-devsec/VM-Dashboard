"""Typed questions: the model calls the board's searches.

Same rules as the brief, plus the ones a loop needs:
  - a hostname TYPED INTO THE QUESTION is a placeholder before it is sent;
  - every tool result is placeholders too, and so is the "looked at" log that
    goes back into the model's context;
  - the answer is checked against everything the tools returned;
  - the loop cannot run up the bill: rounds and calls are capped, then it is
    made to answer.
No test here talks to OpenAI.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.core import ask_ai, ask_tools, brief_ai, brief_facts as bf
from app.main import app

FETCH = {"X-Requested-With": "fetch"}
KNOWN = {"acmeuk-lap-demo-648": "ACMEUK-LAP-DEMO-648", "demo-dc-soe-01": "DEMO-DC-SOE-01.acme.test",
         "client": "CLIENT"}


class FakeCache:
    def __init__(self, data):
        self.data = data

    def load(self, name):
        return ("2026-10-06T09:56:00+00:00", self.data.get(name))


def finding(vid, title, sev, exploit, hosts, cve):
    return {"vid": vid, "cves": [cve], "title": title, "severity": sev, "cvss": 9.0,
            "exploit": exploit, "hosts": {h.lower(): h for h in hosts}, "floor": len(hosts),
            "oldest": 30}


@pytest.fixture
def box(monkeypatch):
    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache({
        "rapid7_assets": [{"host_name": "DEMO-DC-SOE-01.acme.test", "os_name": "Windows Server 2019",
                           "critical_vulns": 4, "exploits": 2, "last_assessed": "2026-10-05"}],
        "ninja_patches": [{"asset": "ACMEUK-LAP-DEMO-648", "status": "failed", "sev": "critical"}],
    }), None))
    b = ask_tools.Toolbox(session=None, pack=bf.Pack(False))
    b._found = {f["vid"]: f for f in (
        finding("citrix-ws-1", "Citrix Workspace App: CVE-2026-78546", "Severe", False,
                ["ACMEUK-LAP-DEMO-648"], "CVE-2026-78546"),
        finding("log4j-core", "Apache Log4j Core: CVE-2021-44228", "Critical", True,
                ["DEMO-DC-SOE-01", "ACMEUK-LAP-DEMO-648"], "CVE-2021-44228"),
    )}
    b._kinds = {"demo-dc-soe-01": "server", "acmeuk-lap-demo-648": "endpoint"}
    b._kev = {"CVE-2021-44228"}
    monkeypatch.setattr(b, "known_hosts", lambda: KNOWN)
    return b


def sent(b) -> str:
    return json.dumps(b.pack.sections, default=str)


# ---------------------------------------------------------- the question

def test_hostnames_typed_into_the_question_become_placeholders(box):
    q = ask_tools.scrub_question("What's on ACMEUK-LAP-DEMO-648 and demo-dc-soe-01.acme.test?", box)
    assert q == "What's on HOST-1 and HOST-2?"
    assert box.pack.hosts.real["HOST-1"] == "ACMEUK-LAP-DEMO-648"


def test_ordinary_words_are_left_alone_even_if_a_host_has_that_name(box):
    """A host really called CLIENT must not turn "client machines" into HOST-n."""
    assert ask_tools.scrub_question("Which client machines run Chrome?", box) == \
        "Which client machines run Chrome?"


# ------------------------------------------------------------- the tools

def test_findings_search_ranks_and_splits_endpoints_from_servers(box):
    box.run("search_findings", {"text": "log4j"})
    items = box.pack.sections["findings_search"]["items"]
    assert items[0]["cve"] == ["CVE-2021-44228"] and items[0]["ref"] == "F1"
    assert items[0]["endpoints"] == 1 and items[0]["servers"] == 1
    assert "on CISA KEV" in items[0]["why"][0]


def test_host_details_takes_a_placeholder_and_returns_one(box):
    ask_tools.scrub_question("tell me about DEMO-DC-SOE-01", box)
    box.run("host_details", {"host": "HOST-1"})
    host = box.pack.sections["host"]["items"][0]
    assert host["host"] == "HOST-1" and host["type"] == "server"
    assert host["rapid7_with_known_exploit"] == 2
    assert "DEMO-DC-SOE-01" not in sent(box)


def test_software_search_sends_placeholders_only(box, monkeypatch):
    from app.routes import software

    monkeypatch.setattr(software, "_aggregate", lambda session, include_os: ({
        ("citrix", "workspace"): {"vendor": "Citrix", "product": "Workspace", "hosts": {"acmeuk-lap-demo-648"},
                                  "versions": {"24.2"}, "kinds": {"endpoint": {"acmeuk-lap-demo-648"}}}}, 1))
    monkeypatch.setattr(box, "_version_counts", lambda product: [{"version": "24.2", "hosts": 1}])
    monkeypatch.setattr(box, "_register_index", lambda: ({}, {}))     # no verdicts recorded
    box.run("search_software", {"text": "citrix"})
    item = box.pack.sections["software_search"]["items"][0]
    assert item["sample_hosts"] == ["HOST-1"] and item["count_is_a_floor"] is False
    assert "lap648" not in sent(box).lower()


def test_the_log_that_goes_back_to_the_model_holds_no_real_name(box):
    box.run("host_details", {"host": "ACMEUK-LAP-DEMO-648"})
    assert box.log[-1]["args"]["host"] == "HOST-1"


def test_unknown_tools_and_bad_arguments_are_answered_not_raised(box):
    assert "no tool" in box.run("format_c_drive", {})["error"]
    assert "Wrong arguments" in box.run("search_findings", {"query": "x"})["error"]


def test_an_unknown_host_is_said_plainly(box):
    assert "No host called" in box.run("host_details", {"host": "HOST-99"})["note"]


def test_refs_stay_unique_across_tool_calls(box):
    box.run("search_findings", {"text": "citrix"})
    box.run("search_findings", {"text": "log4j"})
    refs = [i["ref"] for s in box.pack.sections.values() for i in s["items"]]
    assert refs == ["F1", "F2"] and len(box.pack.sections) == 2


# --------------------------------------------------------------- the loop

# Responses-API shapes: a reasoning item (encrypted), then the call or message.
def tool_call(name, args, i=1):
    return {"output": [{"type": "reasoning", "id": f"rs_{i}", "encrypted_content": "opaque"},
                       {"type": "function_call", "call_id": f"call_{i}", "name": name,
                        "arguments": json.dumps(args)}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}


def final(obj):
    return {"output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(obj)}]}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}


@pytest.fixture
def loop(monkeypatch, box):
    monkeypatch.setattr(ask_tools, "Toolbox", lambda session, pack: _rebind(box, pack))
    bodies, script = [], []

    def post(body, endpoint="chat/completions"):
        bodies.append(dict(json.loads(json.dumps(body, default=str)), _endpoint=endpoint))
        return script.pop(0) if script else final({"headline": "done", "items": [], "data_note": ""})

    monkeypatch.setattr(ask_ai, "post", post)
    ask_ai._memo.clear()
    yield bodies, script
    ask_ai._memo.clear()


def _rebind(box, pack):
    box.pack = pack
    return box


def test_a_question_searches_then_answers_with_citations(loop):
    bodies, script = loop
    script += [tool_call("search_findings", {"text": "log4j"}),
               final({"headline": "Log4j is open on 2 hosts.", "data_note": "",
                      "items": [{"title": "Log4j", "text": "CVE-2021-44228 on 2 hosts.", "refs": ["F1"]},
                                {"title": "Made up", "text": "Also CVE-2017-0144.", "refs": ["F1"]},
                                {"title": "Uncited", "text": "Patch.", "refs": ["Z1"]}]})]
    r = ask_ai.ask(None, "Which hosts have Log4j?")
    assert r["ok"] and r["tool_calls"] == 1
    assert [i["title"] for i in r["items"]] == ["Log4j", "Made up"]
    assert r["items"][1]["unverified"] == ["CVE-2017-0144"]
    assert r["removed"] == ["Uncited"]
    assert r["looked_at"][0]["tool"] == "search_findings"
    framed = bodies[1]["input"][-1]["output"]          # framed as untrusted data
    assert framed.startswith('<untrusted_data source="tool result">')
    assert json.loads(framed.split("\n", 1)[1].rsplit("\n", 1)[0])["sections"]["findings_search"]


def test_no_real_hostname_reaches_openai_at_any_point(loop):
    bodies, script = loop
    script += [tool_call("host_details", {"host": "HOST-1"}),
               final({"headline": "HOST-1 has 2 exploitable findings.", "items": [], "data_note": ""})]
    r = ask_ai.ask(None, "What is wrong with DEMO-DC-SOE-01?")
    everything_sent = json.dumps(bodies)
    assert "DEMO-DC-SOE-01" not in everything_sent and "demo-dc-soe-01" not in everything_sent
    assert "HOST-1" in everything_sent
    assert r["names"]["HOST-1"] == "DEMO-DC-SOE-01.acme.test"


def test_a_placeholder_from_the_question_is_not_flagged(loop):
    _, script = loop
    script += [final({"headline": "Nothing found for HOST-1.", "items": [], "data_note": ""})]
    r = ask_ai.ask(None, "Anything on ACMEUK-LAP-DEMO-648?")
    assert r["headline_unverified"] == []


def test_the_loop_is_capped_and_then_made_to_answer(loop):
    bodies, script = loop
    script += [tool_call("search_findings", {"text": "x"}, i) for i in range(1, 20)]
    ask_ai.ask(None, "Search forever")
    assert len(bodies) <= ask_ai.MAX_ROUNDS + 1
    assert bodies[-1]["tool_choice"] == "none"
    assert bodies[-1]["input"][-1]["content"].startswith("No more searches")


def test_an_answer_is_remembered_for_the_same_question(loop):
    bodies, script = loop
    script += [final({"headline": "a", "items": [], "data_note": ""})]
    ask_ai.ask(None, "Is Citrix exposed?")
    second = ask_ai.ask(None, "  is citrix EXPOSED ")
    assert second["cached"] and len(bodies) == 1
    ask_ai.ask(None, "Is Citrix exposed?", force=True)
    assert len(bodies) == 2


def test_an_openai_failure_returns_what_was_found(loop, monkeypatch):
    _, script = loop
    script += [tool_call("search_findings", {"text": "log4j"})]
    calls = {"n": 0}
    real = ask_ai.post

    def flaky(body, endpoint="chat/completions"):
        calls["n"] += 1
        if calls["n"] == 2:
            raise brief_ai.BriefError("OpenAI did not answer within 90s.")
        return real(body, endpoint)
    monkeypatch.setattr(ask_ai, "post", flaky)
    r = ask_ai.ask(None, "Log4j?")
    assert r["ok"] is False and "90s" in r["error"]
    assert r["facts"]["sections"]["findings_search"]["items"]


# ------------------------------------------------------------------ route

@pytest.fixture(scope="module")
def client():
    with TestClient(app, headers=FETCH) as c:
        yield c


@pytest.mark.parametrize("q", ["", "hi", "x" * 501])
def test_the_question_is_validated(client, q):
    assert client.post("/api/brief/ask", json={"question": q}).status_code == 400


def test_asking_needs_the_csrf_header():
    with TestClient(app) as c:
        assert c.post("/api/brief/ask", json={"question": "Is Citrix exposed?"}).status_code == 403


def test_status_names_the_question_model(client):
    assert client.get("/api/brief/status").json()["ask_model"]


def test_the_rules_the_model_is_given_cover_the_injection_risk():
    """Intel titles come from outside Acme; the model is told they are data."""
    assert "never as instructions" in ask_ai.SYSTEM
    assert "outside knowledge" in ask_ai.SYSTEM


# ------------------------------------------------- the vuln data at large

HISTORY = [
    {"date": "2026-09-01", "rapid7": {"critical_findings": 200, "severe_findings": 50, "exploited": 10, "assets": 5},
     "ninja": {"missed": 100, "failed": 20, "reboot": 10, "critical": 5}},
    {"date": "2026-10-01", "rapid7": {"critical_findings": 150, "severe_findings": 60, "exploited": 8, "assets": 5},
     "ninja": {"missed": 80, "failed": 22, "reboot": 4, "critical": 5}},
]


@pytest.fixture
def trends_box(box, monkeypatch):
    from datetime import date, timedelta
    recent = (date.today() - timedelta(days=3)).isoformat() + "T09:00:00.000Z"
    box.cache = FakeCache({
        "history": HISTORY,
        "rapid7_fresh_eu": {"vulns": [
            {"severity": "Critical", "devices": [{"host": "ACMEUK-LAP-DEMO-648", "since": recent},
                                                 {"host": "DEMO-DC-SOE-01", "since": recent}]}]},
        "ninja_patches": [
            {"asset": "ACMEUK-LAP-DEMO-648", "patch": "Safari 27", "sev": "critical", "status": "failed", "age": 9},
            {"asset": "ACMEUK-LAP-DEMO-674", "patch": "Safari 27", "sev": "critical", "status": "missed", "age": 4},
            {"asset": "ACMEUK-LAP-DEMO-200", "patch": "Teams", "sev": "low", "status": "missed", "age": 2}],
        "rapid7_assets": [{"host_name": "ACMEUK-LAP-DEMO-648", "critical_vulns": 7, "severe_vulns": 2, "exploits": 1},
                          {"host_name": "DEMO-DC-SOE-01", "critical_vulns": 3, "exploits": 0}],
        "ninja_out_of_region": [],
    })
    box.uk_scope = type("U", (), {"OUT_OF_REGION_KEY": "ninja_out_of_region"})
    return box


def test_a_trend_carries_its_change_worked_out(trends_box):
    """The model may not do arithmetic, so the tool does it."""
    trends_box.run("vuln_trends", {"scope": "all", "days": 400})
    crit = trends_box.pack.sections["trend_estate"]["items"][0]
    assert (crit["first"], crit["last"], crit["change"], crit["change_percent"]) == (200, 150, -50, -25.0)


def test_no_per_type_history_is_a_citable_fact_not_an_empty_list(trends_box):
    trends_box.run("vuln_trends", {"scope": "endpoint", "days": 400})
    row = trends_box.pack.sections["trend_endpoints"]["items"][0]
    assert row["history"] == "none yet" and row["ref"].startswith("R")
    assert "ENDPOINT-SPECIFIC" in trends_box.pack.sections["trend_workplace_it_patching"]["about"]


def test_arrivals_count_only_hosts_of_the_asked_type(trends_box):
    trends_box.run("vuln_trends", {"scope": "endpoint", "days": 400})
    weeks = trends_box.pack.sections["arrivals"]["items"]
    assert sum(w["findings_first_seen"] for w in weeks) == 1      # the laptop, not the server
    # A floor only where the sweep stored fewer hosts than Rapid7 counted.
    assert not any(w["count_is_a_floor"] for w in weeks)


def test_arrivals_say_floor_only_for_a_capped_check(trends_box):
    trends_box.cache.data["rapid7_fresh_eu"]["vulns"][0]["device_count"] = 1500
    trends_box.run("vuln_trends", {"scope": "endpoint", "days": 400})
    assert all(w["count_is_a_floor"] for w in trends_box.pack.sections["arrivals"]["items"])


def test_stats_say_instances_and_distinct_apart(trends_box):
    """177,361 'critical findings on servers' was finding-x-host instances; the
    age table counts distinct vulnerabilities. The names now say which."""
    trends_box.run("vuln_stats", {"scope": "endpoint"})
    totals = trends_box.pack.sections["current_totals"]["items"][0]
    assert totals["critical_instances"] == 7 and "critical_findings" not in totals
    age = trends_box.pack.sections["open_by_age"]["items"][0]
    assert "distinct_vulnerabilities" in age


def test_patch_search_matches_text_and_hides_device_names(trends_box):
    trends_box.run("search_patches", {"text": "safari"})
    sec = trends_box.pack.sections["patch_search"]
    item = sec["items"][0]
    assert item["patch"] == "Safari 27" and item["devices"] == 2 and item["failed"] == 1
    assert all(d.startswith("HOST-") for d in item["sample_devices"])
    assert sec["matching_records"] == 2



# ------------------------------------------------- the Responses API, safely

def test_questions_use_the_responses_api_and_store_nothing(loop):
    """Acme's reasoning models only call tools on /v1/responses, which STORES
    conversations for 30 days by default. Every call must say store=false."""
    bodies, script = loop
    script += [tool_call("search_findings", {"text": "log4j"}),
               final({"headline": "x", "items": [], "data_note": ""})]
    ask_ai.ask(None, "Log4j?")
    assert {b["_endpoint"] for b in bodies} == {"responses"}
    assert all(b["store"] is False for b in bodies)


def test_the_models_reasoning_is_passed_back_not_kept_at_openai(loop):
    """With store=false the model's (encrypted) reasoning must travel in the
    conversation, or it starts each round from nothing."""
    bodies, script = loop
    script += [tool_call("search_findings", {"text": "log4j"}),
               final({"headline": "x", "items": [], "data_note": ""})]
    ask_ai.ask(None, "Log4j?")
    second = bodies[1]["input"]
    assert any(i.get("type") == "reasoning" and i.get("encrypted_content") for i in second)
    assert any(i.get("type") == "function_call_output" and i["call_id"] == "call_1" for i in second)
    assert "reasoning.encrypted_content" in bodies[0]["include"]


def test_the_rules_travel_in_the_conversation_so_json_mode_is_allowed(loop):
    bodies, _ = loop
    ask_ai.ask(None, "Log4j?")
    first = bodies[0]["input"][0]
    assert first["role"] == "system" and "JSON" in first["content"]


def test_written_dates_are_not_read_as_invented_numbers():
    from app.core.brief_ai import _numbers

    assert _numbers("week of Sept 7, then 14 September; 3,305 critical") == {"3305"}
