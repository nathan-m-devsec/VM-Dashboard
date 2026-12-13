"""The AI brief: what the model may see, and what happens to what it says.

The rules these hold, in the order they matter:
  1. No hostname or repository name ever goes to OpenAI -- placeholders only.
  2. Anything the model says that is not in the data is caught: a point that
     cites nothing is removed, an invented CVE / host / number is marked.
  3. The board ranks (KEV, exploit, critical, hosts), not the model.
  4. A brief is not paid for twice while the data has not changed.
No test here talks to OpenAI.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.core import brief_ai, brief_facts as bf
from app.main import app

FETCH = {"X-Requested-With": "fetch"}


class FakeCache:
    def __init__(self, data):
        self.data = data

    def load(self, name):
        return ("2026-10-06T07:58:00+00:00", self.data.get(name))


NINJA = [
    {"asset": "ACMEUK-LAP-DEMO-648", "patch": "Safari 27", "sev": "critical", "status": "failed", "age": 9, "offline": True, "last_seen": 0},
    {"asset": "ACMEUK-LAP-DEMO-648", "patch": "Xcode 26.5", "sev": "critical", "status": "missed", "age": 4, "offline": True, "last_seen": 0},
    {"asset": "ACMEUK-LAP-DEMO-674", "patch": "Safari 27", "sev": "critical", "status": "failed", "age": 9, "offline": False, "last_seen": 1},
    {"asset": "ACMEUK-LAP-DEMO-112", "patch": "Driver", "sev": "", "status": "reboot", "age": 19, "offline": True, "last_seen": 19},
    {"asset": "ACMEUK-LAP-DEMO-200", "patch": "Teams", "sev": "low", "status": "missed", "age": 2, "offline": False, "last_seen": 0},
]
ASSETS = [
    {"host_name": "DEMO-DC-SQL-01.acme.test", "os_name": "Microsoft Windows Server 2019", "critical_vulns": 9, "exploits": 3, "risk_score": 900},
    {"host_name": "DEMO-DC-WEB-02", "os_name": "Ubuntu Linux 22.04", "critical_vulns": 2, "exploits": 0, "risk_score": 50},
    {"host_name": "ACMEUK-LAP-DEMO-648", "os_name": "Microsoft Windows 11 Pro", "critical_vulns": 5, "exploits": 2, "risk_score": 500},
]


def text_of(pack):
    return json.dumps(bf.facts_json(pack), default=str)


# --------------------------------------------------------- 1. placeholders

def test_workplace_it_devices_go_out_as_placeholders():
    pack = bf.Pack(send_real_names=False)
    bf._ninja(pack, FakeCache({"ninja_patches": NINJA}), 6, 5)
    sent = text_of(pack)
    for real in ("ACMEUK-LAP-DEMO-648", "ACMEUK-LAP-DEMO-674", "acmeuk-lap-demo-648"):
        assert real not in sent
    hosts = [i["host"] for i in pack.sections["workplace_it_devices"]["items"]]
    assert hosts[0] == "HOST-1" and pack.hosts.real["HOST-1"] == "ACMEUK-LAP-DEMO-648"


def test_servers_go_out_as_placeholders_and_only_servers():
    pack = bf.Pack(send_real_names=False)
    bf._server_hosts(pack, FakeCache({"rapid7_assets": ASSETS}), 5)
    sent = text_of(pack)
    assert "DEMO-DC-SQL-01" not in sent and "acme.test" not in sent
    items = pack.sections["server_hosts"]["items"]
    assert [pack.hosts.real[i["host"]] for i in items] == ["DEMO-DC-SQL-01.acme.test", "DEMO-DC-WEB-02"]


def test_one_host_gets_one_placeholder_however_it_is_written():
    p = bf.Placeholders("HOST")
    assert p("ACMEUK-LAP-DEMO-648") == p("acmeuk-lap-demo-648.acme.test") == "HOST-1"
    assert p("ACMEUK-LAP-DEMO-674") == "HOST-2"


def test_the_send_real_names_switch_is_the_only_way_names_go_out():
    pack = bf.Pack(send_real_names=True)
    bf._ninja(pack, FakeCache({"ninja_patches": NINJA}), 6, 5)
    assert "ACMEUK-LAP-DEMO-648" in text_of(pack)


def test_the_setting_defaults_to_placeholders():
    from app.config import Settings

    assert Settings.model_fields["brief_send_hostnames"].default is False


# ------------------------------------------------------------ 3. the board ranks

def test_findings_rank_kev_then_exploit_then_critical_then_hosts():
    def f(vid, sev, exploit, hosts, cve):
        return {"vid": vid, "cves": [cve], "title": vid, "severity": sev, "cvss": 9,
                "exploit": exploit, "hosts": {f"h{i}": f"h{i}" for i in range(hosts)},
                "floor": hosts, "oldest": 10}
    found = {x["vid"]: x for x in (
        f("many-hosts", "Critical", False, 500, "CVE-2020-0001"),
        f("exploit", "Severe", True, 3, "CVE-2020-0002"),
        f("kev", "Moderate", False, 1, "CVE-2020-0003"),
        f("crit-exploit", "Critical", True, 2, "CVE-2020-0004"),
    )}
    order = [r[0]["vid"] for r in bf._rank_findings(found, kev={"CVE-2020-0003"})]
    assert order == ["kev", "crit-exploit", "exploit", "many-hosts"]


def test_patches_rank_by_severity_then_failure():
    pack = bf.Pack(False)
    bf._ninja(pack, FakeCache({"ninja_patches": NINJA}), 6, 5)
    patches = [i["patch"] for i in pack.sections["workplace_it_patches"]["items"]]
    assert patches[0] == "Safari 27"            # critical and failed, on two devices
    assert patches[-1] == "Teams"               # low, merely missed


def test_a_summary_section_always_has_something_to_cite():
    """Every point must cite a ref, so a section of totals with no items could
    never be mentioned -- a summary could skip Workplace IT patching entirely."""
    pack = bf.Pack(False)
    bf._ninja(pack, FakeCache({"ninja_patches": NINJA}), 1, 0, brief=True)
    items = pack.sections["workplace_it_patches"]["items"]
    assert len(items) == 1 and items[0]["failed"] == 2 and items[0]["awaiting_reboot"] == 1


# ---------------------------------------------------------- 2. the check

def small_pack():
    pack = bf.Pack(False)
    pack.add("estate_findings", "test", "E", [
        {"cve": ["CVE-2021-44228"], "title": "Log4j", "hosts": 179, "oldest_open_days": 1699},
    ])
    pack.add("workplace_it_devices", "test", "H", [{"host": pack.hosts("ACMEUK-LAP-DEMO-648"), "failed_installs": 4}])
    return pack


def run_check(reply):
    pack = small_pack()
    return brief_ai.check(reply, pack, json.dumps(pack.sections))


def test_a_point_that_cites_nothing_real_is_removed():
    out = run_check({"headline": "x", "items": [
        {"title": "Real", "text": "Fix CVE-2021-44228 on 179 hosts.", "refs": ["E1"]},
        {"title": "Invented", "text": "Patch everything.", "refs": ["Z9"]},
        {"title": "Uncited", "text": "Patch everything.", "refs": []},
    ]})
    assert [i["title"] for i in out["items"]] == ["Real"]
    assert out["removed"] == ["Invented", "Uncited"]


def test_a_cve_from_the_models_memory_is_marked():
    out = run_check({"headline": "", "items": [
        {"title": "t", "text": "Also fix CVE-2017-0144 and CVE-2021-44228.", "refs": ["E1"]}]})
    assert out["items"][0]["unverified"] == ["CVE-2017-0144"]


def test_an_invented_number_is_marked_but_given_ones_pass():
    out = run_check({"headline": "", "items": [
        {"title": "t", "text": "179 hosts, open 1699 days -- about 42% of the estate.", "refs": ["E1"]}]})
    assert out["items"][0]["unverified"] == ["42"]


def test_a_placeholder_that_was_never_sent_is_marked():
    out = run_check({"headline": "", "items": [
        {"title": "t", "text": "Start with HOST-1, then HOST-7.", "refs": ["H1"]}]})
    assert out["items"][0]["unverified"] == ["HOST-7"]


def test_dates_and_numbers_inside_ids_are_not_flagged():
    out = run_check({"headline": "", "items": [
        {"title": "t", "text": "By 2026-10-07 at 09:30, fix CVE-2021-44228 on HOST-1.", "refs": ["E1", "H1"]}]})
    assert out["items"][0]["unverified"] == []


def test_the_headline_is_checked_too():
    out = run_check({"headline": "Fix CVE-2099-0001 now", "items": []})
    assert out["headline_unverified"] == ["CVE-2099-0001"]
    assert out["unverified_count"] == 1


# --------------------------------------------------------- 4. generate + memo

@pytest.fixture
def fake_generation(monkeypatch):
    calls = {"chat": 0, "facts": small_pack}

    def build(session, kind, audience, send_real_names=False):
        return calls["facts"]()

    def chat(messages, model):
        calls["chat"] += 1
        calls["last_prompt"] = messages[-1]["content"]
        return ({"headline": "Fix Log4j first.", "data_note": "",
                 "items": [{"title": "Log4j", "text": "Fix CVE-2021-44228 on 179 hosts.", "refs": ["E1"]}]},
                {"prompt_tokens": 100, "completion_tokens": 20})

    monkeypatch.setattr(bf, "build", build)
    monkeypatch.setattr(brief_ai, "_chat", chat)
    brief_ai._memo.clear()
    yield calls
    brief_ai._memo.clear()


def test_the_prompt_carries_placeholders_not_names(fake_generation):
    brief_ai.generate(None, "priorities", "workplaceit")
    assert "HOST-1" in fake_generation["last_prompt"]
    assert "ACMEUK-LAP-DEMO-648" not in fake_generation["last_prompt"]


def test_the_page_gets_the_names_back(fake_generation):
    r = brief_ai.generate(None, "priorities", "workplaceit")
    assert r["ok"] and r["names"] == {"HOST-1": "ACMEUK-LAP-DEMO-648"}


def test_unchanged_data_is_not_paid_for_twice(fake_generation):
    first = brief_ai.generate(None, "priorities", "soc")
    second = brief_ai.generate(None, "priorities", "soc")
    assert fake_generation["chat"] == 1
    assert not first["cached"] and second["cached"]


def test_regenerate_and_changed_data_both_call_again(fake_generation):
    brief_ai.generate(None, "priorities", "soc")
    brief_ai.generate(None, "priorities", "soc", force=True)
    assert fake_generation["chat"] == 2

    def changed():
        p = small_pack()
        p.sections["estate_findings"]["items"][0]["hosts"] = 180
        return p
    fake_generation["facts"] = changed
    brief_ai.generate(None, "priorities", "soc")
    assert fake_generation["chat"] == 3


def test_each_audience_is_its_own_brief(fake_generation):
    brief_ai.generate(None, "priorities", "soc")
    brief_ai.generate(None, "priorities", "dev")
    assert fake_generation["chat"] == 2


def test_an_openai_failure_still_returns_the_ranked_data(fake_generation, monkeypatch):
    def down(messages, model):
        raise brief_ai.BriefError("OpenAI rate-limited the request (429).")
    monkeypatch.setattr(brief_ai, "_chat", down)
    r = brief_ai.generate(None, "summary")
    assert r["ok"] is False and "429" in r["error"]
    assert r["facts"]["sections"]["estate_findings"]["items"]
    assert ("summary", None, brief_ai.settings.openai_model) not in brief_ai._memo


# ----------------------------------------------------------- the call itself

class Resp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body

    def json(self):
        return self._b


@pytest.mark.parametrize("status,needle", [(401, "rejected the key"), (404, "cannot use the model"),
                                           (429, "rate-limited"), (500, "HTTP 500")])
def test_openai_errors_become_plain_messages(monkeypatch, status, needle):
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    monkeypatch.setattr(brief_ai.httpx, "post", lambda *a, **k: Resp(status, {"error": {"message": ""}}))
    with pytest.raises(brief_ai.BriefError, match=needle):
        brief_ai._chat([], "gpt-test")


def test_a_fenced_json_reply_is_accepted(monkeypatch):
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    content = '```json\n{"headline": "h", "items": [], "data_note": ""}\n```'
    monkeypatch.setattr(brief_ai.httpx, "post",
                        lambda *a, **k: Resp(200, {"choices": [{"message": {"content": content}}]}))
    reply, _ = brief_ai._chat([], "gpt-test")
    assert reply["headline"] == "h"


def test_no_key_is_a_message_not_a_crash(monkeypatch):
    monkeypatch.setattr(brief_ai, "_api_key", lambda: None)
    with pytest.raises(brief_ai.BriefError, match="set_openai_key"):
        brief_ai._chat([], "gpt-test")


# ------------------------------------------------------------------ route

@pytest.fixture(scope="module")
def client():
    with TestClient(app, headers=FETCH) as c:
        yield c


def test_status_reports_model_and_audiences(client):
    s = client.get("/api/brief/status").json()
    assert s["model"] and s["send_hostnames"] is False
    assert [a["key"] for a in s["audiences"]] == ["soc", "workplaceit", "servers", "dev"]


@pytest.mark.parametrize("body", [{"kind": "poem"}, {"kind": "priorities", "audience": "ceo"},
                                  {"kind": "priorities"}])
def test_bad_requests_are_refused(client, body):
    assert client.post("/api/brief", json=body).status_code == 400


def test_the_brief_needs_the_csrf_header():
    """It spends money on Acme's OpenAI account."""
    with TestClient(app) as c:
        assert c.post("/api/brief", json={"kind": "summary"}).status_code == 403


def test_the_route_returns_the_generated_brief(client, fake_generation):
    r = client.post("/api/brief", json={"kind": "priorities", "audience": "workplaceit"}).json()
    assert r["ok"] and r["items"][0]["refs"] == ["E1"] and r["label"] == "Workplace IT"


# --------------------------------------------------------------------- page

@pytest.mark.parametrize("path", ["/", "/intel", "/vm/overview", "/vm/software", "/collection"])
def test_every_page_has_the_ai_button(client, path):
    """A link to the AI chat page (a full page, not a pop-out drawer)."""
    html = client.get(path).text
    assert '<a class="tbsearch" id="brief-btn" href="/chat"' in html and "AI chat" in html
    assert "/static/brief.js?v=" in html


def test_the_brief_script_only_uses_classes_that_exist():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "app" / "static"
    js = (root / "brief.js").read_text(encoding="utf-8")
    css = (root / "style.css").read_text(encoding="utf-8")
    used = set(re.findall(r"\bbf-[a-z]+\b", js)) - {"bf-out", "bf-wait", "bf-regen", "bf-askbtn"}
    assert not sorted(c for c in used if f".{c}" not in css)


def test_negative_changes_and_ranges_in_the_data_are_not_flagged():
    """The pack says -26.7 (a fall) and "0-30 days"; the AI correctly writing
    "fell 26.7%" or "within 30 days" must not be flagged as invented."""
    pack = bf.Pack(False)
    pack.add("t", "test", "R", [{"change_percent": -26.7, "open_for": "0-30 days"}])
    out = brief_ai.check({"headline": "", "items": [
        {"title": "t", "text": "Reboots fell 26.7%; some open under 30 days.", "refs": ["R1"]}]},
        pack, json.dumps(pack.sections))
    assert out["items"][0]["unverified"] == []
