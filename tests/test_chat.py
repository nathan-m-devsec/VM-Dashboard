"""AI chat: typed questions as a conversation, session only.

Pinned:
  - one Pack per conversation: HOST-1 means the same host on every turn;
  - a follow-up sees the earlier answer and the facts it cited -- compact,
    placeholders only, never a CSV -- and can act on it ("export it");
  - the caps hold: turns per conversation, one turn at a time, idle expiry,
    how many conversations are kept;
  - a drawer answer carries over without asking OpenAI again;
  - nothing is written to disk, and no real name reaches OpenAI.
No test here talks to OpenAI.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import ask_ai, ask_chat, ask_tools, brief_facts as bf
from app.db import Base
from app.main import app
from app.models import Asset

FETCH = {"X-Requested-With": "fetch"}
KNOWN = {"demo-dc-sql-01": "DEMO-DC-SQL-01", "demo-dc-sql-02": "DEMO-DC-SQL-02"}


class FakeCache:
    def load(self, name):
        return ("2026-10-07T10:52:00+00:00", {"rapid7_assets": [
            {"host_name": "DEMO-DC-SQL-02", "os_name": "Windows Server 2016",
             "critical_vulns": 40, "exploits": 3}]}.get(name))


FOUND = {"msft-cve-2019-1068": {
    "vid": "msft-cve-2019-1068", "cves": ["CVE-2019-1068"], "severity": "Severe",
    "title": "Microsoft CVE-2019-1068: Microsoft SQL Server Remote Code Execution Vulnerability",
    "cvss": 8.8, "exploit": False, "hosts": {"demo-dc-sql-02": "DEMO-DC-SQL-02"}, "floor": 1,
    "oldest": 400}}


@pytest.fixture
def chat(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    for host, ver, ip in (("DEMO-DC-SQL-01", "SP1", "10.0.0.1"), ("DEMO-DC-SQL-02", "SP3", "10.0.0.2")):
        session.add(Asset(hostname=host, site="DC", plane="product", vendor="Microsoft",
                          product="SQL Server 2016", version=ver, source_system="test",
                          ip_address=ip, last_scanned_at=datetime(2026, 10, 6)))
    session.commit()
    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache(), None))

    real_box = ask_tools.Toolbox

    class Box(real_box):
        def __init__(self, s, pack):
            super().__init__(s, pack)
            self._found, self._kinds = FOUND, {k: "server" for k in KNOWN}
            self._kev = {"CVE-2019-1068": "cisa"}

        def known_hosts(self):
            return KNOWN

    monkeypatch.setattr(ask_tools, "Toolbox", Box)
    bodies, script = [], []

    def post(body, endpoint="chat/completions"):
        bodies.append(json.loads(json.dumps(body, default=str)))
        return script.pop(0) if script else final({"headline": "done", "items": [], "data_note": ""})

    monkeypatch.setattr(ask_ai, "post", post)
    ask_chat._convs.clear()
    ask_ai._memo.clear()
    yield session, bodies, script
    ask_chat._convs.clear()
    ask_ai._memo.clear()
    session.close()


def call(name, args, i=1):
    return {"output": [{"type": "function_call", "call_id": f"c{i}", "name": name,
                        "arguments": json.dumps(args)}]}


def final(obj):
    return {"output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(obj)}]}]}


def _first_turn(session, script):
    script += [call("host_details", {"host": "HOST-1"}),
               final({"headline": "HOST-1 has CVE-2019-1068 open.", "data_note": "",
                      "items": [{"title": "CISA KEV", "text": "CVE-2019-1068 on HOST-1.",
                                 "refs": ["F1"]}]})]
    return ask_chat.send(session, None, "What is wrong with DEMO-DC-SQL-02?")


# ------------------------------------------------------------ follow-ups

def test_a_follow_up_acts_on_the_earlier_answer(chat):
    session, bodies, script = chat
    first = _first_turn(session, script)
    cid = first["conversation_id"]
    assert first["turn"]["ok"] and first["names"]["HOST-1"] == "DEMO-DC-SQL-02"

    script += [call("export_csv", {"kind": "hosts", "hosts": ["HOST-1"]}, 2),
               final({"headline": "CSV ready: 1 row.", "data_note": "",
                      "items": [{"title": "CSV", "text": "HOST-1 exported.", "refs": ["E1"]}]})]
    second = ask_chat.send(session, cid, "Export it")
    turn = second["turn"]
    assert turn["ok"] and not turn["headline_unverified"]
    assert second["names"]["HOST-1"] == "DEMO-DC-SQL-02", "same placeholder, same host"
    rows = list(csv.DictReader(io.StringIO(turn["exports"][0]["csv"])))
    assert [(r["hostname"], r["ip_address"]) for r in rows] == [("DEMO-DC-SQL-02", "10.0.0.2")]
    assert rows[0]["exploited_list_cves"] == "CVE-2019-1068 (CISA KEV)"
    assert len(second["turns"]) == 2 and second["turns_left"] == ask_chat.MAX_TURNS - 2

    # The follow-up's request carried the earlier turn, compact.
    sent = bodies[2]["input"]
    assert sent[1] == {"role": "user", "content": "What is wrong with HOST-1?"}
    earlier = json.loads(sent[2]["content"])
    assert sent[2]["role"] == "assistant" and earlier["headline"] == "HOST-1 has CVE-2019-1068 open."
    assert [f["ref"] for f in earlier["facts_cited"]] == ["F1"], "only what the answer cited"


def test_no_real_name_address_or_csv_reaches_openai(chat):
    session, bodies, script = chat
    cid = _first_turn(session, script)["conversation_id"]
    script += [call("export_csv", {"kind": "hosts", "hosts": ["HOST-1"]}, 2),
               final({"headline": "CSV ready.", "items": [], "data_note": ""})]
    ask_chat.send(session, cid, "Export it")
    script += [final({"headline": "Nothing more.", "items": [], "data_note": ""})]
    ask_chat.send(session, cid, "Anything else?")
    everything = json.dumps(bodies).lower()
    assert "demo-dc-sql" not in everything and "10.0.0." not in everything
    assert "hostname,ip_address" not in everything
    assert "csv_files" in everything, "the model knows a CSV was made, not what is in it"


def test_an_earlier_ref_may_be_cited_again(chat):
    session, _, script = chat
    cid = _first_turn(session, script)["conversation_id"]
    script += [final({"headline": "As before, HOST-1 has CVE-2019-1068.", "data_note": "",
                      "items": [{"title": "Again", "text": "CVE-2019-1068.", "refs": ["F1"]}]})]
    turn = ask_chat.send(session, cid, "Remind me what HOST-1 had")["turn"]
    assert turn["items"] and not turn["removed"] and not turn["headline_unverified"]


def test_only_recent_turns_are_resent(chat, monkeypatch):
    session, bodies, script = chat
    monkeypatch.setattr(ask_chat, "HISTORY_TURNS", 1)
    cid = _first_turn(session, script)["conversation_id"]
    ask_chat.send(session, cid, "second question")
    ask_chat.send(session, cid, "third question")
    sent = bodies[-1]["input"]
    assert [m["content"] for m in sent if m.get("role") == "user"] == ["second question",
                                                                        "third question"]


# ------------------------------------------------------------ the caps

def test_a_conversation_has_a_turn_cap(chat, monkeypatch):
    session, _, _ = chat
    monkeypatch.setattr(ask_chat, "MAX_TURNS", 1)
    cid = ask_chat.send(session, None, "first question")["conversation_id"]
    with pytest.raises(ask_chat.ChatError) as e:
        ask_chat.send(session, cid, "second question")
    assert e.value.status == 400 and "Start a new one" in str(e.value)


def test_one_turn_at_a_time(chat):
    session, _, _ = chat
    cid = ask_chat.send(session, None, "first question")["conversation_id"]
    conv = ask_chat.get(cid)
    conv.lock.acquire()
    try:
        with pytest.raises(ask_chat.ChatError) as e:
            ask_chat.send(session, cid, "second question")
        assert e.value.status == 409
    finally:
        conv.lock.release()


def test_an_idle_conversation_ends(chat):
    session, _, _ = chat
    cid = ask_chat.send(session, None, "first question")["conversation_id"]
    ask_chat._convs[cid].used -= ask_chat.IDLE_TTL_S + 1
    with pytest.raises(ask_chat.ChatError) as e:
        ask_chat.get(cid)
    assert e.value.status == 404 and cid not in ask_chat._convs


def test_only_so_many_conversations_are_kept(chat, monkeypatch):
    monkeypatch.setattr(ask_chat, "MAX_CONVERSATIONS", 2)
    first = ask_chat._new()
    first.used -= 100                      # the least recently used
    ask_chat._new()
    ask_chat._new()
    assert first.id not in ask_chat._convs and len(ask_chat._convs) == 2


def test_a_bad_question_is_refused_before_anything_is_spent(chat):
    session, bodies, _ = chat
    for q in ("", "hi", "x" * (ask_ai.MAX_QUESTION + 1)):
        with pytest.raises(ask_chat.ChatError):
            ask_chat.send(session, None, q)
    assert not bodies and not ask_chat._convs


# ------------------------------------------------------------ the API and page

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_sending_needs_the_csrf_header(client):
    assert client.post("/api/chat/send", json={"question": "anything at all"}).status_code == 403


def test_an_ended_conversation_is_a_404_with_a_reason(client):
    r = client.get("/api/chat/no-such-conversation")
    assert r.status_code == 404 and "Start a new one" in r.json()["detail"]


def test_forget_is_a_post_and_always_succeeds(client):
    assert client.post("/api/chat/whatever/forget", headers=FETCH).json() == {"ok": True}
    assert client.get("/api/chat/whatever/forget").status_code in (404, 405)


STATIC = __import__("pathlib").Path(__file__).resolve().parents[1] / "app" / "static"


def test_the_ai_button_is_the_way_in_and_lights_up_on_the_page(client):
    """The AI button links to /chat (a page, not a pop-out drawer)."""
    import re

    html = client.get("/chat").text
    assert 'id="ch-thread"' in html and "/static/chat.js?v=" in html
    # The way in lights up on the page: the rail's AI chat link since the new
    # look; the AI button in the top bar stays the shortcut.
    current = r'<a [^>]*href="/chat"[^>]*aria-current="page"'
    assert re.search(current, html)
    assert 'id="brief-btn" href="/chat"' in html
    assert not re.search(current, client.get("/collection").text)


def test_old_drawer_links_now_open_the_chat_and_ask():
    """#brief=workplaceit / #ask=… links in Teams messages must keep working: on any
    page they are sent to /chat#ask=<the question>, which asks it."""
    brief_js = (STATIC / "brief.js").read_text("utf-8")
    assert "location.replace(`/chat#ask=${encodeURIComponent(question)}`)" in brief_js
    for area in ("summary", "soc", "workplaceit", "servers", "dev"):
        assert f"{area}:" in brief_js
    chat_js = (STATIC / "chat.js").read_text("utf-8")
    assert "match(/^#ask=(.+)$/i)" in chat_js and "send(q)" in chat_js


def test_the_drawer_hand_over_is_gone():
    from app.core import ask_ai as a, ask_chat as c

    assert not hasattr(c, "from_ask") and not hasattr(a, "remembered")
    assert not [r for r in app.routes if "from-ask" in getattr(r, "path", "")]


def test_the_chat_page_is_in_the_intel_group():
    """It was kept out of NAV while the top bar had no width for it;
    the rail has, and since the restructure it sits with Intel."""
    from app.main import NAV

    intel = dict(NAV)["Intel"]
    assert "/chat" in [href for _, _, href in intel]


def test_the_ai_writes_up_the_boards_ranking_rather_than_its_own():
    assert "keep its order and write it up; do not re-rank it" in ask_ai.SYSTEM
