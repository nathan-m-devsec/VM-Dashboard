"""The AI usage ledger (app/core/ai_usage.py).

  - every OpenAI call through brief_ai.post is written down, answered or not,
    with the tokens OpenAI reported in either API's spelling;
  - each feature labels its own calls, and a nested caller wins;
  - the ledger can never cost the call: a failing write, a failing thread or
    an odd reply changes nothing the caller sees;
  - the Collection page adds them up per feature and window, says there is no
    price rather than guessing one, and its scripts parse.
No test here talks to OpenAI, and none writes to a real database (conftest
stops every ledger write; these tests put a direct one back, to a temp DB).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core import ai_usage, brief_ai
from app.core.brief_ai import BriefError
from app.db import Base, get_session
from app.main import app
from app.models import AiUsage

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
# The real thread starter, taken at import -- before conftest swaps in its no-op.
REAL_SPAWN = ai_usage._spawn


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    """A temp database, written to directly (no thread) by the ledger."""
    engine = create_engine(f"sqlite:///{tmp_path / 'usage.db'}")
    Base.metadata.create_all(engine)

    @contextmanager
    def scope():
        s = Session(engine)
        try:
            yield s
            s.commit()
        finally:
            s.close()

    monkeypatch.setattr("app.db.session_scope", scope)
    monkeypatch.setattr(ai_usage, "_spawn", lambda fn, *a: fn(*a))
    session = Session(engine)
    yield session
    session.close()


def rows(session) -> list[AiUsage]:
    session.expire_all()
    return list(session.execute(select(AiUsage).order_by(AiUsage.id)).scalars())


class Resp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body

    def json(self):
        if isinstance(self._b, Exception):
            raise self._b
        return self._b


@pytest.fixture
def openai(monkeypatch):
    """brief_ai.post with httpx faked: set `answer` to what OpenAI says."""
    box = {"answer": Resp(200, {"usage": {"input_tokens": 120, "output_tokens": 30}})}
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    monkeypatch.setattr(brief_ai.httpx, "post", lambda *a, **k: box["answer"])
    return box


# ------------------------------------------------------------- recording

def test_a_call_is_written_down_with_its_feature_and_tokens(ledger, openai):
    with ai_usage.feature("package_news"):
        brief_ai.post({"model": "gpt-test"}, endpoint="responses")
    (r,) = rows(ledger)
    assert (r.feature, r.model, r.input_tokens, r.output_tokens, r.ok) == \
        ("package_news", "gpt-test", 120, 30, True)


def test_chat_completions_spelling_is_read_too(ledger, openai):
    openai["answer"] = Resp(200, {"choices": [], "usage": {"prompt_tokens": 900,
                                                           "completion_tokens": 77}})
    with ai_usage.feature("brief"):
        brief_ai.post({"model": "gpt-test"})
    (r,) = rows(ledger)
    assert (r.feature, r.input_tokens, r.output_tokens) == ("brief", 900, 77)


@pytest.mark.parametrize("answer", [Resp(500, {"error": {"message": "boom"}}),
                                    Resp(429, {}), Resp(200, ValueError("not json"))])
def test_a_failed_call_is_counted_as_failed_and_the_error_is_unchanged(ledger, openai, answer):
    openai["answer"] = answer
    with pytest.raises((BriefError, ValueError)):
        brief_ai.post({"model": "gpt-test"})
    (r,) = rows(ledger)
    assert (r.ok, r.input_tokens, r.output_tokens, r.feature) == (False, 0, 0, "other")


def test_a_timeout_is_counted_as_failed(ledger, monkeypatch):
    import httpx

    def slow(*a, **k):
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    monkeypatch.setattr(brief_ai.httpx, "post", slow)
    with pytest.raises(brief_ai.BriefTimeout):
        brief_ai.post({"model": "m"}, timeout=5)
    assert [r.ok for r in rows(ledger)] == [False]


def test_no_key_is_no_call_and_no_row(ledger, monkeypatch):
    monkeypatch.setattr(brief_ai, "_api_key", lambda: None)
    with pytest.raises(BriefError, match="set_openai_key"):
        brief_ai.post({"model": "m"})
    assert rows(ledger) == []


@pytest.mark.parametrize("usage", ["lots", None, [], {"input_tokens": "9"},
                                   {"input_tokens": -1, "output_tokens": True}])
def test_odd_usage_figures_count_as_zero(ledger, openai, usage):
    openai["answer"] = Resp(200, {"usage": usage})
    brief_ai.post({"model": "m"})
    (r,) = rows(ledger)
    assert (r.input_tokens, r.output_tokens, r.ok) == (0, 0, True)


# ------------------------------------------------- the ledger never costs the call

def test_a_ledger_that_cannot_write_changes_nothing_for_the_caller(openai, monkeypatch):
    @contextmanager
    def locked():
        raise RuntimeError("database is locked")
        yield  # pragma: no cover

    monkeypatch.setattr("app.db.session_scope", locked)
    monkeypatch.setattr(ai_usage, "_spawn", lambda fn, *a: fn(*a))
    assert brief_ai.post({"model": "m"})["usage"]["input_tokens"] == 120


def test_a_thread_that_cannot_start_changes_nothing_either(openai, monkeypatch):
    def no_threads(fn, *a):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(ai_usage, "_spawn", no_threads)
    assert brief_ai.post({"model": "m"})["usage"]["output_tokens"] == 30


def test_the_write_happens_off_the_callers_thread(monkeypatch):
    """The refresh holds SQLite's write lock for minutes; a chat answer must
    not wait behind it to write down that it happened."""
    import threading

    started = []
    monkeypatch.setattr(threading.Thread, "start", lambda self: started.append(self.name))
    # conftest's no-op is replaced by the real spawner, with start() stubbed.
    monkeypatch.setattr(ai_usage, "_spawn", REAL_SPAWN)
    ai_usage.record("m", {"usage": {}})
    assert started == ["ai-usage"]


# ------------------------------------------------------------- labelling

def test_features_nest_and_unlabelled_calls_are_other():
    assert ai_usage.current() == "other"
    with ai_usage.feature("chat"):
        assert ai_usage.current() == "chat"
        with ai_usage.feature("software_kind"):
            assert ai_usage.current() == "software_kind"
        assert ai_usage.current() == "chat"
    assert ai_usage.current() == "other"
    with ai_usage.feature("not-a-feature"):
        assert ai_usage.current() == "other"


def test_every_caller_labels_its_own_calls(monkeypatch):
    """The brief, a single question, the chat, software-by-kind and the
    package news each run their OpenAI call inside their own label."""
    from app.core import ask_ai, ask_chat, brief_facts as bf, package_news, software_kind

    seen = {}

    # The brief: its one call is _chat.
    monkeypatch.setattr(bf, "build", lambda *a, **k: bf.Pack(False))

    def chat(messages, model):
        seen["brief"] = ai_usage.current()
        return {"headline": "h", "items": [], "data_note": ""}, {}

    monkeypatch.setattr(brief_ai, "_chat", chat)
    brief_ai._memo.clear()
    brief_ai.generate(None, "summary", force=True)
    brief_ai._memo.clear()

    # A single question and the chat: both go through run_turn.
    def run_turn(session, pack, question, **k):
        seen.setdefault("turns", []).append(ai_usage.current())
        return {"ok": False, "question": question}, question

    monkeypatch.setattr(ask_ai, "run_turn", run_turn)
    ask_ai.ask(None, "what is on fire today?", force=True)
    out = ask_chat.send(None, None, "what is on fire today?")
    ask_chat.forget(out["conversation_id"])

    # Software by kind and the package news call post themselves.
    def post(body, endpoint="chat/completions", timeout=None):
        seen.setdefault("post", []).append(ai_usage.current())
        raise BriefError("no")

    monkeypatch.setattr(software_kind, "post", post)
    monkeypatch.setattr(package_news, "post", post)
    software_kind._cache.clear()
    with pytest.raises(software_kind.KindError):
        software_kind.classify("games", [("Valve", "Steam", "Windows")])
    with pytest.raises(BriefError):
        package_news.ask(package_news.Item(title="npm worm", summary="", url=None))

    assert seen == {"brief": "brief", "turns": ["ask", "chat"],
                    "post": ["software_kind", "package_news"]}


# ------------------------------------------------------------- the tile

def _add(session, feature, at, inp, out, ok=True):
    session.add(AiUsage(feature=feature, at=at, model="m", input_tokens=inp,
                        output_tokens=out, ok=ok))


def test_the_summary_adds_up_per_feature_and_window(ledger):
    today = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
    _add(ledger, "chat", today + timedelta(minutes=1), 100, 10)
    _add(ledger, "chat", today + timedelta(minutes=2), 50, 5, ok=False)
    _add(ledger, "chat", NOW - timedelta(days=3), 1000, 100)
    _add(ledger, "brief", NOW - timedelta(days=20), 7000, 700)
    _add(ledger, "package_news", NOW - timedelta(days=40), 9, 9)        # outside 30 days
    ledger.commit()
    d = ai_usage.summary(ledger, now=NOW)
    by = {f["key"]: f for f in d["features"]}
    assert set(by) == {"chat", "brief"}
    assert by["chat"]["today"] == {"calls": 2, "failed": 1, "input_tokens": 150, "output_tokens": 15}
    assert by["chat"]["7d"]["calls"] == 3 and by["chat"]["30d"]["input_tokens"] == 1150
    assert by["brief"]["today"]["calls"] == 0 and by["brief"]["30d"]["output_tokens"] == 700
    assert by["brief"]["label"] == "AI brief"
    assert d["totals"]["30d"] == {"calls": 4, "failed": 1, "input_tokens": 8150,
                                  "output_tokens": 815}
    assert d["cost"] is None and "No price is configured" in d["cost_note"]
    assert d["recording_since"].startswith(str((NOW - timedelta(days=40)).date()))


def test_an_empty_ledger_says_so():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        d = ai_usage.summary(s)
    assert d["features"] == [] and d["recording_since"] is None
    assert d["totals"]["today"]["calls"] == 0


@pytest.fixture
def client(ledger):
    app.dependency_overrides[get_session] = lambda: ledger
    try:
        with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
            yield c
    finally:
        app.dependency_overrides.pop(get_session, None)


def test_the_api_and_the_collection_page(client, ledger, tmp_path):
    _add(ledger, "package_news", NOW, 300, 40)
    ledger.commit()
    d = client.get("/api/ai-usage").json()
    assert d["features"][0]["label"] == "Package names from news"
    assert d["features"][0]["today"]["input_tokens"] == 300

    html = client.get("/collection").text
    for needle in ('id="ai-details"', "loadAiUsage()", "/api/ai-usage", "esc(f.label)",
                   "esc(d.cost_note"):
        assert needle in html, needle
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed; the markup checks above still ran")
    scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)
    assert scripts
    for n, js in enumerate(scripts):
        f = tmp_path / f"inline{n}.js"
        f.write_text(js, encoding="utf-8")
        done = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert done.returncode == 0, f"inline script {n}: {done.stderr[:500]}"


def test_the_ledger_table_is_created_on_an_existing_database(tmp_path, monkeypatch):
    from sqlalchemy import inspect

    from app import db

    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    Base.metadata.create_all(engine, tables=[t for t in Base.metadata.sorted_tables
                                             if t.name != "ai_usage"])
    monkeypatch.setattr(db, "engine", engine)
    db.init_db()
    assert "ai_usage" in inspect(engine).get_table_names()


def test_a_failed_call_whose_error_body_reports_usage_is_counted_with_it(ledger, openai):
    """A failure records 0 tokens only when OpenAI's error
    body says nothing about what was used."""
    openai["answer"] = Resp(400, {"error": {"message": "max_output_tokens reached"},
                                  "usage": {"input_tokens": 5000, "output_tokens": 4000}})
    with pytest.raises(BriefError, match="HTTP 400. max_output_tokens reached"):
        brief_ai.post({"model": "m"})
    (r,) = rows(ledger)
    assert (r.ok, r.input_tokens, r.output_tokens) == (False, 5000, 4000)
