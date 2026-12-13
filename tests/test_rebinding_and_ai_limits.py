"""DNS rebinding in the article fetcher, and a per-person AI question limit.

DNS rebinding. The article fetcher resolved a pasted link's host once to
check it was public, then httpx resolved it again to connect; a zero-TTL name
can answer "public" to the first and "127.0.0.1" to the second. The address
the socket actually reached is now checked before the body is read. These
tests use a real server on 127.0.0.1, so the check runs on a real socket.

AI limit. One person, or a script, could spend the whole day's AI budget and leave
the refresh's AI steps with nothing. Questions are now limited per person per
hour, and a share of the daily budget is held back for the refresh.
No test here reaches the internet or OpenAI.
"""
from __future__ import annotations

import http.server
import socket
import threading

import httpx
import pytest
from fastapi.testclient import TestClient

from app.collectors import base
from app.config import settings
from app.core import ai_limits, ai_usage, article_fetch, ask_chat, brief_ai

PAGE = b"<html><head><title>Advisory</title></head><body>" + b"<p>Some text. </p>" * 40 + b"</body></html>"


# ------------------------------------------------------------ DNS rebinding

@pytest.fixture(scope="module")
def local_site():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(PAGE)))
            self.end_headers()
            self.wfile.write(PAGE)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def rebinding(monkeypatch):
    """rebind.example resolves to 127.0.0.1 for the connection, as a rebinding
    name would on its second lookup."""
    real = socket.getaddrinfo

    def resolve(host, *a, **k):
        if host == "rebind.example":
            host = "127.0.0.1"
        return real(host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)


def get(url, **kw):
    with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
        return base._fetch(client, url, None, {"User-Agent": "test"}, **kw)


def test_a_connection_that_reaches_an_internal_address_is_refused(local_site, rebinding):
    with pytest.raises(base.CollectorError, match="internal address"):
        get(f"http://rebind.example:{local_site}/", public_only=True)


def test_the_refusal_comes_before_the_body_is_read(local_site, rebinding, monkeypatch):
    read = []
    monkeypatch.setattr(base, "_read_capped", lambda r, cap=None: read.append(r))
    with pytest.raises(base.CollectorError):
        get(f"http://rebind.example:{local_site}/", public_only=True)
    assert read == []


def test_collectors_own_hosts_are_not_affected(local_site):
    """Without public_only (every collector), nothing changes."""
    assert get(f"http://127.0.0.1:{local_site}/").status_code == 200


def test_through_a_proxy_the_proxy_does_the_resolving(local_site, rebinding, monkeypatch):
    monkeypatch.setattr(base, "_proxied", lambda client, url: True)
    assert get(f"http://rebind.example:{local_site}/", public_only=True).status_code == 200


def test_the_article_fetcher_asks_for_public_only(monkeypatch):
    seen = {}

    def fake(client, url, params, headers, cap=None, public_only=False):
        seen["public_only"] = public_only
        raise base.CollectorError("stop here")
    monkeypatch.setattr(article_fetch._base, "_fetch", fake)
    monkeypatch.setattr(article_fetch._base, "_internal", lambda host: False)
    with pytest.raises(article_fetch.ArticleError):
        article_fetch.fetch("https://news.example/story")
    assert seen == {"public_only": True}


def test_a_real_connection_reports_the_address_it_reached(local_site):
    with httpx.Client(timeout=5, trust_env=False) as client:
        r = client.send(client.build_request("GET", f"http://127.0.0.1:{local_site}/"), stream=True)
        try:
            assert base._peer_ip(r) == "127.0.0.1"
            assert base._reached_internal(client, r)
        finally:
            r.close()


# ------------------------------------------------------------ hourly limit

def test_a_person_is_limited_per_hour(monkeypatch):
    monkeypatch.setattr(settings, "ai_questions_per_hour", 3)
    for _ in range(3):
        ai_limits.take_question("a@example.com", now=1000.0)
    with pytest.raises(ai_limits.TooManyQuestions, match="3 questions in the last hour"):
        ai_limits.take_question("a@example.com", now=1001.0)
    ai_limits.take_question("b@example.com", now=1001.0)          # someone else is not
    ai_limits.take_question("a@example.com", now=1000.0 + 3600)    # an hour on, a slot is free


def test_zero_turns_the_limit_off(monkeypatch):
    monkeypatch.setattr(settings, "ai_questions_per_hour", 0)
    for _ in range(100):
        ai_limits.take_question("a@example.com")


def test_the_chat_answers_429_past_the_limit(monkeypatch):
    monkeypatch.setattr(settings, "ai_questions_per_hour", 1)
    calls = []
    monkeypatch.setattr(ask_chat.ask_ai, "run_turn",
                        lambda *a, **k: (calls.append(1), ({"ok": True, "items": []}, "q"))[1])
    monkeypatch.setattr(ask_chat, "_page_turn", lambda result: {"ok": True})
    first = ask_chat.send(None, None, "Which hosts run Chrome?")
    with pytest.raises(ask_chat.ChatError) as exc:
        ask_chat.send(None, first["conversation_id"], "And Firefox?")
    assert exc.value.status == 429 and len(calls) == 1, "the refused question cost nothing"


def test_the_single_question_route_answers_429_past_the_limit(monkeypatch):
    from app.core import ask_ai
    from app.main import app
    monkeypatch.setattr(settings, "ai_questions_per_hour", 1)
    monkeypatch.setattr(ask_ai, "ask", lambda session, q, force=False: {"ok": True})
    client = TestClient(app)
    h = {"X-Requested-With": "fetch"}
    assert client.post("/api/brief/ask", json={"question": "Which hosts run Chrome?"}, headers=h).status_code == 200
    r = client.post("/api/brief/ask", json={"question": "And Firefox?"}, headers=h)
    assert r.status_code == 429 and "last hour" in r.json()["detail"]


# ------------------------------------------------------------ refresh reserve

@pytest.fixture
def budget(monkeypatch):
    monkeypatch.setattr(settings, "ai_daily_token_budget", 1000)
    monkeypatch.setattr(settings, "ai_refresh_reserve_pct", 20)
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "k")
    monkeypatch.setattr(brief_ai, "_send", lambda key, body, endpoint, timeout: {"ok": True})
    used = {"n": 0}
    monkeypatch.setattr(ai_usage, "tokens_today", lambda: used["n"])
    return used


@pytest.mark.parametrize("feature", ["chat", "ask", "article_check", "brief", "software_kind", "other"])
def test_questions_and_checks_stop_short_of_the_reserve(budget, feature):
    budget["n"] = 800
    with ai_usage.feature(feature), pytest.raises(brief_ai.BriefError, match="kept for the morning refresh"):
        brief_ai.post({"model": "m"})
    budget["n"] = 799
    with ai_usage.feature(feature):
        assert brief_ai.post({"model": "m"}) == {"ok": True}


@pytest.mark.parametrize("feature", sorted(ai_usage.REFRESH_FEATURES))
def test_the_refresh_steps_can_spend_the_reserve(budget, feature):
    budget["n"] = 950
    with ai_usage.feature(feature):
        assert brief_ai.post({"model": "m"}) == {"ok": True}
    budget["n"] = 1000
    with ai_usage.feature(feature), pytest.raises(brief_ai.BriefError, match="used up"):
        brief_ai.post({"model": "m"})


def test_the_refresh_features_are_real_feature_names():
    assert ai_usage.REFRESH_FEATURES <= set(ai_usage.FEATURES)
