"""Smaller security hardening fixes, one test or two each: the AI's daily
allowance, what a page is told when a feed fails, bounded query numbers, the
refresh slot given back when the check itself fails, the console check asking
for the header, no caching of API answers, log lines that cannot be forged and
the question memo that cannot grow for ever.
"""
from __future__ import annotations

import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.core import ai_usage, brief_ai, runguard

H = {"X-Requested-With": "fetch"}


def _client():
    from app.main import app
    return TestClient(app)


# ------------------------------------------------- daily AI allowance

def test_past_the_daily_allowance_no_call_is_made(monkeypatch):
    sent = []
    monkeypatch.setattr(settings, "ai_daily_token_budget", 1000)
    monkeypatch.setattr(ai_usage, "tokens_today", lambda: 1000)
    monkeypatch.setattr(brief_ai, "_send", lambda *a: sent.append(a))
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    with pytest.raises(brief_ai.BriefError, match="allowance"):
        brief_ai.post({"model": "gpt-test"})
    assert not sent


def test_under_it_or_with_no_ledger_the_call_goes_ahead(monkeypatch):
    sent = []
    monkeypatch.setattr(settings, "ai_daily_token_budget", 1000)
    # The whole allowance here; the refresh's reserved share
    # has its own tests in test_rebinding_and_ai_limits.py.
    monkeypatch.setattr(settings, "ai_refresh_reserve_pct", 0)
    monkeypatch.setattr(brief_ai, "_send", lambda *a: sent.append(a) or {})
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    monkeypatch.setattr(ai_usage, "record", lambda *a, **k: None)
    for used in (999, None):                     # None: the ledger could not be read
        monkeypatch.setattr(ai_usage, "tokens_today", lambda used=used: used)
        brief_ai.post({"model": "gpt-test"})
    assert len(sent) == 2


def test_a_budget_of_zero_is_off(monkeypatch):
    monkeypatch.setattr(settings, "ai_daily_token_budget", 0)
    monkeypatch.setattr(ai_usage, "tokens_today",
                        lambda: (_ for _ in ()).throw(AssertionError("asked")))
    monkeypatch.setattr(brief_ai, "_send", lambda *a: {})
    monkeypatch.setattr(brief_ai, "_api_key", lambda: "sk-test")
    monkeypatch.setattr(ai_usage, "record", lambda *a, **k: None)
    brief_ai.post({"model": "gpt-test"})


# ------------------------------------------------- failure text on pages

def test_a_library_failure_is_named_not_quoted():
    from app.collectors.base import CollectorError, for_people

    req = httpx.Request("GET", "https://services.nvd.nist.gov/rest?apiKey=SECRET123")
    err = httpx.HTTPStatusError("403 for url https://services.nvd.nist.gov/rest?apiKey=SECRET123",
                                request=req, response=httpx.Response(403, request=req))
    assert for_people(err) == "HTTPStatusError 403"
    assert for_people(httpx.ConnectTimeout("timed out to 10.1.2.3")) == "ConnectTimeout"
    assert for_people(CollectorError("MSRC returned no update documents")) == \
        "MSRC returned no update documents"


# ------------------------------------------------- bounded query numbers

def test_a_huge_advisory_window_is_clamped_not_a_500():
    with _client() as c:
        r = c.get("/api/software/package-advisories?days=99999999999999999999", headers=H)
    assert r.status_code == 200


@pytest.mark.parametrize("path", [
    "/api/movers?limit=-1",
    "/api/ai/live?limit=100000",
    "/api/product-coverage?limit=0",
])
def test_an_out_of_range_number_is_a_422_not_a_500(path):
    with _client() as c:
        assert c.get(path, headers=H).status_code == 422


# ------------------------------------------------- refresh slot

def test_the_refresh_slot_is_given_back_when_the_check_fails(monkeypatch):
    from app.routes import jobs

    def boom(session):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(jobs, "running_job", boom)
    runguard.release()
    with TestClient(__import__("app.main", fromlist=["app"]).app,
                    raise_server_exceptions=False) as c:
        r = c.post("/api/run/full", headers=H)
    assert r.status_code == 500
    assert runguard.current() is None


# ------------------------------------------------- console check header

def test_the_console_check_needs_the_header(monkeypatch):
    from app.routes import jobs

    jobs._VPN_MEMO.clear()
    monkeypatch.setattr(jobs, "_probe_console", lambda: {"state": "up", "detail": None})
    with _client() as c:
        bare = c.get("/api/vpn")
        ours = c.get("/api/vpn", headers=H)
    jobs._VPN_MEMO.clear()
    assert bare.status_code == 403
    assert ours.status_code == 200


# ------------------------------------------------- API caching

def test_api_answers_are_not_cached_and_pages_keep_their_caching():
    with _client() as c:
        api = c.get("/api/run/status", headers=H)
        vm = c.get("/vmapi/api/annotations", headers=H)
        page = c.get("/analyst")
    assert api.headers.get("cache-control") == "no-store"
    assert vm.headers.get("cache-control") == "no-store"
    assert page.headers.get("cache-control") != "no-store"


# ------------------------------------------------- log forging

@pytest.mark.parametrize("sneaky", ["\x85", "\u2028", "\u2029", "\x1b[2J"])
def test_a_log_line_cannot_be_split_or_drive_the_terminal(sneaky, caplog):
    import app.main  # noqa: F401  (installs the escaping for the whole process)

    with caplog.at_level(logging.WARNING):
        logging.getLogger("exposurewall.test").warning("host %s", f"a{sneaky}FAKE ENTRY")
    text = caplog.records[-1].getMessage()
    assert sneaky[0] not in text and "FAKE ENTRY" in text


# ------------------------------------------------- question memo

def test_the_question_memo_keeps_only_the_newest(monkeypatch):
    from app.core import ask_ai

    monkeypatch.setattr(ask_ai, "_memo", {})
    monkeypatch.setattr(ask_ai, "run_turn",
                        lambda session, pack, q, model: ({"ok": True, "q": q}, q))
    for i in range(ask_ai.MEMO_MAX + 10):
        ask_ai.ask(None, f"question number {i}", model="m")
    assert len(ask_ai._memo) == ask_ai.MEMO_MAX
    assert ("question number 0", "m") not in ask_ai._memo
    assert (f"question number {ask_ai.MEMO_MAX + 9}", "m") in ask_ai._memo
