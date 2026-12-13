"""
app.py's JSON error handler -- an uncaught exception (e.g. a Postgres blip inside
a cache read that a route makes with no try/except) must come back as JSON, not
Flask's HTML 500 that the frontend's r.json() would choke on, and must never leak
internals to the browser.
"""
import pytest

import cache
import server as app_module


@pytest.fixture
def client_json_errors(monkeypatch):
    """A test client that lets the app's errorhandler run. In testing mode Flask
    would otherwise re-raise exceptions out of the client (PROPAGATE_EXCEPTIONS),
    so we turn that off to exercise the real production behaviour (no debug)."""
    app_module.app.testing = True
    monkeypatch.setitem(app_module.app.config, "PROPAGATE_EXCEPTIONS", False)
    return app_module.app.test_client()


def test_uncaught_exception_returns_json_500_not_html(client_json_errors, monkeypatch):
    # Simulate a DB failure inside a cache read that /api/patches makes with no try/except.
    def _boom(*a, **k):
        raise RuntimeError("SECRET-INTERNAL psycopg pool exhausted at 10.9.9.9")
    monkeypatch.setattr(cache, "load", _boom)

    r = client_json_errors.get("/api/patches")

    assert r.status_code == 500
    assert r.is_json                                   # JSON, not Flask's HTML error page
    body = r.get_json()
    assert body["error"] == "Internal server error"    # generic, no internals
    assert "request_id" in body                        # correlates to the server log line


def test_error_handler_does_not_leak_internals(client_json_errors, monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("SECRET-INTERNAL psycopg pool exhausted at 10.9.9.9")
    monkeypatch.setattr(cache, "load", _boom)

    body = client_json_errors.get("/api/patches").get_data(as_text=True)

    assert "SECRET-INTERNAL" not in body               # the exception message
    assert "psycopg" not in body                       # internal component
    assert "10.9.9.9" not in body                      # internal address
    assert "Traceback" not in body                     # no stack trace


def test_http_exception_returns_json_with_its_status(client_json_errors):
    # The CSRF guard aborts(403) on a POST without the header -- should be JSON 403,
    # carrying our own message, not an HTML page.
    r = client_json_errors.post("/api/refresh?source=ninja")

    assert r.status_code == 403
    assert r.is_json
    assert r.get_json().get("status") == 403
    assert "X-Requested-With" in r.get_json().get("error", "")
