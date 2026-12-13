"""
app.py's lightweight CSRF defence (_csrf_guard) and the blanket security
headers (_security_headers). Both are global before_request/after_request
hooks, so they're exercised here via whichever routes make the point clearest
rather than every route.
"""
import pytest

import server as app_module

FETCH = {"X-Requested-With": "fetch"}


def test_post_without_csrf_header_is_403(client):
    resp = client.post("/api/refresh?source=ninja")
    assert resp.status_code == 403


def test_post_with_csrf_header_is_not_blocked(client, monkeypatch):
    monkeypatch.setattr(app_module, "_refresh_ninja", lambda: {"source": "ninja", "count": 0})

    resp = client.post("/api/refresh?source=ninja", headers=FETCH)

    assert resp.status_code != 403
    assert resp.status_code == 200


def test_annotations_post_without_csrf_header_is_403(client):
    resp = client.post("/api/annotations", json={"key": "asset:ws-test-01", "note": "x"})
    assert resp.status_code == 403


def test_get_requests_are_unaffected_by_csrf_guard(client):
    resp = client.get("/api/patches")
    assert resp.status_code == 200


@pytest.mark.parametrize("make_request", [
    lambda c: c.get("/api/patches"),
    lambda c: c.get("/healthz"),
    lambda c: c.post("/api/refresh?source=ninja"),  # CSRF-blocked (403) response
])
def test_security_headers_present_on_every_response(client, make_request):
    resp = make_request(client)

    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "same-origin"
    assert resp.headers.get("Strict-Transport-Security") == "max-age=31536000"
