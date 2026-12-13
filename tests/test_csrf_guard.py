"""State-changing requests need X-Requested-With.

WHY THIS EXISTS. The VM half has required this header on every mutating request
since it was written. This half did not, so one dashboard disagreed with itself
about whether a cross-site request could act: /vmapi rejected an unheadered POST
while /api accepted one. That asymmetry is worse than either policy on its own,
because somebody who checks one half reasonably concludes the other is covered.

The exposed surface was not trivial -- /api/run/{step} starts a 25-minute
refresh, and /api/threats/{id}/decide writes an analyst decision.

WHY A HEADER AND NOT A TOKEN. A browser will not attach a custom header to a
cross-site form, image or navigation, and a cross-site fetch that tried would
need a CORS preflight this app never answers. So the header's presence is proof
the request came from a page we served, with no token store to keep.

THIS IS NOT AUTHENTICATION and these tests do not pretend it is. It stops
another site acting through a logged-in browser. It does nothing about someone
who can reach the port, which is what the authenticating proxy is for.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app

FETCH = {"X-Requested-With": "fetch"}

# Every state-changing route on this half. Listed rather than discovered, so a
# new POST added without a thought about CSRF shows up as a missing line here.
WRITE_ROUTES = [
    ("POST", "/api/intake/1/reinstate"),
    ("POST", "/api/run/inventory"),        # refused before it can start anything
    ("POST", "/api/threats/1/decide"),
    ("POST", "/api/software/classify"),
    ("POST", "/api/software/dependencies"),
]


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.mark.parametrize("method,path", WRITE_ROUTES)
def test_a_write_without_the_header_is_refused(client, method, path):
    r = client.request(method, path, json={})
    assert r.status_code == 403
    assert "X-Requested-With" in r.json()["detail"]


# Proving the header gets PAST the guard needs a route that does nothing when it
# does. /api/run/{step} with a real step starts a real job -- the first version
# of this test posted to /api/run/inventory and launched an inventory run
# against the live database, which then made every other measurement on the
# machine look slow. An unknown step 404s AFTER the guard, which is the same
# proof without the side effect.
PAST_THE_GUARD = [
    ("POST", "/api/intake/999999999/reinstate"),   # no such item -> 404
    ("POST", "/api/run/not-a-real-step"),          # no such step -> 404
    ("POST", "/api/threats/999999999/decide"),     # no such finding
    ("POST", "/api/software/classify"),            # empty body -> 422
    ("POST", "/api/software/dependencies"),        # empty body -> 422
]


@pytest.mark.parametrize("method,path", PAST_THE_GUARD)
def test_the_header_gets_past_the_guard(client, method, path):
    """Past the GUARD, not to success: an empty body is still a 422 and a
    missing row is still a 404. What matters is that it is not a 403, and that
    asserting so does not set a job running."""
    r = client.request(method, path, json={}, headers=FETCH)
    assert r.status_code != 403


def test_reads_are_untouched(client):
    for path in ("/api/wall", "/api/intake", "/api/software/malicious-packages"):
        assert client.get(path).status_code == 200


def test_a_page_load_is_untouched(client):
    assert client.get("/vm/software").status_code == 200


def test_the_wrong_header_value_does_not_pass(client):
    """An attacker who can set the header at all can set it to anything, so the
    value is not a secret -- but a stray XMLHttpRequest default must not pass
    either, because then the check is testing nothing."""
    r = client.post("/api/run/not-a-real-step",
                    headers={"X-Requested-With": "XMLHttpRequest"})
    assert r.status_code == 403


# --- the headers that go out with every response ---

@pytest.mark.parametrize("header,value", [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "same-origin"),
    ("strict-transport-security", "max-age=31536000"),
])
def test_security_headers_are_set(client, header, value):
    """The VM half set these and this half set none -- the same asymmetry as the
    CSRF guard, found at the same time."""
    assert client.get("/").headers.get(header) == value
