"""How large a request body may be.

Nothing limited it, and the dashboard is one process: a few GB of POST, or a
chunked PUT with no Content-Length, and it dies. app/core/bodylimit.py caps
every body at 2 MiB, with two routes allowed more because what they carry is
large by design. Pinned here: the cap applies to both halves, to a declared
length and to a chunked body, and the large-by-design routes still take what
they are sent today.
"""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.core import bodylimit

H = {"X-Requested-With": "fetch", "Content-Type": "application/json"}


def _client():
    from app.main import app
    return TestClient(app)


def test_a_declared_body_over_the_cap_is_refused_before_it_is_read():
    with _client() as c:
        r = c.post("/api/threats/1/decide", content=b"x" * (bodylimit.DEFAULT_LIMIT + 1), headers=H)
    assert r.status_code == 413


def test_a_chunked_body_over_the_cap_is_refused():
    def chunks():
        for _ in range(3):
            yield b"x" * bodylimit.MiB
    with _client() as c:
        r = c.post("/api/threats/1/decide", content=chunks(), headers=H)
    assert r.status_code == 413


def test_the_vm_half_is_capped_too():
    def chunks():
        for _ in range(3):
            yield b"x" * bodylimit.MiB
    with _client() as c:
        declared = c.post("/vmapi/api/annotations",
                          content=b"x" * (bodylimit.DEFAULT_LIMIT + 1), headers=H)
        chunked = c.post("/vmapi/api/annotations", content=chunks(), headers=H)
    assert declared.status_code == 413
    # Werkzeug reads nothing of a body sent without a length, so a chunked one
    # is never buffered at all: it arrives as an empty note and is refused.
    assert chunked.status_code in (400, 413)


def test_an_ordinary_body_is_untouched():
    with _client() as c:
        r = c.post("/vmapi/api/annotations", content=json.dumps({}).encode(), headers=H)
    assert r.status_code != 413


def test_the_exposure_drawer_can_still_send_a_large_host():
    """Allow the solutions endpoint to accept a large findings payload."""
    vulns = [{"id": f"vid-{i}", "title": "A long finding title " * 6, "product": "Product",
              "cves": [f"CVE-2026-{i:05d}"] * 4, "severity": "Severe", "cvss": 7.5}
             for i in range(12000)]
    body = json.dumps({"host": "HOST1", "vulns": vulns}).encode()
    assert len(body) > bodylimit.DEFAULT_LIMIT
    with _client() as c:
        r = c.post("/api/fix-groups/asset", content=body, headers=H)
    assert r.status_code == 200


def test_only_the_named_routes_get_more():
    assert bodylimit.limit_for("PUT", "/api/transfer/upload/abc/0") > bodylimit.DEFAULT_LIMIT
    assert bodylimit.limit_for("POST", "/api/fix-groups/asset") > bodylimit.DEFAULT_LIMIT
    assert bodylimit.limit_for("POST", "/api/transfer/upload") == bodylimit.DEFAULT_LIMIT
    assert bodylimit.limit_for("PUT", "/api/fix-groups/asset") == bodylimit.DEFAULT_LIMIT
    assert bodylimit.limit_for("POST", "/api/fix-groups/asset/x") == bodylimit.DEFAULT_LIMIT


def test_typed_text_has_a_length_limit():
    long = "x" * (bodylimit.TEXT_MAX + 1)
    with _client() as c:
        decide = c.post("/api/threats/1/decide", json={"state": "closed", "reason": long},
                        headers=H)
        note = c.post("/vmapi/api/annotations", json={"key": "CVE-2026-1", "note": long},
                      headers=H)
        dep = c.post("/api/software/dependencies",
                     json={"product": "x" * 301, "required_by": "Finance"}, headers=H)
    assert decide.status_code in (400, 404)         # 404 only if finding 1 is absent
    assert note.status_code == 400 and "note" in note.json()["message"]
    assert dep.status_code == 400 and "product" in dep.json()["detail"]


def test_bounded_strips_and_refuses_only_what_is_too_long():
    import pytest
    from fastapi import HTTPException

    assert bodylimit.bounded("reason", "  fine  ") == "fine"
    assert bodylimit.bounded("reason", None) == ""
    assert bodylimit.bounded("reason", "x" * bodylimit.TEXT_MAX) == "x" * bodylimit.TEXT_MAX
    with pytest.raises(HTTPException) as e:
        bodylimit.bounded("reason", "x" * (bodylimit.TEXT_MAX + 1))
    assert e.value.status_code == 400 and "reason" in e.value.detail
