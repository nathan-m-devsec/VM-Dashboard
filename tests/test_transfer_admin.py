"""Export, import and backup are the dashboard admin's only.

The attack path: a phished Cloudflare Access sign-in on the server could
download the whole history in one click (every host, address and
finding) and, on a fresh server while the import is open, replace the
database. Now only settings.transfer_admins (verified emails) may, behind
Access; a laptop is unchanged.
"""
from __future__ import annotations

import asyncio
import json

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute

from app.config import settings
from app.core import admins
from app.routes import transfer as tr

OWNER = "alex.analyst@example.com"


@pytest.fixture
def server(monkeypatch):
    """Behind Access, signed in as `who`."""
    monkeypatch.setattr(settings, "access_identity", True)
    monkeypatch.setattr(settings, "transfer_admins", OWNER)
    who = {"key": OWNER}
    monkeypatch.setattr(admins, "current_user_key", lambda: who["key"])

    def sign_in(key):
        who["key"] = key
    return sign_in


def test_nobody_is_an_admin_by_default():
    """The public default names nobody: behind Access, export and import stay
    shut until transfer_admins is set."""
    assert admins.admins() == set()


def test_the_configured_admin_is_the_admin(monkeypatch):
    monkeypatch.setattr(settings, "transfer_admins", OWNER)
    assert admins.admins() == {OWNER}


def test_behind_access_only_the_admin_passes(server):
    assert admins.is_admin()
    server("Alex.Analyst@Example.com")          # email case does not matter
    assert admins.is_admin()
    for other in ("someone.else@example.com", "Alex Analyst", "unidentified", ""):
        server(other)
        assert not admins.is_admin(), other


def test_a_laptop_is_unchanged(monkeypatch):
    monkeypatch.setattr(settings, "access_identity", False)
    monkeypatch.setattr(admins, "current_user_key", lambda: "DOMAIN\\someone")
    assert admins.is_admin()


def test_an_empty_list_lets_nobody_in_on_a_server(server, monkeypatch):
    monkeypatch.setattr(settings, "transfer_admins", " , ")
    assert not admins.is_admin()


def test_the_gate_refuses_with_403(server):
    server("someone.else@example.com")
    with pytest.raises(HTTPException) as exc:
        tr._admin_only()
    assert exc.value.status_code == 403 and "admin only" in exc.value.detail


def test_every_transfer_route_but_status_is_gated():
    routes = [r for r in tr.router.routes if isinstance(r, APIRoute)]
    gated = {r.path for r in routes
             if any(d.call is tr._admin_only for d in r.dependant.dependencies)}
    paths = {r.path for r in routes}
    assert paths - gated == {"/api/transfer/status"}
    assert {"/api/transfer/export", "/api/transfer/download/{name}", "/api/transfer/upload",
            "/api/transfer/upload/{upload_id}/{offset}", "/api/transfer/import/{upload_id}",
            "/api/transfer/cancel"} <= gated


def test_status_tells_a_non_admin_nothing_about_the_exports(server, monkeypatch):
    server("someone.else@example.com")
    monkeypatch.setattr(tr.transfer, "exports", lambda: pytest.fail("listed the exports"))
    out = tr.status(session=None)
    assert out == {"admin": False, "reason": admins.REFUSED}


# ------------------------------------------------------------ the VM backup

def call_mount(path):
    """Drive the VM mount's ASGI wrapper with a stand-in for the Flask app."""
    from app import vm_mount

    reached, sent = [], []

    async def fake_wsgi(scope, receive, send):
        reached.append(scope["path"])

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request", "body": b""}

    import sys
    import types
    fake_server = types.ModuleType("server")
    fake_server.app = object()
    saved = sys.modules.get("server")
    sys.modules["server"] = fake_server
    try:
        import a2wsgi  # noqa: F401
        mod = "a2wsgi"
    except ImportError:
        mod = "starlette.middleware.wsgi"
    real = sys.modules[mod].WSGIMiddleware
    sys.modules[mod].WSGIMiddleware = lambda app: fake_wsgi
    try:
        wrapper = vm_mount.build()
        asyncio.run(wrapper({"type": "http", "path": path}, receive, send))
    finally:
        sys.modules[mod].WSGIMiddleware = real
        if saved is not None:
            sys.modules["server"] = saved
        else:
            sys.modules.pop("server", None)
    return reached, sent


def test_the_vm_backup_is_refused_to_a_non_admin(server):
    server("someone.else@example.com")
    reached, sent = call_mount("/vmapi/api/backup")
    assert reached == [], "the request never reached the VM app"
    assert sent[0]["status"] == 403
    assert json.loads(sent[1]["body"])["detail"] == admins.REFUSED


def test_the_vm_backup_still_works_for_the_admin(server):
    reached, _ = call_mount("/vmapi/api/backup")
    assert reached == ["/vmapi/api/backup"]


def test_other_vm_pages_are_untouched_for_everyone(server):
    server("someone.else@example.com")
    reached, _ = call_mount("/vmapi/api/annotations")
    assert reached == ["/vmapi/api/annotations"]
