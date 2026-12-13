"""The host check: a defence against DNS rebinding that needs no new setting
for a deployment.

A web page that re-points its own name at 127.0.0.1 (DNS rebinding) becomes,
to the browser, the same site as a dashboard open on the laptop -- it can read
the responses and send X-Requested-With. What it cannot change is the Host it
sends. So on a laptop only the loopback names are answered, on both halves. On
the server (EW_ACCESS_IDENTITY on) an empty EW_ALLOWED_HOSTS answers any name,
Cloudflare Access being the gate there, so nothing new has to be set.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import settings


def get(host, path="/healthz", **headers):
    from app.main import app

    with TestClient(app, base_url=f"http://{host}") as client:
        return client.get(path, headers=headers)


@pytest.fixture
def laptop(monkeypatch):
    monkeypatch.setattr(settings, "allowed_hosts", "")
    monkeypatch.setattr(settings, "access_identity", False)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "127.0.0.1:8020", "LOCALHOST:8020"])
def test_this_machine_is_always_answered(laptop, host):
    assert get(host).status_code == 200


def test_a_rebinding_page_is_refused_without_its_name_repeated(laptop):
    resp = get("attacker.example:8020", "/api/decisions")
    assert resp.status_code == 400
    assert "EW_ALLOWED_HOSTS" in resp.json()["detail"]
    assert "attacker" not in resp.text


@pytest.mark.parametrize("path", ["/vmapi/api/annotations", "/vmapi/api/backup", "/static/wall.js"])
def test_the_vm_half_and_static_files_are_covered_too(laptop, path):
    assert get("attacker.example", path).status_code == 400


def test_an_address_is_answered_once_configured(laptop, monkeypatch):
    assert get("secdash.example.com").status_code == 400
    monkeypatch.setattr(settings, "allowed_hosts", " secdash.example.com , other.example ")
    assert get("secdash.example.com").status_code == 200
    assert get("SECDASH.example.com").status_code == 200
    assert get("evil.example").status_code == 400


def test_on_the_server_an_empty_setting_answers_any_name(monkeypatch):
    from app.main import allowed_hosts

    monkeypatch.setattr(settings, "access_identity", True)
    monkeypatch.setattr(settings, "allowed_hosts", "")
    assert allowed_hosts() is None
    monkeypatch.setattr(settings, "allowed_hosts", "secdash.example.com")
    assert "secdash.example.com" in allowed_hosts() and "127.0.0.1" in allowed_hosts()
