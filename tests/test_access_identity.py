"""Who made a decision, behind Cloudflare Access.

On the server everyone reaches the app through Cloudflare Access (SSO via
Entra) and the process runs as one service account, so "the account the
process runs as" -- how identity worked on a laptop -- would record every
accept, close and reinstate against the same nobody. With EW_ACCESS_IDENTITY
on, each request's person comes from Cloudflare's signed token, verified
against the team domain and AUD. Every Acme address is
firstname.lastname@example.com, which becomes "Firstname Lastname".

The plain email header is never believed, even when the team domain and AUD
are not set: one forgotten setting would otherwise let anyone put a decision in someone else's name.
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.core import identity
from app.core.identity import name_from_email


@pytest.mark.parametrize("email, name", [
    ("alex.analyst@example.com", "Alex Analyst"),
    ("anne-marie.smith@example.com", "Anne-Marie Smith"),
    ("JOHN.SMITH2@EXAMPLE.COM", "John Smith"),
    ("first.middle.last@example.com", "First Middle Last"),
    ("svc-dashboard@example.com", "svc-dashboard@example.com"),   # no first.last
    ("jo.bloggs@partner.example", "jo.bloggs@partner.example"),        # not ours
    ("", ""),
])
def test_a_company_email_becomes_a_name(email, name):
    assert name_from_email(email, "example.com") == name


@pytest.fixture
def access(monkeypatch):
    monkeypatch.setattr(settings, "access_identity", True)
    monkeypatch.setattr(settings, "access_team_domain", "")
    monkeypatch.setattr(settings, "access_aud", "")
    monkeypatch.setattr(settings, "access_email_domain", "example.com")
    monkeypatch.setattr(settings, "operator", "")
    identity._JWKS.clear()
    yield monkeypatch
    identity._JWKS.clear()


def test_off_the_headers_are_ignored(monkeypatch):
    """On a laptop nothing sets them, and trusting them would let any local
    caller claim to be anyone."""
    monkeypatch.setattr(settings, "access_identity", False)
    headers = {identity.EMAIL_HEADER: "ceo.person@example.com"}
    assert identity.identity_from_headers(headers) is None


def test_without_the_team_domain_and_aud_the_email_header_names_nobody(access):
    """Anything that can reach the port can send this header, with anyone's
    address in it. Unverifiable, so unidentified -- not believed."""
    headers = {identity.EMAIL_HEADER: "ceo.person@example.com"}
    assert identity.identity_from_headers(headers) is None


def test_without_the_team_domain_and_aud_the_server_will_not_start(access):
    """Nothing could be verified, so every request would be refused: say so at
    start-up instead."""
    from app.main import app

    with pytest.raises(RuntimeError, match="EW_ACCESS_TEAM_DOMAIN"):
        with TestClient(app):
            pass


def test_the_identity_does_not_leak_into_the_next_request(access):
    token = identity.set_request_user("Alex Analyst")
    identity.reset_request_user(token)
    assert identity.current_user() == identity.UNIDENTIFIED


# --------------------------------------------------------- the signed token

@pytest.fixture
def signed(access):
    """A real RS256 key pair standing in for Cloudflare's, and the JWKS client
    pointed at it."""
    jwt = pytest.importorskip("jwt")
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    team = "https://acme.cloudflareaccess.com"
    access.setattr(settings, "access_team_domain", "acme.cloudflareaccess.com")
    access.setattr(settings, "access_aud", "aud-tag-123")

    class FakeJWKS:
        def get_signing_key_from_jwt(self, token):
            class K:
                pass
            k = K()
            k.key = key.public_key()
            return k

    identity._JWKS[team] = FakeJWKS()

    def make(email="alex.analyst@example.com", aud="aud-tag-123", iss=team, ttl=600,
             signer=key):
        now = int(time.time())
        claims = {"email": email, "aud": [aud], "iss": iss, "iat": now}
        if ttl is not None:
            claims["exp"] = now + ttl
        return jwt.encode(claims, signer, algorithm="RS256")
    return make


def test_a_verified_token_names_the_person(signed):
    headers = {identity.JWT_HEADER: signed()}
    assert identity.identity_from_headers(headers) == "Alex Analyst"


def test_with_verification_on_the_plain_header_is_not_enough(signed):
    headers = {identity.EMAIL_HEADER: "alex.analyst@example.com"}
    assert identity.identity_from_headers(headers) is None


def test_each_request_is_recorded_against_its_own_person(signed):
    from app.main import app

    with TestClient(app) as client:
        a = client.get("/analyst", headers={identity.JWT_HEADER: signed("alex.analyst@example.com")})
        b = client.get("/analyst", headers={identity.JWT_HEADER: signed("sam.taylor@example.com")})
    assert "Recorded as <b>Alex Analyst</b>" in a.text
    assert "Recorded as <b>Sam Taylor</b>" in b.text


def test_a_request_with_no_verified_token_is_refused(signed):
    """Something on the VM itself, or a misrouted tunnel: no Access sign-in, so
    nothing -- not a page served as "unidentified"."""
    from app.main import app

    with TestClient(app) as client:
        plain = client.get("/analyst")
        spoofed = client.get("/api/decisions", headers={identity.EMAIL_HEADER: "ceo.person@example.com"})
        bad = client.get("/vmapi/api/annotations", headers={identity.JWT_HEADER: "not.a.token"})
        health = client.get("/healthz")
    assert plain.status_code == spoofed.status_code == bad.status_code == 401
    assert health.status_code == 200


def test_ew_operator_never_names_anyone_on_the_server(signed):
    """.env.example used to say "on a shared server set it"; set, it would put
    a real person's name on what nobody verified."""
    settings.operator = "Real Person"
    try:
        assert identity.current_user() == identity.UNIDENTIFIED
    finally:
        settings.operator = ""


@pytest.mark.parametrize("bad", ["wrong_aud", "wrong_iss", "expired", "forged", "no_exp"])
def test_a_token_that_does_not_verify_names_nobody(signed, bad):
    from cryptography.hazmat.primitives.asymmetric import rsa

    token = {
        "wrong_aud": lambda: signed(aud="another-app"),
        "wrong_iss": lambda: signed(iss="https://elsewhere.cloudflareaccess.com"),
        "expired": lambda: signed(ttl=-60),
        "forged": lambda: signed(signer=rsa.generate_private_key(public_exponent=65537,
                                                                 key_size=2048)),
        "no_exp": lambda: signed(ttl=None),
    }[bad]()
    assert identity.identity_from_headers({identity.JWT_HEADER: token}) is None


# ------------------------------------------------------------ AI chat owners

def test_a_conversation_is_only_its_owners(access):
    from app.core import ask_chat

    token = identity.set_request_user("Alex Analyst")
    try:
        conv = ask_chat._new()
    finally:
        identity.reset_request_user(token)

    token = identity.set_request_user("Sam Taylor")
    try:
        with pytest.raises(ask_chat.ChatError):
            ask_chat.get(conv.id)
        ask_chat.forget(conv.id)                 # cannot end someone else's
    finally:
        identity.reset_request_user(token)

    token = identity.set_request_user("Alex Analyst")
    try:
        assert ask_chat.get(conv.id) is conv
        ask_chat.forget(conv.id)
    finally:
        identity.reset_request_user(token)


# ------------------------------------------------------------- the schedule

def test_the_daily_refresh_is_the_full_refresh_at_seven_uk_time(monkeypatch):
    import asyncio

    from app.main import SCHEDULED_JOB, lifespan, scheduler

    monkeypatch.setattr(settings, "auto_refresh", True)

    async def boot():
        async with lifespan(None):
            job = scheduler.get_job(SCHEDULED_JOB)
            return {f.name: str(f) for f in job.trigger.fields}, str(job.trigger.timezone)

    fields, tz = asyncio.run(boot())
    assert SCHEDULED_JOB == "full"
    assert fields["hour"] == "7" and fields["minute"] == "0"
    assert tz == "Europe/London"
