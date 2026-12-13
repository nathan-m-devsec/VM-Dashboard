"""Who is operating the board.

The board lets a person accept a live vulnerability and leave it accepted. The
`Finding` docstring says an accepted risk "records who accepted it and why",
and that promise is the whole reason accepting is allowed to be a button rather
than a conversation. It was not being kept: `state_by` was read from the
REQUEST BODY, the UI never sent it, so every decision ever recorded was
attributed to the literal string "analyst".

A record of who decided, that anyone can set to anything and that in practice
was a constant, is not an audit trail. It is a field.

So identity is decided here, by the server, from the account the server process
is running as - never from anything the caller sends. On a single-analyst
localhost tool that account IS the analyst, which makes this both the simplest
answer and an honest one. If the board is ever put behind a proxy for several
people, this is the one function that has to change.

BEHIND CLOUDFLARE ACCESS it changed. On the server everyone
reaches the app through Cloudflare Access, signed in with Entra SSO, and the
process runs as one service account -- so "the account the process runs as"
names nobody. With EW_ACCESS_IDENTITY on, each request's person comes from
Cloudflare instead: its signed token (Cf-Access-Jwt-Assertion), verified
against the team's public keys, the audience and the issuer, which needs
EW_ACCESS_TEAM_DOMAIN and EW_ACCESS_AUD set. Without them nobody is named
(the unsigned Cf-Access-Authenticated-User-Email header used to
be believed then). Still never from the request body. The middleware in
app/main.py sets it per request; current_user() reads it.
"""
from __future__ import annotations

import getpass
import logging
import os
import re
from contextvars import ContextVar

from app.config import settings

log = logging.getLogger(__name__)

# The person Cloudflare Access signed in, for the request being handled.
_REQUEST_USER: ContextVar[str | None] = ContextVar("request_user", default=None)
# Their verified email: what per-person things are keyed on. The display name
# drops a trailing number, so jane.doe1@ and jane.doe2@ both show as "Jane
# Doe" -- fine to show, wrong to own a chat by.
_REQUEST_KEY: ContextVar[str | None] = ContextVar("request_user_key", default=None)

# Sent by Access too, but unsigned: never read as identity. Named here so tests
# can show that it is ignored.
EMAIL_HEADER = "cf-access-authenticated-user-email"
JWT_HEADER = "cf-access-jwt-assertion"

# Better to say we do not know than to name someone who did not decide.
UNIDENTIFIED = "unidentified"


def name_from_email(email: str, domain: str | None = None) -> str:
    """"firstname.lastname@example.com" -> "Firstname Lastname".

    Every address at the configured domain has that shape. Hyphenated parts keep
    their capitals ("anne-marie" -> "Anne-Marie") and a trailing number added
    to tell two people apart is dropped. Anything that is not the company's
    shape -- another domain, no dot in the name -- is kept as the email
    itself: an exact address beats a guessed name.
    """
    email = (email or "").strip()
    domain = (domain if domain is not None else settings.access_email_domain).strip().lower()
    local, _, host = email.partition("@")
    if not local or not host or (domain and host.lower() != domain) or "." not in local:
        return email[:80]
    parts = [re.sub(r"\d+$", "", p) for p in local.split(".")]
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return email[:80]

    def cap(word: str) -> str:
        return "-".join(w[:1].upper() + w[1:].lower() for w in word.split("-"))

    return " ".join(cap(p) for p in parts)[:80]


_JWKS: dict = {}


def _team_url() -> str:
    team = settings.access_team_domain.strip().rstrip("/")
    return team if team.startswith("https://") else f"https://{team}"


def _verified_email(token: str) -> str | None:
    """The email in Cloudflare's signed token, or None if it does not verify.

    RS256 against the team's published keys (cached for an hour by
    PyJWKClient), with the audience and issuer pinned to this application. A
    token for another Access application, an expired one or a forged one gives
    None -- never a name."""
    import jwt

    team = _team_url()
    try:
        client = _JWKS.get(team)
        if client is None:
            # timeout: a slow certs endpoint must cost one request seconds,
            # not the 30 s default.
            client = _JWKS[team] = jwt.PyJWKClient(f"{team}/cdn-cgi/access/certs",
                                                   cache_keys=True, lifespan=3600, timeout=5)
        key = client.get_signing_key_from_jwt(token).key
        # Expiry, issue time, audience and issuer must all be PRESENT, not
        # merely right when present: a token without "exp" never expires.
        claims = jwt.decode(token, key, algorithms=["RS256"],
                            audience=settings.access_aud.strip(), issuer=team, leeway=30,
                            options={"require": ["exp", "iat", "aud", "iss"]})
    except Exception as exc:        # any failure is "not identified", never a 500
        log.warning("Cloudflare Access token rejected: %s", type(exc).__name__)
        return None
    email = claims.get("email")
    return email if isinstance(email, str) and email else None


def verification_configured() -> bool:
    """Whether Access's signed token can be checked: both the team domain and
    the application's AUD are set."""
    return bool(settings.access_team_domain.strip() and settings.access_aud.strip())


def identity_from_headers(headers) -> str | None:
    """The signed-in person's name for one request, or None.

    Only when EW_ACCESS_IDENTITY is on, and only from Cloudflare's signed
    token, verified against the team domain and AUD. Without those two
    settings nobody is named and decisions are recorded as "unidentified":
    the plain email header is just text, which anything able to reach the
    port can send with someone else's address in it. Believing it when the
    two are blank would let one forgotten setting put a decision in another
    person's name. The start-up log says when this is the case."""
    person = person_from_headers(headers)
    return person[0] if person else None


def person_from_headers(headers) -> tuple[str, str] | None:
    """(display name, verified email) for one request, or None. Same rules as
    identity_from_headers; the email is the key, the name is for showing."""
    if not settings.access_identity or not verification_configured():
        return None
    token = headers.get(JWT_HEADER)
    email = _verified_email(token) if token else None
    return (name_from_email(email), email.strip().lower()[:200]) if email else None


def set_request_user(name: str | None, key: str | None = None):
    """Set for the current request; returns the token to reset it with."""
    return _REQUEST_USER.set(name), _REQUEST_KEY.set(key)


def reset_request_user(token) -> None:
    user_token, key_token = token
    _REQUEST_KEY.reset(key_token)
    _REQUEST_USER.reset(user_token)


def current_user() -> str:
    """The operator, as the server understands them.

    Behind Cloudflare Access (EW_ACCESS_IDENTITY on): the signed-in person.
    A request without one is refused before it gets here (app/main.py), so
    outside a request -- a scheduled job -- this is "unidentified": never the
    service account, and never EW_OPERATOR, which on a shared server would put
    a real person's name on what nobody verified.

    `EW_OPERATOR` overrides on a laptop, for the case where the process runs as
    a service account whose name says nothing about who is at the keyboard. It
    is server configuration, not request data, so it cannot be spoofed.
    """
    configured = (settings.operator or "").strip()
    if settings.access_identity:
        who = _REQUEST_USER.get()
        return who[:80] if who else UNIDENTIFIED
    if configured:
        return configured[:80]

    try:
        user = (getpass.getuser() or "").strip()
    except Exception:  # no USERNAME, no passwd entry - say so rather than guess
        user = ""
    if not user:
        return UNIDENTIFIED

    # The domain makes the name unambiguous in an estate with 1,000 seats.
    domain = (os.environ.get("USERDOMAIN") or "").strip()
    return (f"{domain}\\{user}" if domain else user)[:80]


def current_user_key() -> str:
    """Who owns a per-person thing, such as an AI chat.

    Behind Cloudflare Access: the verified email, which tells apart two people
    whose display names collide. Everywhere else, and
    for a request named without an email, the same as current_user()."""
    if settings.access_identity:
        key = _REQUEST_KEY.get()
        if key:
            return key
    return current_user()


def display_name(who: str | None) -> str:
    """A person's name for a page, from however they were recorded.

    Behind Cloudflare Access names are already "Alex Analyst". On a laptop
    they are Windows logins: "AzureAD\\AlexAnalyst" reads "Alex Analyst".
A login that is not plainly two or more words -- "AnalystA",
    "jdoe" -- is shown as it is, without its domain, rather than guessed at."""
    text = " ".join(str(who or "").split())
    if not text:
        return ""
    if " " in text and "\\" not in text:
        return text[:80]
    user = text.rsplit("\\", 1)[-1]
    if "@" in user:
        return name_from_email(user)
    parts = [p for p in re.split(r"[._-]+", user) if p]
    if len(parts) == 1:
        parts = re.findall(r"[A-Z][a-z]+|[a-z]+|[A-Z]+(?![a-z])|\d+", user)
        if len(parts) < 2 or any(len(p) < 2 or not p.isalpha() for p in parts):
            return user[:80]
    if not all(p.isalpha() and len(p) >= 2 for p in parts):
        return user[:80]
    return " ".join(p[:1].upper() + p[1:].lower() for p in parts)[:80]
