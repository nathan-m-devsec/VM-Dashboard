"""
Shared fixtures for the VM Dashboard test suite.

This suite PINS current behaviour (including current bugs) as regression
documentation ahead of a hardening pass -- it does not fix anything. Tests run
fully offline: no real vendor credentials, no real network calls, no writes to
the real cache/ directory.
"""
import os
import sys
import json
import datetime

# ---------------------------------------------------------------------------
# Make the project root importable. app.py, cache.py, secrets_store.py etc. all
# live one directory up from tests/, as plain (non-package) modules -- there's
# no setup.py/pyproject packaging here, so they're only importable if the
# project root is on sys.path. This must happen before ANY of the imports
# below (including the `import app` / `import cache` a few lines down, and
# before any test module's own imports run).
# ---------------------------------------------------------------------------
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# ---------------------------------------------------------------------------
# Neutralise ambient environment variables that a module reads AT IMPORT TIME
# (not just at call time), so the test suite behaves the same regardless of
# what happens to be set in the shell it's run from:
#   - server.py: LAZY_TTL_SECONDS is read at module level.
# (DATABASE_URL, HOST, PORT and TRUST_PROXY are not: nothing reads them.)
# ---------------------------------------------------------------------------
for _var in ("LAZY_TTL_SECONDS",):
    os.environ.pop(_var, None)

import pytest  # noqa: E402  (must follow the sys.path fix-up above)

import cache  # noqa: E402
import secrets_store  # noqa: E402
import server as app_module  # noqa: E402


# ---------------------------------------------------------------------------
# Cache isolation -- autouse so NO test can ever touch the real cache/ folder,
# even if it forgets to ask for a fixture explicitly.
# ---------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _isolated_cache_dir(tmp_path, monkeypatch):
    """Point cache.py at a fresh, empty per-test directory.

    cache.py computes CACHE_DIR once at import time from its own file location;
    re-importing the module wouldn't help (Python caches modules), and would
    also disturb every other module that already holds a reference to it. The
    supported seam is the module attribute itself -- cache._path()/save()/
    load()/list_names() all read `CACHE_DIR` as a plain module global at CALL
    time, so monkeypatching the attribute here is picked up immediately.
    """
    monkeypatch.setattr(cache, "CACHE_DIR", str(tmp_path / "cache"))


@pytest.fixture(autouse=True)
def _clean_vuln_meta_memo():
    """Empty rapid7_console's vulnerability-metadata memo around every test.

    That memo is deliberately process-global and disk-backed: vulnerability
    titles and scores do not change, so remembering them turns ~6,000 GETs per
    sweep into almost none. In tests that same persistence would let one case's
    mocked payload answer the next case's question, so it is reset here rather
    than by making the production code forgetful.
    """
    try:
        import rapid7_console as _r7c
    except Exception:
        yield
        return
    _r7c._meta_memo.clear()
    _r7c._meta_dirty.clear()
    yield
    _r7c._meta_memo.clear()
    _r7c._meta_dirty.clear()


# ---------------------------------------------------------------------------
# Fake vendor secrets -- deterministic, no keyring, no Docker secret files.
# ---------------------------------------------------------------------------
FAKE_SECRETS = {
    ("rapid7", "api_key"): "fake-r7-eu-key",
    ("rapid7_console_uk", "base_url"): "https://fake-console-uk.test.local:3780",
    ("rapid7_console_uk", "username"): "fake-console-user-uk",
    ("rapid7_console_uk", "password"): "fake-console-pass-uk",
    ("freshservice", "domain"): "fake-acme.freshservice.test",
    ("freshservice", "api_key"): "fake-fs-key",
    ("ninja", "client_id"): "fake-ninja-client-id",
    ("ninja", "client_secret"): "fake-ninja-client-secret",
}


@pytest.fixture
def fake_secrets(monkeypatch):
    """Monkeypatch secrets_store.get to return deterministic fake values for
    every vendor this project talks to -- no keyring, no /run/secrets files, no
    real credentials anywhere. Returns the backing dict in case a test wants to
    assert against a specific value; tests needing a "not configured" service
    can monkeypatch secrets_store.get further afterwards."""
    def _get(service, key):
        return FAKE_SECRETS.get((service, key))
    monkeypatch.setattr(secrets_store, "get", _get)
    return dict(FAKE_SECRETS)


# ---------------------------------------------------------------------------
# Flask test client -- in-process WSGI calls only, never binds a real socket
# (so this can't collide with a dev server that might be running on :8020).
# ---------------------------------------------------------------------------
@pytest.fixture
def client():
    app_module.app.testing = True
    return app_module.app.test_client()


# ---------------------------------------------------------------------------
# Synthetic cache seeding helpers.
# ---------------------------------------------------------------------------
@pytest.fixture
def seed_cache():
    """Factory fixture: seed_cache(name, data, fetched_at=None).

    By default writes through cache.save (real "now" timestamp) -- the normal
    case of "a refresh just ran". Pass an explicit ISO `fetched_at` to
    back-date an entry (bypassing cache.save's automatic timestamp) so tests
    can drive freshness/TTL/rate-limit logic (e.g. app._too_soon,
    cache.ttl_load expiry) deterministically, without sleeping.

    Returns the fetched_at timestamp actually written.
    """
    def _seed(name, data, fetched_at=None):
        if fetched_at is None:
            return cache.save(name, data)
        path = cache._path(name)
        os.makedirs(cache.CACHE_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"fetched_at": fetched_at, "data": data}, f)
        return fetched_at
    return _seed


@pytest.fixture
def iso_ago():
    """Factory fixture: iso_ago(seconds) -> ISO timestamp `seconds` in the past
    (UTC), for backdating synthetic cache entries via seed_cache(...)."""
    def _iso_ago(seconds):
        now = datetime.datetime.now(datetime.timezone.utc)
        return (now - datetime.timedelta(seconds=seconds)).isoformat()
    return _iso_ago
