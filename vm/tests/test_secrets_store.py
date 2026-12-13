"""
secrets_store.py -- the file-secret (Docker/SECRETS_DIR) vs OS-keyring
resolution order, and the missing/unavailable cases.

secrets_store.py reads SECRETS_DIR once, at import time (`_SECRETS_DIR =
os.environ.get("SECRETS_DIR", "/run/secrets")`), so tests monkeypatch the
already-bound module attribute `secrets_store._SECRETS_DIR` directly rather
than the environment variable (which would have no effect post-import).

`_from_keyring` does a LOCAL `import keyring` inside the function body, so it
is exercised here by injecting a fake module object into sys.modules under the
name "keyring" -- Python's import statement binds to whatever is already in
sys.modules rather than re-executing the real package, so this works whether
or not the real `keyring` package (and a working OS backend) is present.
"""
import sys
import types

import secrets_store


def _install_fake_keyring(monkeypatch, get_password):
    fake = types.SimpleNamespace(get_password=get_password)
    monkeypatch.setitem(sys.modules, "keyring", fake)


def test_file_secret_wins_over_keyring(monkeypatch, tmp_path):
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    (tmp_path / "svc__k").write_text("file-value", encoding="utf-8")
    _install_fake_keyring(monkeypatch, lambda service, key: "keyring-value")

    assert secrets_store.get("svc", "k") == "file-value"


def test_home_demo_does_not_consult_any_credential_backend(monkeypatch):
    monkeypatch.setenv("EW_HOME_DEMO", "1")

    def unexpected_lookup(*args):
        raise AssertionError("Home demo must not read integration credentials")

    for name in ("_from_file", "_from_env", "_from_keyring"):
        monkeypatch.setattr(secrets_store, name, unexpected_lookup)

    assert secrets_store.get("svc", "k") is None
    assert secrets_store.available("svc", ("k",)) is False


def test_keyring_fallback_when_no_secret_file(monkeypatch, tmp_path):
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))  # empty dir -> file miss
    _install_fake_keyring(monkeypatch, lambda service, key: "keyring-value"
                           if (service, key) == ("exposure-dashboard/svc", "k") else None)

    assert secrets_store.get("svc", "k") == "keyring-value"


def test_the_keyring_is_read_under_the_apps_own_prefix(monkeypatch, tmp_path):
    """A bare service name in the keyring (another tool's entry) is never read."""
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    monkeypatch.delenv(secrets_store.env_name("svc", "k"), raising=False)
    _install_fake_keyring(monkeypatch, lambda service, key: "someone-elses"
                           if service == "svc" else None)

    assert secrets_store.keyring_service("svc") == "exposure-dashboard/svc"
    assert secrets_store.get("svc", "k") is None
    # The file and environment names keep the bare service.
    assert secrets_store.env_name("svc", "k") == "SECRET__SVC__K"


def test_missing_in_both_backends_returns_none_and_unavailable(monkeypatch, tmp_path):
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    _install_fake_keyring(monkeypatch, lambda service, key: None)

    assert secrets_store.get("svc", "missing") is None
    assert secrets_store.available("svc", ("missing",)) is False


def test_available_true_only_when_every_key_resolves(monkeypatch, tmp_path):
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    (tmp_path / "svc__a").write_text("va", encoding="utf-8")
    # "b" deliberately not written -> file miss, and keyring also has nothing.
    _install_fake_keyring(monkeypatch, lambda service, key: None)

    assert secrets_store.available("svc", ("a",)) is True
    assert secrets_store.available("svc", ("a", "b")) is False


def test_secrets_dir_pointing_at_nonexistent_directory_degrades_to_keyring(monkeypatch, tmp_path):
    # The directory itself doesn't exist at all (not just an empty one) --
    # _from_file must degrade to None (via FileNotFoundError), not raise.
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path / "does-not-exist"))
    _install_fake_keyring(monkeypatch, lambda service, key: "keyring-value")

    assert secrets_store.get("svc", "k") == "keyring-value"
