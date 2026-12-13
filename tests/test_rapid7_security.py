"""Security properties of the Rapid7 console connection.

These guard the two things that must never quietly regress: certificate
verification staying ON, and credentials never entering the codebase.

They need no network and no credentials, so they run everywhere. No real
console certificate is used: the pin is a throwaway self-signed certificate
generated per test (EW_RAPID7_CONSOLE_CA points at the real one in a
deployment).
"""
from __future__ import annotations

import datetime
import hashlib
import ssl
from pathlib import Path

import pytest

from app.collectors import rapid7

TEST_CN = "rapid7-console.example.com"


def make_cert(directory: Path, name: str = "console") -> tuple[Path, str]:
    """A fresh self-signed certificate (no key kept). Returns (pem_path, sha256)."""
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, TEST_CN)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    path = directory / f"{name}.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


@pytest.fixture
def pinned(tmp_path, monkeypatch):
    """Configure a throwaway certificate as the console pin, as
    EW_RAPID7_CONSOLE_CA would at import. Returns (pem_path, sha256)."""
    pem, sha = make_cert(tmp_path)
    monkeypatch.setattr(rapid7, "CERT_PATH", pem)
    monkeypatch.setattr(rapid7, "CERT_SHA256", sha)
    return pem, sha


def test_pinned_context_keeps_verification_enabled(pinned):
    """The whole point: pinning is not a polite way of disabling checks."""
    ctx = rapid7.load_pinned_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    # Hostname checking is off because a pinned leaf IS the identity, and the
    # certificate has no SAN. That is safe only while verify_mode is enforced.
    assert ctx.check_hostname is False


def test_the_fingerprint_is_the_certificates_own(pinned):
    pem, sha = pinned
    der = ssl.PEM_cert_to_DER_cert(pem.read_text())
    assert hashlib.sha256(der).hexdigest() == sha == rapid7._fingerprint(pem)


def test_a_configured_pin_matches_its_recorded_fingerprint():
    """Whatever this machine is configured with (EW_RAPID7_CONSOLE_CA, and
    EW_RAPID7_CONSOLE_SHA256 if set) must agree."""
    if rapid7.CERT_PATH is None:
        pytest.skip("no console certificate is configured on this machine")
    assert rapid7._fingerprint(rapid7.CERT_PATH) == rapid7.CERT_SHA256


def test_a_swapped_certificate_is_rejected_loudly(pinned, tmp_path: Path):
    """Replacing the PEM must fail, not silently re-point at another console."""
    other, other_sha = make_cert(tmp_path, "other")
    assert other_sha != pinned[1]

    with pytest.raises(rapid7.CertificatePinMismatch) as exc:
        rapid7.load_pinned_context(other)
    assert "out of band" in str(exc.value).lower()


def test_missing_certificate_raises_a_useful_error(pinned, tmp_path: Path):
    with pytest.raises(rapid7.Rapid7ConfigError) as exc:
        rapid7.load_pinned_context(tmp_path / "nope.pem")
    assert "verify the fingerprint" in str(exc.value)
    assert "EW_RAPID7_CONSOLE_CA" in str(exc.value)


def _context_built_by_client(monkeypatch):
    captured = {}

    class FakeClient:
        def __init__(self, **kw):
            captured.update(kw)

    monkeypatch.setattr(rapid7.httpx, "Client", FakeClient)
    rapid7.build_client(rapid7.ConsoleCredentials("https://rapid7-console.example.com:3780",
                                                  "u", "p"))
    return captured["verify"]


def test_without_a_pin_the_client_verifies_against_the_trust_store(monkeypatch):
    """No pin configured means ordinary TLS verification, never none."""
    monkeypatch.setattr(rapid7, "CERT_PATH", None)
    monkeypatch.setattr(rapid7, "CERT_SHA256", None)
    ctx = _context_built_by_client(monkeypatch)
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_with_a_pin_the_client_uses_the_pinned_context(pinned, monkeypatch):
    ctx = _context_built_by_client(monkeypatch)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is False


def test_verify_is_never_disabled_in_the_collector():
    """Guard against the easy 'fix' when someone hits a TLS error in a hurry.

    Checked against the parsed AST rather than the raw text, so the module
    docstring can explain why `verify=False` is banned without tripping it.
    """
    import ast

    tree = ast.parse(Path(rapid7.__file__).read_text(encoding="utf-8"))

    for node in ast.walk(tree):
        # verify=False passed to any call
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant):
                    assert kw.value.value is not False, "verify=False in rapid7.py"
        # ssl.CERT_NONE anywhere, however it is spelled
        if isinstance(node, ast.Attribute) and node.attr == "CERT_NONE":
            raise AssertionError("ssl.CERT_NONE referenced in rapid7.py")
        if isinstance(node, ast.Name) and node.id == "CERT_NONE":
            raise AssertionError("CERT_NONE referenced in rapid7.py")
        # check_hostname is allowed to be False, but verify_mode must never be
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr == "verify_mode":
                    raise AssertionError("verify_mode is reassigned in rapid7.py")


def test_no_fingerprint_is_hard_coded_in_the_collector():
    """The pin is configuration (EW_RAPID7_CONSOLE_CA / EW_RAPID7_CONSOLE_SHA256),
    not a literal in the code."""
    import re

    source = Path(rapid7.__file__).read_text(encoding="utf-8")
    assert not re.search(r"\b[0-9a-fA-F]{64}\b", source)


def test_credentials_are_read_through_the_shared_secrets_reader():
    """Secret file, then SECRET__<SERVICE>__<KEY> in the environment (the
    server), then the Credential Manager (a laptop) -- never the keyring
    directly, which a Linux server does not have."""
    source = Path(rapid7.__file__).read_text(encoding="utf-8")
    assert "secrets_store.get(" in source
    assert "keyring.get_password" not in source


def test_env_files_define_no_console_username_or_password():
    """.env may hold the ENDPOINT and the credential-store NAME, never a secret.

    Checked by variable name rather than substring, so EW_RAPID7_CONSOLE_URL
    and EW_RAPID7_CREDENTIAL_SERVICE - neither of which is a credential - do
    not trip it.
    """
    banned = ("PASSWORD", "PASSWD", "SECRET", "CREDENTIAL_VALUE")
    for name in (".env", ".env.example"):
        path = rapid7.ROOT / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip().upper()
            if any(b in key for b in banned):
                assert not value.strip(), f"{name} sets a secret in {key}"
            if "USERNAME" in key and "RAPID7" in key:
                # Named (empty) in .env.example so infra know to set it on
                # the server; never given a value in a file in the repo.
                assert not value.strip(), f"{name} sets a console username in {key}"


def test_no_console_credential_value_appears_anywhere_in_the_repo():
    """The strongest form: the real secret values must exist nowhere on disk."""
    keyring = pytest.importorskip("keyring")
    import sys

    from app.vm_mount import VM_DIR

    if str(VM_DIR) not in sys.path:
        sys.path.append(str(VM_DIR))
    import secrets_store

    service = secrets_store.keyring_service(rapid7.CONSOLE_SERVICE)
    try:
        values = (keyring.get_password(service, "username"),
                  keyring.get_password(service, "password"))
    except Exception:
        pytest.skip("no usable keyring backend on this machine")
    secrets = [v for v in values if v]
    if not secrets:
        pytest.skip("console credentials are not configured on this machine")

    root = rapid7.ROOT
    skip_dirs = {".venv", "__pycache__", ".git", ".pytest_cache", "data"}
    scanned = 0

    for path in root.rglob("*"):
        if not path.is_file() or skip_dirs & set(path.parts):
            continue
        if path.suffix.lower() in {".pem", ".db", ".pyc", ".png"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        for secret in secrets:
            assert secret not in text, (
                f"a console credential value appears in {path.relative_to(root)}"
            )

    assert scanned > 5, "the scan covered suspiciously few files"


def test_the_pinned_cert_is_a_certificate_not_a_key():
    """A private key next to the pin would be a real incident. Fail fast if so.

    Covers the configured pin (if any) and any PEM left in config/."""
    paths = sorted((rapid7.ROOT / "config").glob("*.pem"))
    if rapid7.CERT_PATH is not None and rapid7.CERT_PATH.exists():
        paths.append(rapid7.CERT_PATH)
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert "BEGIN CERTIFICATE" in text, f"{path.name} is not a certificate"
        for banned in ("PRIVATE KEY", "BEGIN RSA", "BEGIN OPENSSH"):
            assert banned not in text, f"a private key is present in {path.name}"


# ------------------------- the pin must survive truststore's global patch


def test_the_pinned_context_is_a_real_stdlib_context(pinned):
    context = rapid7.load_pinned_context()
    assert type(context).__module__ == "ssl"


def test_truststore_injection_does_not_defeat_the_pin(pinned):
    """The severe one.

    truststore.inject_into_ssl() replaces ssl.SSLContext process-wide so every
    new context verifies against the OS trust store, and a truststore context
    DISCARDS `cafile` silently. Under injection the "pinned" context would
    trust the whole OS store, which on a network with TLS interception makes
    the interception CA a valid signer for the console. The pin would still be
    written in the code and would no longer be a pin.
    """
    truststore = pytest.importorskip("truststore")

    was_patched = rapid7._truststore_is_patched()
    truststore.inject_into_ssl()
    try:
        assert rapid7._truststore_is_patched() is True
        context = rapid7.load_pinned_context()
        # A truststore context would raise NotImplementedError here; a real one
        # simply answers. The type is the load-bearing assertion.
        assert type(context).__module__ == "ssl"
        assert context.verify_mode == ssl.CERT_REQUIRED
    finally:
        if not was_patched:
            truststore.extract_from_ssl()


def test_the_injection_state_is_left_exactly_as_it_was_found(pinned):
    """The public feeds need truststore; building the console context must not
    quietly turn it off for the rest of the process."""
    truststore = pytest.importorskip("truststore")

    was_patched = rapid7._truststore_is_patched()
    truststore.inject_into_ssl()
    try:
        rapid7.load_pinned_context()
        assert rapid7._truststore_is_patched() is True
    finally:
        if not was_patched:
            truststore.extract_from_ssl()


def test_verification_stays_on_under_injection(pinned):
    truststore = pytest.importorskip("truststore")

    was_patched = rapid7._truststore_is_patched()
    truststore.inject_into_ssl()
    try:
        context = rapid7.load_pinned_context()
        assert context.verify_mode == ssl.CERT_REQUIRED
        # check_hostname is off ON PURPOSE: a pinned leaf IS the identity, and
        # this certificate has no SAN to match. That is not verify=False.
        assert context.check_hostname is False
    finally:
        if not was_patched:
            truststore.extract_from_ssl()
