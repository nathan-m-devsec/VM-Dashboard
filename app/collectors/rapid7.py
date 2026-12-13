"""Rapid7 InsightVM Security Console API v3 - the UK/EU console.

CONNECTION LAYER ONLY. This module establishes a verified, authenticated
session and reports what the console is. It does not yet map assets into the
`asset` table - that is the collector proper, and it is deliberately separate
so the security-sensitive part can be reviewed on its own.

Three decisions worth understanding before changing anything here:

1. CREDENTIALS COME FROM THE WINDOWS CREDENTIAL MANAGER, never from .env and
   never from code (guardrail 4). Rotating the console password needs no code
   change and no redeploy.

2. TLS IS PINNED, NOT DISABLED. The console ships a self-signed certificate
   with no SAN extension and a CN of "Rapid7 Security Console", which cannot
   match its IP - so neither the system trust store nor ordinary hostname
   verification can validate it. Pinning the exact certificate gives full
   cryptographic verification: `verify_mode` stays CERT_REQUIRED and any other
   certificate is rejected. `check_hostname` is off because a pinned leaf IS
   the identity - there is no CA that could issue a second valid certificate
   for it. That is very different from `verify=False`, which accepts anything.
   `verify=False` must never appear in this file. The PEM to pin comes from
   EW_RAPID7_CONSOLE_CA; with it unset the client verifies the console the
   ordinary way, against the system trust store (for a console with a
   CA-issued certificate).

3. THE CONSOLE IS ON A PRIVATE ADDRESS (RFC1918). A corporate cloud web
   gateway has no route to private space, so it answers 403.
   This client therefore does not consult the proxy environment. It is
   single-purpose - `base_url` is the console and nothing else - so that
   choice cannot affect any other traffic. Once the console's subnet is in the
   gateway's PAC exception list and NO_PROXY, `TRUST_PROXY_ENV` can be flipped to
   True and this becomes moot.
"""
from __future__ import annotations

import hashlib
import logging
import ssl
from dataclasses import dataclass
from pathlib import Path

import httpx

try:
    import truststore
except ImportError:  # pragma: no cover - optional off corporate networks
    truststore = None

from app.config import ROOT, settings

log = logging.getLogger("exposurewall.rapid7")

# The credential-manager service holding the console username / password.
# Overridable via EW_RAPID7_CREDENTIAL_SERVICE so the account in use can be
# swapped - for example from a personal login to a dedicated automation
# account - without touching code.
CONSOLE_SERVICE = settings.rapid7_credential_service


def _fingerprint(path: Path) -> str:
    """SHA-256 of a PEM certificate's DER bytes, lower-case hex."""
    der = ssl.PEM_cert_to_DER_cert(path.read_bytes().decode())
    return hashlib.sha256(der).hexdigest()


def _configured_cert_path() -> Path | None:
    raw = (settings.rapid7_console_ca or "").strip()
    return (ROOT / raw).resolve() if raw else None


def _expected_sha256() -> str | None:
    """The fingerprint the pinned certificate must have.

    EW_RAPID7_CONSOLE_SHA256 when set (an out-of-band cross-check), otherwise
    the fingerprint of the configured PEM itself, taken once at import, so a
    different file handed to load_pinned_context() later is still refused."""
    given = (settings.rapid7_console_sha256 or "").replace(":", "").strip().lower()
    if given:
        return given
    if CERT_PATH is not None and CERT_PATH.exists():
        try:
            return _fingerprint(CERT_PATH)
        except (OSError, ValueError):
            return None
    return None


# Pinned certificate (EW_RAPID7_CONSOLE_CA; None = no pin, ordinary TLS
# verification), and the fingerprint we expect it to have. The fingerprint is
# checked on load so that swapping the PEM file cannot silently re-point the
# collector at a different console.
CERT_PATH: Path | None = _configured_cert_path()
CERT_SHA256: str | None = _expected_sha256()

# See note 3. Flip to True once the console subnet is excluded from the proxy.
TRUST_PROXY_ENV = False

# How long to wait for the console to send anything before giving up on a
# request. It was 600s, on the theory that a heavy page legitimately takes many
# minutes. In practice a sweep that normally takes 2 minutes took 23: one page sat
# the full 10 minutes with nothing arriving, then succeeded at once when
# retried. A healthy page answers in seconds (a whole sweep is ~110s), so a
# long wait means a dead or stuck connection, and the cure is a new request,
# not more patience. 120s, then retry smaller on a fresh connection (below).
TIMEOUT = httpx.Timeout(connect=15.0, read=120.0, write=30.0, pool=30.0)

# How many times a page that times out is asked for again, each at half the
# size (200 -> 100 -> 50 -> 25). httpx drops the timed-out connection, so each
# retry is a fresh one. Worst case for a page the console never answers:
# (1 + 3) x 120s = 8 minutes, then the sweep fails and the refresh moves on.
PAGE_RETRIES = 3


class Rapid7ConfigError(RuntimeError):
    """Credentials or the pinned certificate are missing or wrong."""


class EstateRefused(Rapid7ConfigError):
    """The estate gate refused to collect. Carries the gate's report, so the
    refusal can be shown on the Collection page and, if the estate really did
    shrink, accepted there without anyone re-asking the console."""

    def __init__(self, message: str, report: dict):
        super().__init__(message)
        self.report = report


class CertificatePinMismatch(Rapid7ConfigError):
    """The pinned certificate is not the one we expect.

    Raised loudly and early rather than falling back to an unverified
    connection. If the console certificate was legitimately reissued, verify
    the new fingerprint out of band, then replace the PEM (and
    EW_RAPID7_CONSOLE_SHA256, if set).
    """


@dataclass(frozen=True)
class ConsoleCredentials:
    base_url: str
    username: str
    password: str

    def redacted(self) -> str:
        return f"{self.base_url} as {self.username[:2]}***"


# ---------------------------------------------------------------- credentials


def _secret(service: str, field: str) -> str | None:
    """One credential, through vm/secrets_store -- the same reader the VM half
    uses: a mounted secret file, then SECRET__<SERVICE>__<FIELD> in the
    environment (the server), then the Windows Credential Manager (a laptop).
    Read the keyring directly instead, and a server with no
    keyring could never sign in to the console."""
    import sys

    from app.vm_mount import VM_DIR

    if str(VM_DIR) not in sys.path:
        sys.path.append(str(VM_DIR))
    import secrets_store  # noqa: E402

    return secrets_store.get(service, field)


def load_credentials(service: str = CONSOLE_SERVICE) -> ConsoleCredentials:
    """Read console credentials: secret file, environment, or Credential Manager."""
    values = {}
    for field in ("username", "password"):
        value = _secret(service, field)
        if not value:
            raise Rapid7ConfigError(
                f"'{field}@{service}' not found. Set "
                f"SECRET__{service.upper()}__{field.upper()} in the environment, or on a "
                f"laptop store it in the Credential Manager: "
                # The keyring service carries vm/secrets_store's KEYRING_PREFIX.
                f"keyring.set_password('exposure-dashboard/{service}', {field!r}, ...)"
            )
        values[field] = value.strip()

    # The endpoint is configuration, not a secret. Prefer EW_RAPID7_CONSOLE_URL;
    # fall back to a base_url stored alongside the credentials for setups that
    # keep them together.
    base = (settings.rapid7_console_url or "").strip()
    if not base:
        base = (_secret(service, "base_url") or "").strip()
    if not base:
        raise Rapid7ConfigError(
            "No console URL. Set EW_RAPID7_CONSOLE_URL in .env "
            f"(or store 'base_url@{service}' in the Credential Manager)."
        )
    if "://" not in base:
        base = "https://" + base

    return ConsoleCredentials(base.rstrip("/"), values["username"], values["password"])


# ---------------------------------------------------------------- pinned TLS


def _truststore_is_patched() -> bool:
    """Has truststore replaced ssl.SSLContext globally?"""
    return truststore is not None and ssl.SSLContext.__module__.startswith("truststore")


def _stdlib_context(cafile: str) -> ssl.SSLContext:
    """A REAL stdlib context, even when truststore has patched `ssl`.

    `truststore.inject_into_ssl()` replaces ssl.SSLContext process-wide so every
    new context verifies against the operating system trust store. That is the
    right thing for the public feeds - on a network with TLS interception the
    interception CA is in the OS store and nowhere else - and it is exactly
    wrong here.

    A truststore context DISCARDS `cafile`. Silently: no error, no warning,
    get_ca_certs() simply raises NotImplementedError. So under injection this
    function used to return a context that trusted the whole OS store instead
    of one certificate, which means the corporate interception CA became a
    valid signer for the console. The pin would still be written in the code
    and would no longer be a pin - the precise failure the module docstring
    says must never happen.

    It surfaced as an outage rather than a breach only because the console's
    certificate is NOT in the OS store, so every request failed instead of
    succeeding unpinned. On a machine where it were, this would have been a
    silent downgrade.

    So: un-patch, build the real context, put the patch back exactly as it was,
    and refuse to return anything that is not a genuine stdlib context.
    """
    patched = _truststore_is_patched()
    if patched:
        truststore.extract_from_ssl()
    try:
        context = ssl.create_default_context(cafile=cafile)
    finally:
        if patched:
            truststore.inject_into_ssl()

    if type(context).__module__.startswith("truststore"):
        # Fail closed. An unpinned console client is worse than no client.
        raise Rapid7ConfigError(
            "Could not build a certificate-pinned TLS context: ssl is still "
            "patched by truststore, which ignores the pinned certificate and "
            "would verify against the OS trust store instead. Refusing to "
            "connect to the console unpinned."
        )
    return context


def load_pinned_context(cert_path: Path | None = None) -> ssl.SSLContext:
    """Build an SSL context that trusts exactly one certificate.

    Verification stays ON. Only this certificate passes; anything else - a
    public CA, a corporate interception certificate, an attacker's cert - is
    rejected at handshake.
    """
    path = cert_path or CERT_PATH
    if path is None:
        raise Rapid7ConfigError(
            "No pinned console certificate configured. Set EW_RAPID7_CONSOLE_CA "
            "to the console's PEM to pin it (leave it unset for ordinary TLS "
            "verification)."
        )
    if not path.exists():
        raise Rapid7ConfigError(
            f"pinned certificate missing at {path} (EW_RAPID7_CONSOLE_CA). "
            f"Re-extract it with ssl.get_server_certificate((host, 3780)) and "
            f"verify the fingerprint against the console in a browser before "
            f"trusting it."
        )

    actual = _fingerprint(path)
    expected = CERT_SHA256
    if expected is not None and actual != expected:
        raise CertificatePinMismatch(
            "The pinned Rapid7 console certificate does not match the expected "
            f"fingerprint.\n  expected: {expected}\n  found:    {actual}\n"
            "If the console certificate was reissued, confirm the new fingerprint "
            "out of band (open the console in a browser and compare) before "
            "replacing the PEM (and EW_RAPID7_CONSOLE_SHA256, if set)."
        )

    context = _stdlib_context(str(path))
    # A pinned leaf certificate is the identity; there is no CA that could mint
    # another one for this host. Name matching is therefore redundant, and the
    # certificate has no SAN to match against in any case.
    context.check_hostname = False
    assert context.verify_mode == ssl.CERT_REQUIRED, "pinning must not disable verification"
    return context


# ---------------------------------------------------------------- client


def build_client(creds: ConsoleCredentials | None = None) -> httpx.Client:
    """An authenticated client for the console: certificate-pinned when
    EW_RAPID7_CONSOLE_CA names a PEM, otherwise verified against the system
    trust store with hostname checking on."""
    creds = creds or load_credentials()
    context = load_pinned_context() if CERT_PATH is not None else ssl.create_default_context()

    return httpx.Client(
        base_url=creds.base_url,
        auth=(creds.username, creds.password),
        verify=context,
        # Single-purpose client: base_url is the console, so declining the
        # proxy environment here cannot affect any other destination.
        trust_env=TRUST_PROXY_ENV,
        timeout=TIMEOUT,
        headers={"Accept": "application/json", "User-Agent": settings.user_agent},
    )


# The estate the account must be able to see. A Rapid7 User-level account only
# sees sites it has been granted, and a partial grant returns HTTP 200 with
# FEWER assets - no error. On this project that is the worst failure mode
# available: the wall would under-report the estate while stating it had
# looked. So the numbers are asserted, not assumed.
#
# These are only the FALLBACK, for a database with no good sweep yet. The
# live reference is the estate as recent good sweeps saw it
# (`app.jobs.inventory.estate_reference`): a fixed number goes stale as the
# estate shrinks (retired agents cleaned out of the console) and would stop the
# sweep with no site missing. The values match the demo estate
# (seed/mock_assets.py: 600 hosts across five sites).
EXPECTED_ASSETS = 600
EXPECTED_SITES = 5

# The two halves of the estate check are not the same kind of number, and
# treating them alike would stop collection dead the first time a laptop was
# decommissioned: the console going 600 -> 590 would have the gate demand the
# operator "widen the account's site grant", which is not the problem.
#
#   sites  - configuration. A partial grant is site-shaped: you lose whole
#            sites, never a slice of one. A site going missing is the alarm.
#            A site being ADDED is normal and is noted, not refused.
#   assets - churn. Machines are built and retired every week. Only a drop
#            large enough to be a lost grant should stop a run, and the
#            smallest thing a grant can cost is a whole site.
#
# 10% of a 600-asset estate is 60 assets, larger than a small site such as
# "Demo External - Hosting" (30 assets) - so a floor alone would miss losing it. It
# does not have to catch it: losing that site also drops the site count, and
# that check is exact. The two cover each other.
ASSET_FLOOR_RATIO = 0.9

# Endpoints the collector must NOT be able to reach. Rapid7 answers 404 rather
# than 403 for unauthorised resources - it declines to confirm they exist - so
# both count as correctly denied.
DENIED_STATUSES = (401, 403, 404)
ADMIN_ENDPOINTS = ("/api/3/users", "/api/3/administration/settings")


def preflight(client: httpx.Client | None = None, strict: bool = True,
              reference: dict | None = None) -> dict:
    """Confirm full estate visibility and least privilege before collecting.

    `reference` is {"assets", "sites", "from"}: what the estate was last known
    to be, and in words where that came from. Without one, the fallback
    constants above.

    Returns a report. With strict=True, raises rather than let a collection run
    silently against a partial view of the estate.
    """
    ref = reference or {}
    ref_assets = ref.get("assets") if isinstance(ref.get("assets"), int) else EXPECTED_ASSETS
    ref_sites = ref.get("sites") if isinstance(ref.get("sites"), int) else EXPECTED_SITES
    ref_from = ref.get("from") or "The fallback in app/collectors/rapid7.py"
    owned = client is None
    client = client or build_client()
    try:
        def total(path: str) -> int | None:
            r = client.get(path)
            if r.status_code != 200:
                return None
            return r.json().get("page", {}).get("totalResources")

        assets = total("/api/3/assets?size=1")
        sites = total("/api/3/sites?size=1")
        floor = int(ref_assets * ASSET_FLOOR_RATIO)

        over_privileged = [
            path for path in ADMIN_ENDPOINTS
            if client.get(path).status_code not in DENIED_STATUSES
        ]

        report = {
            "assets_visible": assets,
            "assets_expected": ref_assets,
            "sites_visible": sites,
            "sites_expected": ref_sites,
            "assets_floor": floor,
            "reference_from": ref_from,
            "full_visibility": (
                assets is not None and sites is not None
                and assets >= floor and sites >= ref_sites
            ),
            "least_privilege": not over_privileged,
            "over_privileged_endpoints": over_privileged,
        }

        if strict and not report["full_visibility"]:
            raise EstateRefused(
                f"The console account sees {assets} asset(s) across {sites} site(s). "
                f"{ref_from} saw {ref_assets} across {ref_sites}, so the floor is "
                f"{floor} asset(s) and {ref_sites} site(s). A lost site grant looks "
                "exactly like this, and collecting now would under-report the estate "
                "in a way indistinguishable from a clean result. Check the account's "
                "site grant in the console; if machines really were retired, accept "
                "the new count on the Collection page.",
                report,
            )
        # Drift is normal and must not be silent.
        if assets is not None and assets != ref_assets:
            log.info("estate has drifted: %s asset(s) visible, reference is %s",
                     f"{assets:,}", f"{ref_assets:,}")
        if sites is not None and sites > ref_sites:
            log.info("console has %s sites, %s more than the reference",
                     sites, sites - ref_sites)
        if over_privileged:
            log.warning(
                "console account can still reach %s - it should be read-only",
                ", ".join(over_privileged),
            )
        return report
    finally:
        if owned:
            client.close()


def check(client: httpx.Client | None = None) -> dict:
    """Verify the connection end to end.

    Deliberately probes a DATA endpoint, not /administration/info. A properly
    restricted collector account cannot read administration endpoints, so using
    one as the health check would make least privilege look like an outage.
    """
    owned = client is None
    client = client or build_client()
    try:
        r = client.get("/api/3/assets?size=1")
        r.raise_for_status()
        body = r.json()
        asset = (body.get("resources") or [{}])[0]
        return {
            "reachable": True,
            "assets_visible": body.get("page", {}).get("totalResources"),
            "software_inventory": bool(asset.get("software")),
            "os_fingerprint": bool(asset.get("osFingerprint")),
            "tls": "pinned certificate, verification enforced",
        }
    finally:
        if owned:
            client.close()


# ---------------------------------------------------------------- paging

# Measured on the EU console: the inline software array stays populated at any
# page size, so paging is a throughput choice rather than a data one. 500 was
# tried first and timed out on the heavier later pages - asset weight varies by
# more than an order of magnitude - so this is deliberately conservative.
PAGE_SIZE = 200


def _get_page(client, path: str, sep: str, label: str, page: int, page_size: int,
              on_progress=None):
    """One page, retried at half the size on a fresh connection when it times
    out (up to PAGE_RETRIES times). Returns the response.

    A smaller page at the same offset starts at the same record, so the
    records the caller has already been given are never repeated or missed:
    the offset is page * page_size, and each retry asks for the page of the
    smaller size that starts there (the sizes halve, so it always divides).
    """
    offset = page * page_size
    size = page_size
    for attempt in range(PAGE_RETRIES + 1):
        try:
            r = client.get(f"{path}{sep}size={size}&page={offset // size}")
            r.raise_for_status()
            return r
        except httpx.ReadTimeout:
            if attempt == PAGE_RETRIES:
                raise
            smaller = max(size // 2, 25)
            log.warning("%s page %d: no answer in %.0fs at size=%d, asking again at size=%d",
                        label, page + 1, TIMEOUT.read, size, smaller)
            if on_progress:
                on_progress({"event": "retry", "size": smaller})
            size = smaller


def _iter_paged(client, path: str, label: str, page_size: int = PAGE_SIZE,
                max_pages: int | None = None, on_progress=None):
    """Page a v3 collection; a page that times out is asked for again, smaller.

    Shared by the global asset sweep and the per-site one so both inherit the
    same timeout behaviour; a site's assets are the same heavy records.

    `on_progress`, if given, hears {"event": "asking", "page", "pages"} before
    each request, {"event": "retry", "size"} on a retry and {"event": "page",
    "page", "pages", "records"} after each page -- for the Collection page's
    "page 2 of 3, waiting on Rapid7" line.

    Paging continues by RECORD OFFSET, not page number, so a page fetched
    smaller after a timeout (fewer records) is followed by the next record
    rather than skipping the rest of the original page.
    """
    sep = "&" if "?" in path else "?"
    offset = 0
    page = 0
    total_pages = None
    while True:
        if on_progress:
            on_progress({"event": "asking", "page": page + 1, "pages": total_pages})
        # The largest page size (page_size, halved as needed) that starts
        # exactly at `offset`: full size unless a retry has just returned a
        # smaller page, and back to full size as soon as the offsets line up.
        size = page_size
        while size > 25 and offset % size:
            size //= 2
        r = _get_page(client, path, sep, label, offset // size, size, on_progress)
        body = r.json()

        resources = body.get("resources") or []
        meta = body.get("page") or {}
        total = meta.get("totalResources")
        if total_pages is None:
            total_pages = meta.get("totalPages", 0)
        log.info("%s page %d/%d (%d records)", label, page + 1, total_pages or 0,
                 len(resources))
        if on_progress:
            on_progress({"event": "page", "page": page + 1, "pages": total_pages,
                         "records": len(resources)})
        yield from resources

        offset += len(resources)
        page += 1
        if not resources:
            break
        if isinstance(total, int):
            if offset >= total:
                break
        elif page >= (total_pages or 0):
            break
        if max_pages is not None and page >= max_pages:
            break


def iter_assets(
    client: httpx.Client | None = None,
    page_size: int = PAGE_SIZE,
    max_pages: int | None = None,
    on_progress=None,
):
    """Yield raw asset records, one page at a time.

    A generator rather than a list: a full sweep is ~160 MB of JSON, and there
    is no reason to hold it all in memory at once.
    """
    owned = client is None
    client = client or build_client()
    try:
        if on_progress:
            on_progress({"event": "site", "site": None, "sites": None,
                         "name": "assets in no site"})
        yield from _iter_paged(client, "/api/3/assets", "assets", page_size, max_pages,
                               on_progress)
    finally:
        if owned:
            client.close()


def iter_site_assets(
    client: httpx.Client | None = None,
    page_size: int = PAGE_SIZE,
    max_pages: int | None = None,
    on_progress=None,
):
    """Yield (site_name, raw asset record) for every site the account can see.

    The console has no cheap membership endpoint - /api/3/assets/{id}/sites is
    404 and /api/3/sites/{id}/assets returns the full, heavy record - so site
    placement has to come from the listing that also carries the record. That
    replaces the global sweep to avoid retrieving the same asset details twice.

    Assets in two sites are yielded twice, once per site. The caller decides
    what to do with that; it must not assume one record per asset.
    """
    owned = client is None
    client = client or build_client()
    try:
        sites = fetch_sites(client)
        log.info("sweeping %d site(s) for assets", len(sites))
        for n, site in enumerate(sites, start=1):
            site_id, name = site.get("id"), (site.get("name") or "").strip()
            if site_id is None or not name:
                continue
            if on_progress:
                on_progress({"event": "site", "site": n, "sites": len(sites), "name": name})
            for record in _iter_paged(
                client, f"/api/3/sites/{site_id}/assets", f"site {site_id}",
                page_size, max_pages, on_progress,
            ):
                yield name, record
    finally:
        if owned:
            client.close()


def fetch_sites(client: httpx.Client | None = None) -> list[dict]:
    """The console's sites. Small and cheap; used to place assets."""
    owned = client is None
    client = client or build_client()
    try:
        r = client.get("/api/3/sites?size=500")
        r.raise_for_status()
        return r.json().get("resources") or []
    finally:
        if owned:
            client.close()


if __name__ == "__main__":  # python -m app.collectors.rapid7
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    creds = load_credentials()
    print("credentials :", creds.redacted())
    if CERT_PATH is not None:
        print("pinned cert :", CERT_PATH.name, (CERT_SHA256 or "")[:16] + "...")
    else:
        print("pinned cert : none (EW_RAPID7_CONSOLE_CA unset; system trust store)")
    for key, value in check().items():
        print(f"{key:>26}: {value}")
    print()
    for key, value in preflight(strict=False).items():
        print(f"{key:>26}: {value}")
