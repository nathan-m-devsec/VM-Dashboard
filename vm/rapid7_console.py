"""
Rapid7 InsightVM on-prem Console (v3) reader - READ-ONLY.

Gives the per-asset detail the cloud v4 API can't: the full vulnerability list
with CVSS and **remediation/solution text**. Used on-demand for the Exposure
triage modal. UK/EU assets only — this dashboard does not read a US console.

Security choices (deliberate, matches the project's posture):
  - Basic auth with a console user/pass from the secrets store (see CONSOLES
    below; use a read-only/view-only console role).
  - trust_env=False so we talk DIRECTLY to the internal console address and never
    send it through an outbound proxy.
  - TLS verification is never disabled. A console usually has a self-signed
    cert, so it can be PINNED: point EW_RAPID7_CONSOLE_CA at the console's PEM
    (optionally with EW_RAPID7_CONSOLE_SHA256 as an out-of-band cross-check) and
    every connection must present exactly that cert (urllib3 assert_fingerprint).
    With no pin configured the console is verified like any other HTTPS site,
    against the normal trust store. See _pinned_fingerprint for the details.

Standalone test:  python rapid7_console.py "SOME-HOSTNAME"
"""

import html
import os
import re
import ssl
import sys
import time
import hashlib
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, date
from urllib.parse import urlparse

try:
    import requests
    from requests.auth import HTTPBasicAuth
    from requests.adapters import HTTPAdapter
    from urllib3.poolmanager import PoolManager
    import urllib3
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

import errtext
import secrets_store

# The on-prem console behind the EU tenant, and the keyring services its
# credentials may live under, IN PREFERENCE ORDER.
#
# `rapid7_console_uk_automation` is the read-only service account (the one the
# threat-intel half of this dashboard uses, and the preferred one), and
# `rapid7_console_uk` is an older entry that may also hold the base_url, which
# the automation entry does not -- the threat-intel half takes its URL from
# .env instead -- so the URL and the credentials are resolved separately below.
#
# Credentials are always taken as a PAIR from one service. Mixing a username from
# one entry with a password from another would produce a 401 that looks like a
# broken console rather than a misconfigured keyring.
CONSOLES = {"eu": ("rapid7_console_uk_automation", "rapid7_console_uk")}
# Certificate pins live with the caches -- outside the project, see datadirs.py.
import datadirs as _datadirs  # noqa: E402
_CACHE = _datadirs.vm_cache_dir()
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_log = logging.getLogger(__name__)


def _services(instance):
    svc = CONSOLES.get(instance, CONSOLES["eu"])
    return (svc,) if isinstance(svc, str) else svc


def _service(instance):
    """The service actually supplying credentials - for logs and error text."""
    return _creds(instance)[0] or _services(instance)[0]


def _creds(instance):
    """(service, username, password) from the first entry that has BOTH."""
    for svc in _services(instance):
        u = secrets_store.get(svc, "username")
        pw = secrets_store.get(svc, "password")
        if u and pw:
            return svc, u, pw
    return None, None, None


def _cfg(instance, k):
    """A non-credential setting (base_url) from whichever entry carries it.

    The URL falls back to EW_RAPID7_CONSOLE_URL -- the variable the
    threat-intel half already reads -- so a server needs it set once, as
    configuration, rather than stored again as a secret."""
    for svc in _services(instance):
        v = secrets_store.get(svc, k)
        if v:
            return v
    if k == "base_url":
        return (os.environ.get("EW_RAPID7_CONSOLE_URL") or "").strip() or None
    return None


def available(instance="eu"):
    return bool(_cfg(instance, "base_url") and _creds(instance)[1])


class _FingerprintAdapter(HTTPAdapter):
    """Pin the server cert by SHA-256 fingerprint (no CA / hostname needed).

    The fingerprint IS the verification: urllib3 compares the presented leaf
    with it on every connection and refuses anything else. Chain validation is
    not used because a pinned self-signed leaf has no chain; that is set here,
    in the adapter that does the pinning, so callers never pass verify=False
    (which, on a session without this adapter, would turn checking off)."""
    def __init__(self, fingerprint, **kw):
        if not fingerprint:
            raise ValueError("a fingerprint adapter needs a fingerprint")
        self._fp = fingerprint
        super().__init__(**kw)

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block,
                                       assert_fingerprint=self._fp, cert_reqs="CERT_NONE")

    def _pin(self, kw):
        kw["cert_reqs"] = "CERT_NONE"
        kw["assert_fingerprint"] = self._fp
        for k in ("ca_certs", "ca_cert_dir", "ca_cert_data"):
            kw.pop(k, None)
        return kw

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        # requests >= 2.32 picks the pool from `verify`; keep the pin whatever it says.
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, verify, cert)
        return host_params, self._pin(dict(pool_kwargs))

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)
        conn.cert_reqs = "CERT_NONE"
        conn.assert_fingerprint = self._fp
        conn.ca_certs = conn.ca_cert_dir = None


# Pinning the console's certificate. Both settings are configuration, not
# secrets, and both are read at call time:
#
#   EW_RAPID7_CONSOLE_CA      path to the console's certificate (PEM). When set,
#                             it IS the pin: a new machine never trusts whatever
#                             happens to answer at the console's address first and
#                             then sends it the console password. The same file
#                             the threat-intel half pins (app/collectors/rapid7.py).
#   EW_RAPID7_CONSOLE_SHA256  the SHA-256 fingerprint of that certificate, confirmed
#                             out of band (e.g. in a browser). With the PEM it is a
#                             cross-check: a swapped file is refused. On its own it
#                             is the pin.
#
# With neither set the console is verified against the normal trust store, like
# any other HTTPS site (a console with a self-signed certificate then fails the
# handshake: configure the pin). Verification is never turned off.
PIN_PATH_ENV = "EW_RAPID7_CONSOLE_CA"
PIN_SHA256_ENV = "EW_RAPID7_CONSOLE_SHA256"


def _env(name):
    return (os.environ.get(name) or "").strip()


def _normal_fp(fp):
    """'AB:CD:...' or 'abcd...' -> 'abcd...'; anything that is not 64 hex digits is refused."""
    fp = re.sub(r"[\s:]", "", fp or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", fp):
        raise RuntimeError(f"{PIN_SHA256_ENV} is not a SHA-256 fingerprint (64 hex digits), "
                           "so the console was not contacted.")
    return fp


def _configured_fingerprint():
    """The pin from configuration, or None when no pin is configured.

    Raises (and the console is not contacted) when a pin is configured but
    cannot be honoured: the PEM is missing or unreadable, or it does not match
    the recorded fingerprint."""
    path = _env(PIN_PATH_ENV)
    expected = _normal_fp(_env(PIN_SHA256_ENV)) if _env(PIN_SHA256_ENV) else None
    if not path:
        return expected
    if not os.path.isabs(path):                 # relative to the project root, as in app/config.py
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, path)
    try:
        with open(path, encoding="ascii") as f:
            actual = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()
    except (OSError, ValueError) as e:
        raise RuntimeError(f"The console's certificate ({PIN_PATH_ENV}) could not be read "
                           f"({type(e).__name__}), so the console was not contacted.") from None
    if expected and actual != expected:
        raise RuntimeError(
            f"The console's certificate ({PIN_PATH_ENV}) does not match {PIN_SHA256_ENV}"
            f" (expected {expected[:16]}..., found {actual[:16]}...), so the console was not "
            "contacted. If the console's certificate was reissued, confirm the new "
            "fingerprint out of band before updating both settings.")
    return actual


def _pinned_fingerprint(instance, host, port):
    """The SHA-256 fingerprint the console must present, or None for ordinary
    trust-store verification."""
    configured = _configured_fingerprint()
    if configured:
        return configured
    # No pin configured. Trusting whatever answers first, and then sending it
    # the console password, is allowed only when asked for by name: otherwise
    # the console gets ordinary trust-store verification.
    if _env("EW_RAPID7_ALLOW_TOFU").lower() not in ("1", "true", "yes"):
        return None
    # Keyed by the console HOST. The certificate belongs to the machine, not to
    # the account we authenticate as, so changing which keyring entry supplies
    # the credentials must not throw away the pin and silently re-trust.
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", str(host))
    fp_path = os.path.join(_CACHE, f"console_{safe_host}.fp")
    if not os.path.exists(fp_path):
        # Carry over a pin recorded under the older per-service name.
        for svc in _services(instance):
            legacy = os.path.join(_CACHE, f"{svc}.fp")
            if os.path.exists(legacy):
                os.makedirs(_CACHE, exist_ok=True)
                with open(legacy) as src, open(fp_path, "w") as dst:
                    dst.write(src.read().strip())
                _log.info("carried the pinned console fingerprint over from %s", legacy)
                break
    if os.path.exists(fp_path):
        with open(fp_path) as f:
            return f.read().strip()
    pem = ssl.get_server_certificate((host, int(port)))      # direct socket, TOFU
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    os.makedirs(_CACHE, exist_ok=True)
    with open(fp_path, "w") as f:
        f.write(fp)
    return fp


# Keep the connection pool >= the highest worker count used below. urllib3 mounts with
# block=False, so once the pool is full every excess thread opens a fresh connection, uses
# it, then discards it — i.e. a full TCP+TLS handshake per call. Over the VPN with a pinned
# cert that handshake dominates, so an undersized pool silently costs more than concurrency
# buys. 32 covers the 12-worker sweep with headroom; it caps connections, it doesn't open them.
_POOL = 32


def _client(instance="eu", pool=_POOL):
    base = _cfg(instance, "base_url")
    u = urlparse(base)
    s = requests.Session()
    s.trust_env = False                                      # bypass any proxy (internal address)
    _svc, _user, _pw = _creds(instance)
    s.auth = HTTPBasicAuth(_user, _pw)
    s.verify = True
    fp = _pinned_fingerprint(instance, u.hostname, u.port or 3780)
    if fp:
        s.mount("https://", _FingerprintAdapter(fp, pool_connections=pool, pool_maxsize=pool))
    else:                                                    # trust-store verification
        s.mount("https://", HTTPAdapter(pool_connections=pool, pool_maxsize=pool))
    return s, base.rstrip("/") + "/api/3"


# (connect, read). See the module note: these two want different numbers, and a
# single value could only ever be wrong for one of them.
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 150


# One stalled read must not discard a finished sweep. The aged sweep is ~56s of
# work across 12 workers and loses a single request to a stall about half the
# time -- at the old 45s timeout and again at 150s, which rules out "merely
# slow". A full manual re-run recovered it 4 times out of 4, so the stall is
# per-request and transient; what made it costly is that one dead call inside
# ThreadPoolExecutor.map can lose results from successful requests. Retry
# the affected request while preserving completed work, without needing to
# knowing why it stalls. ConnectTimeout is NOT retried: that is being off the
# VPN, where failing in ten seconds is the point.
READ_RETRIES = 2
RETRY_BACKOFF_S = 1.5


def _g(s, url, **kw):
    kw.setdefault("timeout", (CONNECT_TIMEOUT, READ_TIMEOUT))
    last = None
    for attempt in range(READ_RETRIES + 1):
        try:
            return s.get(url, **kw)                          # TLS checked by the mounted adapter
        except (requests.exceptions.ReadTimeout,
                requests.exceptions.ChunkedEncodingError,
                requests.exceptions.ConnectionError) as exc:
            # ConnectTimeout subclasses ConnectionError, so exclude it explicitly
            # rather than relying on except-ordering.
            if isinstance(exc, requests.exceptions.ConnectTimeout):
                raise
            last = exc
            if attempt < READ_RETRIES:
                _log.warning("console read stalled (%s), retry %d/%d: %s",
                             type(exc).__name__, attempt + 1, READ_RETRIES, url)
                time.sleep(RETRY_BACKOFF_S * (attempt + 1))
    raise last


def _unescape(text):
    """Turn the console's HTML entities back into the characters they stand for.

    The v3 API returns proof, titles AND install paths HTML-escaped, because the
    console renders them into its own web UI. Nothing here is HTML, so an
    ampersand arrives as "&amp;" and is stored, exported and displayed that way:
    the folder D:\\UserArea\\JD\\Backup\\R&D reads as "R&amp;D" on every page and
    in every CSV, and a path copied out of the dashboard does not exist.

    Unescaping is safe in both directions here. A Windows or POSIX path cannot
    legitimately contain "&amp;" or "&lt;" as literal text, so there is nothing
    to preserve, and a string with no entities passes through unchanged.
    """
    return html.unescape(text) if text else text


def _strip(t):
    if not t:
        return ""
    if isinstance(t, dict):
        t = t.get("text") or ""
    t = re.sub(r"<[^>]+>", " ", str(t))
    # Entities AFTER tags: unescaping first would turn "&lt;script&gt;" into a
    # tag that the regex above has already run past.
    return _unescape(re.sub(r"\s+", " ", t).strip())


def _cves(vid, title, listed=None):
    """The CVEs a check covers: those named in its id or title, plus the list
    the console holds for it.

    The id and title alone miss every BUNDLED check. 104 of ~20,000 name
    several CVEs in neither -- "PHP Multiple Vulnerabilities Fixed in version
    5.2.12" covers five -- so a pasted CVE read "not in sweep" from the CVE
    search while the live lookup found it on hosts. `listed` is the console's
    own `cves` field, kept by _vuln_meta."""
    found = set(re.findall(r"CVE-\d{4}-\d{3,7}", f"{vid} {title}", re.I))
    found.update(c for c in (listed or ()) if isinstance(c, str)
                 and re.fullmatch(r"CVE-\d{4}-\d{3,7}", c, re.I))
    return sorted(found)


# Group findings by product/family so a box with "49 Chrome + 1 Java" reads as two
# lines, not 50. Order matters (specific before generic).
_PRODUCT_KW = [
    ("chrome", "Google Chrome"), ("firefox", "Mozilla Firefox"), ("thunderbird", "Mozilla Thunderbird"),
    ("microsoft edge", "Microsoft Edge"), ("openjdk", "OpenJDK"), ("jre", "Oracle Java"), ("jdk", "Oracle Java"),
    ("java", "Oracle Java"), ("acrobat", "Adobe Acrobat"), ("adobe reader", "Adobe Acrobat"), ("flash", "Adobe Flash"),
    ("adobe", "Adobe"), ("asp.net", "Microsoft ASP.NET"), ("asp_net", "Microsoft ASP.NET"),
    (".net", "Microsoft .NET"), ("dotnet", "Microsoft .NET"), ("office", "Microsoft Office"), ("excel", "Microsoft Office"),
    ("word", "Microsoft Office"), ("outlook", "Microsoft Office"), ("sql server", "Microsoft SQL Server"),
    ("exchange", "Microsoft Exchange"), ("windows", "Microsoft Windows"), ("msft", "Microsoft Windows"),
    ("openssl", "OpenSSL"), ("openssh", "OpenSSH"), ("apache", "Apache"), ("nginx", "nginx"),
    ("7-zip", "7-Zip"), ("7zip", "7-Zip"), ("notepad++", "Notepad++"), ("zoom", "Zoom"), ("putty", "PuTTY"),
    ("wireshark", "Wireshark"), ("node", "Node.js"), ("python", "Python"), ("rc4", "TLS/SSL"),
    ("ssl", "TLS/SSL"), ("tls", "TLS/SSL"),
]


def _product(vid, title):
    hay = f"{vid} {title}".lower()
    for kw, name in _PRODUCT_KW:
        if kw in hay:
            return name
    seg = re.split(r"[-_]", str(vid or ""))[0]
    return seg.capitalize() if seg else "Other"


# Per-finding validation status (the false-positive signal): a version-only or
# potential finding wasn't actively confirmed, so verify before raising.
_VALIDATION = {"vulnerable": "confirmed", "vulnerable-version": "version-only", "potentially-vulnerable": "potential"}


def _validation(status):
    return _VALIDATION.get(str(status or "").lower(), "")


def _age_days(since):
    """Days since Rapid7 first detected the finding (its `since` field) - i.e. how
    long the exposure has actually been open."""
    if not since:
        return None
    try:
        dt = datetime.fromisoformat(str(since).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except Exception:
        return None


def _since_date(since):
    """Parse a finding's `since` field down to a plain date, for comparing against
    a Patch Tuesday window floor. None if unparseable."""
    if not since:
        return None
    try:
        dt = datetime.fromisoformat(str(since).replace("Z", "+00:00"))
        return dt.date()
    except Exception:
        return None


# Heuristic: will Workplace IT's Windows patch cycle (Ninja) clear this, or is it manual?
_MANUAL_WORDS = ("enable ", "disable ", "registry", "workaround", "mitigat", "guidance", "advisory", "configure ", "set the")
def _classify(vid, fix, title):
    """Return 'patch' (a Windows KB the cycle deploys) or 'manual' (config change,
    third-party update, or no auto-patch). Best-effort from the remediation text;
    falls back to the vuln's content-source prefix when no solution was fetched."""
    t = (fix or "").lower()
    if re.search(r"kb\d{4,}", t):                       # remediation cites a Windows KB
        return "manual" if any(w in t for w in _MANUAL_WORDS) else "patch"
    if fix:                                             # had a solution, but it isn't a KB -> manual
        return "manual"
    vid_l = (vid or "").lower()                          # no solution fetched -> use the source prefix
    if vid_l.startswith("msft-") or "windows" in (title or "").lower():
        return "patch"
    return "manual"


# A cloud asset id carries the console's own id on the end:
#   00000000-...-0000000000a1-default-asset-81001  ->  console asset 81001
# In practice every cloud asset id embeds one, and every sampled id resolved to
# the console asset with the matching host name.
_CLOUD_ID_TAIL = re.compile(r"-default-asset-(\d+)$")

# Rapid7's cloud API returns a couple of host names with the escape sequence
# still in the text -- literally "MacBook Pro tilh\u00F8rende Robin", backslash
# and all -- while the console holds the real character. Searching the raw string
# matches nothing, so decode \uXXXX before comparing. Only that exact form is
# touched; a name with genuine non-ASCII characters passes through unchanged.
_UNI_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _decode_name(name):
    return _UNI_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), str(name or ""))


def _find_asset_id(s, api, host_name=None, ip=None, asset_id=None):
    """Locate the console asset id.

    Ordered by how much each key can be trusted, because the cheap keys are the
    unreliable ones:

      1. The console asset id: the asset cache's own (rapid7_id), or the one
         embedded in an old CLOUD asset id. Exact, one GET, and immune to both
         problems below.
      2. Host name (exact, then short, then contains), unicode-decoded.
      3. IP address -- last, because a laptop that roams has a different address
         in the console than in the cloud, so this can match the WRONG asset.
    """
    # The asset cache holds the console's own id; a cloud id (an older page,
    # a saved link) still embeds it.
    raw = str(asset_id or "").strip()
    m = re.fullmatch(r"\d+", raw) or _CLOUD_ID_TAIL.search(raw)
    if m:
        cid = m.group(1) if m.re is _CLOUD_ID_TAIL else m.group(0)
        r = s.get(f"{api}/assets/{cid}", timeout=30)
        if r.status_code == 200:
            return r.json().get("id", int(cid))

    name = _decode_name(host_name)
    short = name.split(".")[0]
    attempts = []
    if name:
        attempts += [("host-name", "is", name)]
        if short and short != name:
            attempts += [("host-name", "is", short)]
        attempts += [("host-name", "contains", short)]
    if ip:
        attempts += [("ip-address", "is", ip)]
    for field, op, val in attempts:
        if not val:
            continue
        r = s.post(f"{api}/assets/search", params={"page": 0, "size": 1},
                   json={"match": "all", "filters": [{"field": field, "operator": op, "value": val}]},
                   timeout=30)
        if r.status_code == 200 and (r.json().get("resources") or []):
            return r.json()["resources"][0].get("id")
    return None


def _solution_text(s, api, vid):
    try:
        r = _g(s, f"{api}/vulnerabilities/{vid}/solutions")
        if r.status_code != 200:
            return ""
        res = r.json().get("resources") or []
        sid = res[0] if res and isinstance(res[0], str) else None
        if not sid:
            return ""
        rs = _g(s, f"{api}/solutions/{sid}")
        if rs.status_code != 200:
            return ""
        sol = rs.json()
        return _strip(sol.get("summary") or sol.get("steps"))[:400]
    except requests.exceptions.RequestException:
        return ""


def fetch_asset_vulnerabilities(host_name=None, ip=None, detail_cap=None, sol_cap=12,
                                safety_cap=5000, workers=10, instance="eu", asset_id=None):
    """Per-asset findings + remediation from the configured Rapid7 console ("eu").
    Returns the same shape the triage modal renders ({vulns, note, kind, total}).

    detail_cap=None means NO cap: the finding list is fully paginated and every
    finding's detail is fetched (parallel, read-only). safety_cap is a hard upper
    bound so one pathological asset can't trigger tens of thousands of calls.

    Install paths ride along free: the finding list already carries each
    result's install location, so every finding gets its paths with no extra
    request. See _result_paths."""
    if not available(instance):
        return {"vulns": [], "note": f"Console (v3) credentials not set for the {instance.upper()} instance."}
    try:
        s, api = _client(instance)
        _meta_load()
        aid = _find_asset_id(s, api, host_name, ip, asset_id)
        if aid is None:
            # The console answered; it simply has no such asset. Measured at ~2%
            # of the estate: agent-only machines the console has never scanned.
            # This is NOT the same as being off-VPN and must not read like it.
            return {"vulns": [], "kind": "absent",
                    "note": "This asset is not on the configured Rapid7 console."}
        limit = min(detail_cap or safety_cap, safety_cap)
        finds, page, total_on_record = [], 0, 0
        while len(finds) < limit:
            r = _g(s, f"{api}/assets/{aid}/vulnerabilities", params={"page": page, "size": 500})
            if r.status_code != 200:
                return {"vulns": [], "note": f"Console findings returned HTTP {r.status_code}."}
            body = r.json()
            finds.extend(body.get("resources") or [])
            pg = body.get("page") or {}
            total_on_record = pg.get("totalResources") or len(finds)
            if page + 1 >= (pg.get("totalPages") or 1):
                break
            page += 1
        finds = finds[:limit]

        def _detail(f):
            """One finding, as the drawer renders it.

            The vulnerability half (title, severity, CVSS, exploitability,
            description) is static and shared with the fleet sweeps, so it comes
            from the same on-disk memo -- a host with 690 findings used to mean
            690 metadata GETs, most of them for vulnerabilities another asset had
            already taught us about. The FINDING half (validation status, how
            long it has been open, where it is installed) is per-asset and comes
            from the list entry we already have.
            """
            vid = f.get("id")
            if not vid:
                return None
            shown, total = _result_paths(f)
            m = _vuln_meta(s, api, vid)
            score = m.get("cvss")
            return {
                "id": vid, "title": m["title"],
                "product": _product(vid, m["title"]),
                "severity": m["severity"],
                "cvss": round(score, 1) if isinstance(score, (int, float)) else None,
                "cves": _cves(vid, m["title"], m.get("cves")),
                "exploited": m["exploited"],
                "malware": m["malware"],
                "validation": _validation(f.get("status")),   # confirmed / version-only / potential
                "age_days": _age_days(f.get("since")),         # how long the exposure has been open
                "description": m.get("description", ""),
                "link": "",
                "fix": "",
                # Install paths come free with the finding list -- see _result_paths.
                "paths": shown, "path_count": total,
                "instances": f.get("instances"),
            }

        # Parallel detail + solution lookups (read-only GETs).
        with ThreadPoolExecutor(max_workers=workers) as ex:
            out = [v for v in ex.map(_detail, finds) if v]
        _meta_save()
        out.sort(key=lambda x: x.get("cvss") or 0, reverse=True)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            fixes = list(ex.map(lambda v: _solution_text(s, api, v["id"]), out[:sol_cap]))
        for v, fx in zip(out[:sol_cap], fixes):              # remediation text for the worst N
            v["fix"] = fx
        with_paths = sum(1 for v in out if v.get("paths"))

        for v in out:                                        # patch-cycle vs manual (uses fix if fetched, else id)
            v["cycle"] = _classify(v["id"], v["fix"], v["title"])
        capped = total_on_record > len(finds)
        return {"vulns": out, "kind": "full", "source": "console-v3", "total": total_on_record,
                "paths_checked": len(out), "paths_found": with_paths,
                "note": "From the configured Rapid7 console (v3) — full finding list with remediation."
                        + (f" Showing the first {len(finds):,} of {total_on_record:,} findings (safety cap)." if capped else "")}
    except requests.exceptions.RequestException as e:
        # Could not talk to the console at all -- almost always the VPN.
        _log.warning("console unreachable for an asset lookup: %s", e)
        return {"vulns": [], "kind": "unreachable",
                "note": f"Console unreachable ({errtext.brief(e)}) — is the VPN up?"}


class SweepIncomplete(requests.exceptions.RequestException):
    """The console stopped answering part-way through a sweep: the VPN
    dropped, or a session expired. A RequestException, so callers that
    already degrade on a console error degrade on this too."""


def _all_assets(s, api, cap=None):
    """Every asset the console knows, as (id, hostName). Paginated; ~0.4s/page."""
    out, page = [], 0
    while True:
        r = _g(s, api + "/assets", params={"page": page, "size": 500})
        if r.status_code != 200:
            # Without this, a 401/403 (expired console creds, revoked cert) reads as
            # "0 assets" and the sweep looks empty -- misdiagnosed as off-VPN. Log the
            # real status so it's distinguishable, and stop rather than loop on it.
            _log.warning("console /assets HTTP %s (page %s) — auth/cert/VPN issue, not 'no assets'", r.status_code, page)
            if out:
                # Past the first page this is a PARTIAL estate, and a sweep of
                # part of it reads as the rest having no findings.
                raise SweepIncomplete(f"console /assets HTTP {r.status_code} on page {page}, "
                                      f"after {len(out)} assets")
            break
        j = r.json()
        for a in j.get("resources", []):
            out.append((a.get("id"), a.get("hostName") or a.get("ip") or str(a.get("id"))))
            if cap and len(out) >= cap:
                return out
        pg = j.get("page", {})
        if page >= (pg.get("totalPages", 1) - 1):
            break
        page += 1
    return out


def _asset_open_findings(s, api, aid, host, keep):
    """One asset's OPEN findings, filtered by ``keep(age_days, since_date)``.

    The three fleet sweeps -- aged, Patch Tuesday and fresh -- differ ONLY in
    that predicate, so they share this instead of keeping three copies that have
    to be fixed three times.

    Everything needed comes back inline on the finding list: `since` gives the
    age with no extra call, and `results[]` gives the install paths, so those are
    free here too. The old per-vuln path lookup existed because this was throwing
    them away.

    Returns [(vid, host, age_days, since, paths, path_count)], or None when the
    asset could not be read: one unreachable asset must not fail a fleet-wide
    sweep, but it is not an asset with no findings either. The sweep counts
    these (unreadable_assets) and the refresh refuses a sweep with too many -
    a VPN drop part-way through once read as half the estate going clean.
    """
    out, page = [], 0
    try:
        while True:
            r = _g(s, api + f"/assets/{aid}/vulnerabilities", params={"page": page, "size": 500})
            if r.status_code != 200:
                return None
            j = r.json()
            for f in j.get("resources", []):
                if str(f.get("status") or "").lower() not in ("vulnerable", "vulnerable-version"):
                    continue
                since = f.get("since")
                if keep(_age_days(since), _since_date(since)):
                    shown, total = _result_paths(f)
                    out.append((f.get("id"), host, _age_days(since), since, shown, total))
            pg = j.get("page", {})
            if page >= (pg.get("totalPages", 1) - 1):
                break
            page += 1
    except (requests.exceptions.RequestException, ValueError):
        return None
    return out


# Best-effort install-path extraction from a finding's `proof`. Software vulns
# usually name the on-disk location; config/OS/protocol vulns (TLS, Spectre, SMB
# signing) carry no path -> "". Allows spaces inside a segment ("Program Files")
# but trims trailing prose ("... is vulnerable", version strings).
_WIN_PATH = re.compile(r'[A-Za-z]:\\(?:[^\\/\r\n<>:"|?*]+\\)*[^\\/\r\n<>:"|?*]*')
_NIX_PATH = re.compile(r'/(?:[\w.\-]+/)+[\w.\-]+\.[A-Za-z0-9]{1,8}')
# The proof puts commentary AFTER the path -- "…\Presentationcore.dll - file does
# exist", "… is vulnerable", "… version 1.8.0". Each of these ends the path.
_PATH_TRIM = re.compile(
    r'\s{2,}.*$'                                                    # a double space ends it
    r'|\s+-\s+.*$'                                                  # " - file does exist …"
    r'|\s+(?:is|was|version|contains|has|found|installed|file)\b.*$',
    re.I)


def _clean_path(raw):
    """Trim the commentary the proof puts after a path. '' if nothing survives."""
    # Cut at the first UNBALANCED ')'. The proof wraps a path in parentheses and
    # then keeps talking, e.g. "(<path to log4j-core.jar>) No mitigation applied."
    # and the path pattern happily swallows the lot. Legitimate parentheses such
    # as "Program Files (x86)" are balanced and survive untouched.
    depth = 0
    for i, ch in enumerate(raw):
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                raw = raw[:i]
                break
            depth -= 1
    p = _PATH_TRIM.sub("", raw).strip().rstrip(".,;")
    return p


def _extract_paths(proof):
    """EVERY distinct filesystem path in one proof string, in the order found.

    Plural on purpose: a single proof can name several installs ("Based on the
    following 3 results: ...") and each one is a separate thing to fix. The same
    file mentioned twice - once to say it exists, once to give its version - is
    one install, so paths are de-duplicated case-insensitively.
    """
    t = _strip(proof)
    if not t:
        return []
    seen, out = set(), []
    for rx in (_WIN_PATH, _NIX_PATH):
        for m in rx.finditer(t):
            p = _clean_path(m.group(0))
            # A bare "C:" with no segment is not a path.
            if not p or (rx is _WIN_PATH and "\\" not in p):
                continue
            if p.lower() not in seen:
                seen.add(p.lower())
                out.append(p)
        if out:                                  # Windows paths win; don't mix
            break
    return out


def _extract_path(proof):
    """The first path in a proof, or ''. Kept for the aged-vuln path lookup,
    which reports one location per host."""
    found = _extract_paths(proof)
    return found[0] if found else ""


# Does this result's `key` look like a filesystem path rather than a registry
# value, a protocol name or a config setting?
#
# An optional drive prefix, then a separator. That covers D:\..., C:/...,
# /usr/lib/... and \\server\share\..., and refuses a relative fragment or a
# bare setting name, which is the distinction that matters here.
#
# The previous pattern was `^(?:[A-Za-z]:\|/|\\)`, which reads as "letter,
# colon, literal PIPE, slash" -- almost certainly `\|` typed for `\\`. It
# matched only paths beginning with a backslash, so every Windows and POSIX
# path fell through to parsing the `proof` prose instead of reading the key the
# docstring on _result_paths calls the console's own record. Measured effect of
# the correction: 373 distinct paths -> see below.
_LOOKS_LIKE_PATH = re.compile(r'^(?:[A-Za-z]:)?[\\/]')


# A finding can legitimately list a great many paths -- "World writable files
# exist" enumerates every one it found, which on a Mac runs to hundreds. Those
# are audit findings, not app installs, and storing them all would bloat every
# sweep cache for no benefit. The list is capped and the TRUE total kept beside
# it, so the board shows a workable list and still says how many there are.
_MAX_PATHS_PER_FINDING = 12


def _result_paths(f, cap=_MAX_PATHS_PER_FINDING):
    """Every install path for ONE finding, from data already in hand.

    The console's per-asset finding list carries `results[]`, and each result's
    ``key`` IS the install location itself, e.g. the log4j jar under
    C:/centre_stage/lib, written with the platform's own separators.
    So this costs nothing: no extra request, no parsing, and it is the console's
    own record rather than a guess about where software usually lives. `proof`
    is the fallback for results whose key is not a path.

    Several results means the same vulnerable software installed in several
    places. All of them are returned, because all of them have to be fixed and
    returning the first would quietly under-report the work. De-duplicated
    case-insensitively; the console sometimes varies the casing.

    Configuration, OS and protocol findings (TLS ciphers, SMB signing, Spectre)
    have no file at all. An empty list is the true answer for those.

    Returns (paths, total) -- the capped list, and how many there really are.
    """
    seen, out = set(), []
    for res in (f.get("results") or []):
        # The key is a raw path, so it never passes through _strip and needs
        # unescaping on its own.
        #
        # NOTE: in practice this branch almost never fires. _LOOKS_LIKE_PATH
        # below is broken -- it matches only UNC paths -- so nearly every path
        # on the board is parsed out of `proof` instead of read from the key the
        # docstring above calls the console's own record. Fixing that regex
        # changes which paths appear across Sweeps and Software, so it is called
        # out rather than changed here.
        key = _unescape(str(res.get("key") or "").strip())
        found = [key] if _LOOKS_LIKE_PATH.match(key) else _extract_paths(res.get("proof"))
        for path in found:
            if path and path.lower() not in seen:
                seen.add(path.lower())
                out.append(path)
    return out[:cap], len(out)


def fetch_finding_paths(vid, hosts, instance="eu", cap=40, workers=10):
    """On-demand install paths for ONE aged vuln across its (capped) affected hosts,
    parsed from the console finding `proof`. READ-ONLY, VPN-gated, best-effort.
    Returns {paths:{host:path}, checked, found, note}. 'Where possible' is literal:
    config/OS/protocol vulns yield no path."""
    if not available(instance):
        return {"paths": {}, "note": f"Console (v3) creds not set for {instance.upper()} — connect to the VPN."}
    if not vid or not hosts:
        return {"paths": {}, "checked": 0, "found": 0, "note": "Nothing to look up."}
    try:
        s, api = _client(instance)
        norm = lambda h: str(h or "").split(".")[0].strip().lower()
        hmap = {}
        for aid, hn in _all_assets(s, api):          # host -> asset id (sweep dropped aid)
            hmap.setdefault(norm(hn), aid)
        want = [h for h in hosts if h][:cap]

        def one(host):
            aid = hmap.get(norm(host))
            if not aid:
                return (host, "")
            try:
                r = _g(s, f"{api}/assets/{aid}/vulnerabilities/{vid}")     # detail carries results[].proof
                if r.status_code != 200:
                    return (host, "")
                for res in (r.json().get("results") or []):
                    p = _extract_path(res.get("proof"))
                    if p:
                        return (host, p)
            except requests.exceptions.RequestException:
                return (host, "")
            return (host, "")

        with ThreadPoolExecutor(max_workers=workers) as ex:
            pairs = list(ex.map(one, want))
        paths = {h: p for h, p in pairs if p}
        return {"paths": paths, "checked": len(want), "found": len(paths),
                "note": f"Install paths from console finding proof (best-effort) — {len(paths)} of {len(want)} devices."}
    except requests.exceptions.RequestException as e:
        _log.warning("console error looking up install paths: %s", e)
        return {"paths": {}, "note": f"Console error ({errtext.brief(e)})."}


# Vulnerability metadata is STATIC: a CVE's title, severity, CVSS and publish
# date do not change between sweeps, yet every sweep was re-fetching all ~6,000 of
# them -- one GET each, and the largest single cost in a ~100s sweep.
#
# So it is remembered on disk, keyed by vulnerability id, and shared by all three
# sweeps. Only `exploits` / `malwareKits` can move (Rapid7 adds exploit modules
# over time), which is why entries carry the date they were recorded and are
# re-fetched after _META_TTL_DAYS rather than being trusted forever.
_META_KEY = "console_vuln_meta"
_META_TTL_DAYS = 30
_meta_memo = {}          # vid -> (recorded_date_iso, meta); process-local mirror
_meta_dirty = set()      # vids fetched this run, to write back at the end


def _meta_load():
    """Pull the persisted metadata map into memory once per process."""
    if _meta_memo:
        return
    try:
        import cache as _cache
        _, stored = _cache.load(_META_KEY)
        if isinstance(stored, dict):
            _meta_memo.update(stored)
    except Exception:
        pass                              # a missing or unreadable memo is not fatal


def _meta_save():
    """Persist what THIS run learned, merged into what is already on disk.

    Merged, not overwritten. Several things write this memo -- a sweep, a CLI
    refresh, the web process serving asset drawers -- and they do not start with
    the same picture. Writing our own map wholesale would throw away every entry
    another process had learned, which is exactly how a 6,000-entry memo becomes
    a 746-entry one and the next sweep pays for it all over again.

    Best-effort: losing the memo costs time on the next sweep, never correctness.
    """
    if not _meta_dirty:
        return
    try:
        import cache as _cache
        _, stored = _cache.load(_META_KEY)
        merged = stored if isinstance(stored, dict) else {}
        learned = {k: _meta_memo[k] for k in _meta_dirty if k in _meta_memo}
        merged.update(learned)
        _cache.save(_META_KEY, merged)
        _meta_memo.update(merged)          # pick up whatever the others learned
        _log.info("vulnerability metadata memo: +%d new entries (%d held)",
                  len(learned), len(merged))
        _meta_dirty.clear()
    except Exception:
        pass


def _meta_fresh(entry):
    rec = (entry or [None])[0]
    if not rec:
        return False
    try:
        age = (datetime.now(timezone.utc).date() - date.fromisoformat(rec)).days
        return age < _META_TTL_DAYS
    except Exception:
        return False


def _vuln_meta(s, api, vid):
    """title + severity + cvss + published + exploitability for ONE vuln id (fetched
    once per unique vuln). Shared by the aged / Patch Tuesday / fresh sweeps — keep
    backward compatible (existing keys unchanged) when extending.

    `exploited` / `malware` come free: this endpoint already returns them and we were
    throwing them away, so the three sweeps could only be sorted by severity, CVSS,
    age and device count — never by whether a working exploit exists. That is the
    axis an analyst actually triages on, and it costs no extra API call.
    Both are counts in the v3 API; we keep them as booleans to match the per-asset
    finding path (see _extract), which has always exposed them this way."""
    hit = _meta_memo.get(vid)
    # An entry from before `cves` was kept is refetched once, not trusted for
    # its remaining TTL: until it is, a bundled check stays invisible to the
    # CVE search. One-off cost on the first sweep after the change.
    if hit and _meta_fresh(hit) and "cves" in (hit[1] or {}):
        return hit[1]
    try:
        d = _g(s, api + f"/vulnerabilities/{vid}").json()
        cvss = ((d.get("cvss") or {}).get("v3") or {}).get("score") or ((d.get("cvss") or {}).get("v2") or {}).get("score")
        meta = {"title": d.get("title") or vid, "severity": d.get("severity") or "", "cvss": cvss,
                "published": d.get("published") or "",
                "exploited": bool(d.get("exploits")), "malware": bool(d.get("malwareKits")),
                "description": _strip(d.get("description"))[:400],
                # Every CVE the check covers. The title names one at most, and
                # often none -- see _cves.
                "cves": sorted({str(c).upper() for c in (d.get("cves") or []) if c})}
        _meta_memo[vid] = [datetime.now(timezone.utc).date().isoformat(), meta]
        _meta_dirty.add(vid)
        return meta
    except Exception:
        # A failed lookup is NOT memoised: remembering a placeholder title would
        # make one transient error permanent across every future sweep.
        return {"title": vid, "severity": "", "cvss": None, "published": "",
                "exploited": False, "malware": False, "description": "", "cves": []}


# How many affected devices a sweep STORES per vulnerability. `device_count`
# always reports the true total; this only bounds the list kept beside it.
#
# It was 200, on the grounds that nothing read more than a sample. Then the
# board started deciding hosts from Rapid7's reports, and a list cut at 200
# names left 7,073 finding counts as "at least" - CVE-2026-100202: 555 hosts,
# 195 named, 53 on the board. Measured: storing every row grows the
# sweep caches 1.0-1.5x, not the 4x once estimated, and the largest check
# names 499 hosts. 1,000 keeps them all, and still bounds the lists when the
# console re-dates the whole estate and briefly multiplies them several-fold.
# app/core/scanner_reports.SWEEP_HOST_CAP says the same number to the board.
_DEVICE_CAP = 1000

# Install locations kept per vulnerability, deduplicated across every host it was
# found on. The true distinct total is kept beside them as `path_count`.
_VULN_PATH_SAMPLE = 8

_SEV_RANK = {"critical": 3, "severe": 2, "moderate": 1}


def _triage_key(vid, devices):
    """How a sweep decides WHICH findings survive its cap. Sort descending.

    Ranks on the axis an analyst triages on -- a working exploit first, then
    severity, then how much of the estate carries it.

    It used to rank on device count alone, and that was measurably wrong. On one
    sweep the cut landed at exactly 14 hosts, so of 16,797 Patch Tuesday
    findings the 10,797 on 13 hosts or fewer were dropped -- among them 4,118
    criticals and 72 of the 92 findings with working exploit code in the wild.
    The Fresh lens was worse: 87 of 114 exploited findings discarded. Things like
    CVE-2025-55315 (CVSS 9.9, ASP.NET) were invisible purely for being on one
    machine, which inverts what the Fresh lens is for -- a new vulnerability
    starts on few hosts almost by definition.

    Severity is read from the on-disk memo rather than fetched, so this costs no
    console calls: ranking happens before enrichment, and the memo already holds
    ~17k entries from previous sweeps.
    """
    hit = _meta_memo.get(vid)
    meta = hit[1] if (hit and _meta_fresh(hit)) else None
    if meta is None:
        # Not memoised, so we do not yet know how bad it is. Rank it as critical:
        # a cap must not drop a vulnerability BECAUSE it is new to us, which is
        # precisely the case where dropping it costs the most.
        return (0, 3, len(devices))
    return (1 if (meta.get("exploited") or meta.get("malware")) else 0,
            _SEV_RANK.get((meta.get("severity") or "").strip().lower(), 3),
            len(devices))


def _shaped(devices):
    """Trim a vulnerability's device list for storage, and summarise its paths.

    Returns the three keys an enriched vulnerability record needs:
      devices    -- capped, each carrying ONE install path (the shape the
                    per-host lookup returns) rather than a repeated list
      paths      -- up to _VULN_PATH_SAMPLE distinct locations across the fleet
      path_count -- how many distinct locations there really are

    Deduplicating at the vulnerability level is what makes this cheap. One
    library bundled into 400 hosts is 400 copies of the same string when stored
    per device, and one string when stored here.
    """
    seen, sample = set(), []
    for d in devices:
        for path in (d.get("paths") or []):
            key = path.lower()
            if key not in seen:
                seen.add(key)
                if len(sample) < _VULN_PATH_SAMPLE:
                    sample.append(path)

    kept = []
    for d in devices[:_DEVICE_CAP]:
        row = {"host": d["host"], "age_days": d["age_days"], "since": d["since"]}
        first = (d.get("paths") or [None])[0]
        if first:
            row["path"] = first
        kept.append(row)
    return {"devices": kept, "paths": sample, "path_count": len(seen)}


def _patch_tuesday(year, month):
    """The second Tuesday of (year, month) — Microsoft's monthly patch release day."""
    first = date(year, month, 1)
    days_until_tuesday = (1 - first.weekday()) % 7   # weekday(): Monday=0 ... Tuesday=1
    first_tuesday = 1 + days_until_tuesday
    second_tuesday = first_tuesday + 7
    return date(year, month, second_tuesday)


def _pt_cycles(n=6):
    """The last n Patch Tuesday dates (date objects, newest first), reckoned from
    today (UTC). If this month's Patch Tuesday hasn't happened yet, the newest
    cycle is last month's; otherwise it's this month's."""
    today = datetime.now(timezone.utc).date()
    year, month = today.year, today.month
    if _patch_tuesday(year, month) > today:
        month -= 1
        if month == 0:
            year, month = year - 1, 12
    out = []
    for _ in range(n):
        out.append(_patch_tuesday(year, month))
        month -= 1
        if month == 0:
            year, month = year - 1, 12
    return out


def fetch_aged_findings(instance="eu", min_age_days=90, workers=12, asset_cap=None, meta_cap=1500):
    """Fleet-wide sweep of the on-prem console for OLD open findings — the engine
    behind the aged-vulnerability cleanup page. READ-ONLY.

    Sweeps every asset's finding list (age is inline via `since`, so no per-vuln
    detail call is needed for the core data), keeps only findings older than
    `min_age_days`, groups them BY VULNERABILITY across the fleet, and enriches the
    resulting (smaller) set of unique aged vulns with title/severity/CVSS.

    Returns {vulns:[{vid, cve, product, title, severity, cvss, oldest_age_days,
    device_count, devices:[{host, age_days, since}]}], scanned_assets, note}.
    Cache it; never call on a page nav — this is a refresh-time sweep (VPN-gated).
    """
    s, api = _client(instance)
    _meta_load()                      # reuse metadata learned by earlier sweeps
    assets = _all_assets(s, api, cap=asset_cap)
    t0 = time.time()

    groups = {}   # vid -> {devices: [...], oldest: int}
    def work(item):
        aid, host = item
        return _asset_open_findings(
            s, api, aid, host,
            lambda age, sd: age is not None and age >= min_age_days)

    unreadable = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for rows in ex.map(work, assets):
            if rows is None:
                unreadable += 1
                continue
            for vid, host, age, since, paths, npaths in rows:
                g = groups.setdefault(vid, {"devices": [], "oldest": 0})
                g["devices"].append({"host": host, "age_days": age, "since": since,
                                     "paths": paths, "path_count": npaths})
                if age > g["oldest"]:
                    g["oldest"] = age

    # Enrich the aged vuln set with title/severity, ranked for triage then capped.
    #
    # It used to rank on age alone, and that spent the cap badly. Measured on one
    # sweep: 9,461 aged vulns on record, 6,000 kept, so the cut landed at
    # 142 days -- everything between 90 and 142 days old was invisible, which is
    # exactly where "just went stale" lives. Worse, 39% of what it kept affected
    # a single host, and the 400 findings nearest the cut were 229 criticals on
    # one host each: long-tail browser CVEs from one unpatched laptop, held ahead
    # of anything newer no matter how many machines it was on.
    #
    # Age still decides membership -- the >= min_age_days filter above is the
    # lens -- so this only picks what survives a cap. The cap is now set above
    # the real total, so in practice nothing is dropped here at all; the ranking
    # matters only if the aged set ever outgrows it. The page sorts for itself,
    # so nothing downstream depends on this order.
    ordered = sorted(groups.items(),
                     key=lambda kv: _triage_key(kv[0], kv[1]["devices"]),
                     reverse=True)[:meta_cap]
    def enrich(kv):
        vid, g = kv
        m = _vuln_meta(s, api, vid)
        return {"vid": vid, "cve": _cves(vid, m["title"], m.get("cves")), "product": _product(vid, m["title"]),
                "title": m["title"], "severity": m["severity"], "cvss": m["cvss"],
                "exploited": m["exploited"], "malware": m["malware"],
                "oldest_age_days": g["oldest"], "device_count": len(g["devices"]),
                **_shaped(sorted(g["devices"], key=lambda d: -(d["age_days"] or 0)))}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        vulns = list(ex.map(enrich, ordered))
    _meta_save()

    return {"vulns": vulns, "scanned_assets": len(assets), "aged_vuln_count": len(groups),
            "unreadable_assets": unreadable,
            "elapsed_s": round(time.time() - t0, 1), "instance": instance,
            "note": f"Aged findings (≥{min_age_days}d) from the {instance.upper()} on-prem console."}


def fetch_recent_findings(instance="eu", months=6, workers=12, asset_cap=None, meta_cap=6000):
    """Fleet-wide sweep of the on-prem console for RECENT open findings — the engine
    behind the Patch Tuesday tracking page. READ-ONLY, manual/VPN-gated sweep, same
    posture as fetch_aged_findings — never call on a page nav.

    Sweeps every asset's finding list, keeps only findings whose `since` falls on or
    after the oldest of the last `months` Patch Tuesday dates (the sweep's "window
    floor"), groups them BY VULNERABILITY across the fleet, and enriches the
    resulting (smaller) set of unique vulns with title/severity/cvss/published.

    Returns {vulns:[{vid, cve, product, title, severity, cvss, published, first_seen,
    device_count, devices:[{host, age_days, since}]}], scanned_assets,
    recent_vuln_count, window_start, pt_dates, elapsed_s, instance, note}.
    Cache it; never call on a page nav — this is a refresh-time sweep (VPN-gated).
    """
    pt_dates = _pt_cycles(months)
    floor_date = pt_dates[-1]                          # oldest of the cycle window

    s, api = _client(instance)
    _meta_load()                      # reuse metadata learned by earlier sweeps
    assets = _all_assets(s, api, cap=asset_cap)
    t0 = time.time()

    groups = {}   # vid -> {devices: [...]}
    def work(item):
        aid, host = item
        return _asset_open_findings(
            s, api, aid, host,
            lambda age, sd: sd is not None and sd >= floor_date)

    unreadable = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for rows in ex.map(work, assets):
            if rows is None:
                unreadable += 1
                continue
            for vid, host, age, since, paths, npaths in rows:
                g = groups.setdefault(vid, {"devices": []})
                g["devices"].append({"host": host, "age_days": age, "since": since,
                                     "paths": paths, "path_count": npaths})

    # Enrich the recent vuln set with title/severity/published, ranked for triage
    # then capped. Busiest-first was the old rule and it put the cut at exactly
    # 14 hosts -- see _triage_key for what that discarded.
    ordered = sorted(groups.items(),
                     key=lambda kv: _triage_key(kv[0], kv[1]["devices"]),
                     reverse=True)[:meta_cap]
    def enrich(kv):
        vid, g = kv
        m = _vuln_meta(s, api, vid)
        sinces = [d["since"] for d in g["devices"] if d["since"]]
        return {"vid": vid, "cve": _cves(vid, m["title"], m.get("cves")), "product": _product(vid, m["title"]),
                "title": m["title"], "severity": m["severity"], "cvss": m["cvss"],
                "exploited": m["exploited"], "malware": m["malware"],
                "published": m["published"], "first_seen": min(sinces) if sinces else "",
                "device_count": len(g["devices"]),
                **_shaped(sorted(g["devices"], key=lambda d: -(d["age_days"] or 0)))}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        vulns = list(ex.map(enrich, ordered))
    _meta_save()
    vulns.sort(key=lambda v: v["device_count"], reverse=True)

    return {"vulns": vulns, "scanned_assets": len(assets), "recent_vuln_count": len(groups),
            "unreadable_assets": unreadable,
            "window_start": floor_date.isoformat(), "pt_dates": [d.isoformat() for d in pt_dates],
            "elapsed_s": round(time.time() - t0, 1), "instance": instance,
            "note": f"Recent findings since {floor_date.isoformat()} (last {months} Patch Tuesday "
                    f"cycles) from the {instance.upper()} on-prem console."}


# ---------------------------------------------------------------------------
# Remediation rollups — the "Solutions" lens (READ-ONLY)
# ---------------------------------------------------------------------------
# A vuln maps to one or more APPLICABLE solutions, but the one you actually apply
# is the top of the supersedence chain (the "rollup" — e.g. jre-upgrade-latest).
# /vulnerabilities/{vid}/solutions EXPANDS (every package/version line); /superseding
# collapses each applicable solution to its rollup in one idempotent hop and returns
# the full rollup object inline. So: applicable -> superseding -> rollup, dedup'd
# globally. One fix then clears many vulns across many devices — the whole point.

def _applicable_solutions(s, api, vid):
    """The solution ids that apply to one vuln (pre-rollup). Degrades to []."""
    try:
        r = _g(s, api + f"/vulnerabilities/{vid}/solutions")
        return vid, (r.json().get("resources") or []) if r.status_code == 200 else (vid, [])
    except requests.exceptions.RequestException:
        return vid, []


def _rollup_meta(obj, sid):
    """Flatten a solution object to the fields the Solutions lens needs."""
    return {
        "id": obj.get("id", sid),
        "summary": _strip((obj.get("summary") or {}).get("text") or (obj.get("summary") or {}).get("html")),
        "type": obj.get("type") or "",
        "estimate": obj.get("estimate") or "",          # ISO-8601 effort, e.g. PT30M
        "fix": next((l.get("href") for l in obj.get("links", []) if l.get("rel") == "Fix"), ""),
        "steps": _strip((obj.get("steps") or {}).get("html")),
    }


def _rollup_of(s, api, sid):
    """Resolve ONE applicable solution to its top rollup (id + metadata). superseding
    is idempotent (a rollup returns itself); when it's empty this solution IS the top,
    so we fetch its own detail. READ-ONLY."""
    try:
        r = _g(s, api + f"/solutions/{sid}/superseding")
        res = (r.json().get("resources") or []) if r.status_code == 200 else []
        if res and isinstance(res[0], dict):
            return sid, _rollup_meta(res[0], sid)
        d = _g(s, api + f"/solutions/{sid}")            # already the top — get its meta
        return sid, _rollup_meta(d.json() if d.status_code == 200 else {}, sid)
    except requests.exceptions.RequestException:
        return sid, _rollup_meta({}, sid)


def resolve_rollups(vids, instance="eu", workers=16):
    """Resolve a set of vulnerability ids to their rollup remediation(s) via
    supersedence — the engine behind the Solutions lens. READ-ONLY, manual/VPN-gated
    (same posture as the sweeps). Two dedup'd parallel passes: vid->applicable, then
    unique-applicable->rollup. Returns {vid_rollups:{vid:[rollup_id,...]},
    rollups:{rollup_id:{id,summary,type,estimate,fix,steps}}, resolved_vids,
    unique_solutions, unique_rollups, elapsed_s, instance}."""
    s, api = _client(instance)
    vids = list(dict.fromkeys(v for v in vids if v))
    t0 = time.time()

    applicable = {}                                     # vid -> [applicable solution ids]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for vid, sids in ex.map(lambda v: _applicable_solutions(s, api, v), vids):
            applicable[vid] = sids
    uniq_sids = sorted({sid for sids in applicable.values() for sid in sids})

    sid_to_rollup, rollups = {}, {}                     # applicable id -> rollup id ; rollup id -> meta
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for sid, meta in ex.map(lambda x: _rollup_of(s, api, x), uniq_sids):
            sid_to_rollup[sid] = meta["id"]
            rollups[meta["id"]] = meta

    vid_rollups = {}                                    # vid -> unique rollup ids
    for vid, sids in applicable.items():
        rids = list(dict.fromkeys(sid_to_rollup.get(sid, sid) for sid in sids))
        if rids:
            vid_rollups[vid] = rids

    return {"vid_rollups": vid_rollups, "rollups": rollups,
            "resolved_vids": len(vid_rollups), "unique_solutions": len(uniq_sids),
            "unique_rollups": len(rollups), "elapsed_s": round(time.time() - t0, 1),
            "instance": instance}


def fetch_fresh_findings(instance="eu", max_age_days=365, workers=12, asset_cap=None, meta_cap=6000):
    """Fleet-wide sweep of the on-prem console for FRESH open findings — the mirror
    image of fetch_aged_findings, and the engine behind the Fresh-vulnerabilities
    page. READ-ONLY, manual/VPN-gated sweep, same posture as fetch_aged_findings —
    never call on a page nav.

    Sweeps every asset's finding list (age is inline via `since`, so no per-vuln
    detail call is needed for the core data), keeps only findings FIRST DETECTED
    within the last `max_age_days` (i.e. `since` age <= max_age_days), groups them
    BY VULNERABILITY across the fleet, and enriches the resulting (smaller) set of
    unique fresh vulns with title/severity/CVSS.

    Returns {vulns:[{vid, cve, product, title, severity, cvss, oldest_age_days,
    device_count, devices:[{host, age_days, since}]}], scanned_assets,
    fresh_vuln_count, max_age_days, elapsed_s, instance, note}.
    Cache it; never call on a page nav — this is a refresh-time sweep (VPN-gated).
    """
    s, api = _client(instance)
    _meta_load()                      # reuse metadata learned by earlier sweeps
    assets = _all_assets(s, api, cap=asset_cap)
    t0 = time.time()

    groups = {}   # vid -> {devices: [...], oldest: int}
    def work(item):
        aid, host = item
        return _asset_open_findings(
            s, api, aid, host,
            lambda age, sd: age is not None and age <= max_age_days)

    unreadable = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for rows in ex.map(work, assets):
            if rows is None:
                unreadable += 1
                continue
            for vid, host, age, since, paths, npaths in rows:
                g = groups.setdefault(vid, {"devices": [], "oldest": 0})
                g["devices"].append({"host": host, "age_days": age, "since": since,
                                     "paths": paths, "path_count": npaths})
                if age > g["oldest"]:
                    g["oldest"] = age

    # Enrich the fresh vuln set with title/severity/cvss, ranked for triage then
    # capped. Busiest-first hurt most here: a vulnerability that is new is on few
    # hosts almost by definition, so ranking on host count discarded 87 of the
    # 114 findings with working exploit code. See _triage_key.
    ordered = sorted(groups.items(),
                     key=lambda kv: _triage_key(kv[0], kv[1]["devices"]),
                     reverse=True)[:meta_cap]
    def enrich(kv):
        vid, g = kv
        m = _vuln_meta(s, api, vid)
        return {"vid": vid, "cve": _cves(vid, m["title"], m.get("cves")), "product": _product(vid, m["title"]),
                "title": m["title"], "severity": m["severity"], "cvss": m["cvss"],
                "exploited": m["exploited"], "malware": m["malware"],
                "oldest_age_days": g["oldest"], "device_count": len(g["devices"]),
                **_shaped(sorted(g["devices"], key=lambda d: -(d["age_days"] or 0)))}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        vulns = list(ex.map(enrich, ordered))
    _meta_save()
    vulns.sort(key=lambda v: v["device_count"], reverse=True)

    return {"vulns": vulns, "scanned_assets": len(assets), "fresh_vuln_count": len(groups),
            "unreadable_assets": unreadable,
            "max_age_days": max_age_days, "elapsed_s": round(time.time() - t0, 1), "instance": instance,
            "note": f"Fresh findings (≤{max_age_days}d) from the {instance.upper()} on-prem console."}


if __name__ == "__main__":
    # Usage:  python rapid7_console.py "SOME-HOSTNAME"
    host = sys.argv[1] if len(sys.argv) > 1 else None
    inst = sys.argv[2] if len(sys.argv) > 2 else "eu"
    res = fetch_asset_vulnerabilities(host_name=host, instance=inst)
    print(res.get("note"))
    for v in res.get("vulns", [])[:8]:
        print(f"  [{v['severity']:8}] CVSS {v['cvss']}  {v['title'][:60]}")
        if v["fix"]:
            print(f"      fix: {v['fix'][:120]}")
