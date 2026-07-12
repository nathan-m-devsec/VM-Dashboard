"""
Rapid7 InsightVM on-prem Console (v3) reader - READ-ONLY.

Gives the per-asset detail the cloud v4 API can't: the full vulnerability list
with CVSS and **remediation/solution text**. Used on-demand for the Exposure
triage modal (EU assets); US assets keep the cloud path.

Security choices (deliberate, matches the project's posture):
  - Basic auth with a console user/pass from keyring service 'rapid7_console_eu'
    (use a read-only/view-only console role).
  - trust_env=False so we talk DIRECTLY to the internal console IP and never send
    it through the corporate outbound proxy.
  - The console has a self-signed cert. Rather than disable TLS verification, we
    PIN it: on first use we record the cert's SHA-256 fingerprint
    (cache/rapid7_console_eu.fp) and verify every later connection presents the
    exact same cert (urllib3 assert_fingerprint). MITM would need that exact cert.
    First fetch is trust-on-first-use over the internal network.

Standalone test:  python rapid7_console.py "SOME-HOSTNAME"
"""

import os
import re
import ssl
import sys
import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import keyring
    import requests
    from requests.auth import HTTPBasicAuth
    from requests.adapters import HTTPAdapter
    from urllib3.poolmanager import PoolManager
    import urllib3
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

# One on-prem console per Rapid7 instance. `instance` matches the asset's cloud
# tenant ("eu"/"us") so the modal routes to the console that actually holds it.
CONSOLES = {"eu": "rapid7_console_eu", "us": "rapid7_console_us"}
_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache")
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _service(instance):
    return CONSOLES.get(instance, CONSOLES["eu"])


def _cfg(instance, k):
    return keyring.get_password(_service(instance), k)


def available(instance="eu"):
    return all(_cfg(instance, k) for k in ("base_url", "username", "password"))


class _FingerprintAdapter(HTTPAdapter):
    """Pin the server cert by SHA-256 fingerprint (no CA / hostname needed)."""
    def __init__(self, fingerprint, **kw):
        self._fp = fingerprint
        super().__init__(**kw)

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block,
                                       assert_fingerprint=self._fp, cert_reqs="CERT_NONE")


def _pinned_fingerprint(instance, host, port):
    fp_path = os.path.join(_CACHE, f"{_service(instance)}.fp")
    if os.path.exists(fp_path):
        return open(fp_path).read().strip()
    pem = ssl.get_server_certificate((host, int(port)))      # direct socket, TOFU
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    os.makedirs(_CACHE, exist_ok=True)
    with open(fp_path, "w") as f:
        f.write(fp)
    return fp


def _client(instance="eu"):
    base = _cfg(instance, "base_url")
    u = urlparse(base)
    s = requests.Session()
    s.trust_env = False                                      # bypass corporate proxy (internal IP)
    s.auth = HTTPBasicAuth(_cfg(instance, "username"), _cfg(instance, "password"))
    s.mount("https://", _FingerprintAdapter(_pinned_fingerprint(instance, u.hostname, u.port or 3780)))
    return s, base.rstrip("/") + "/api/3"


def _g(s, url, **kw):
    return s.get(url, timeout=45, verify=False, **kw)        # cert pinned by the adapter


def _strip(t):
    if not t:
        return ""
    if isinstance(t, dict):
        t = t.get("text") or ""
    t = re.sub(r"<[^>]+>", " ", str(t))
    return re.sub(r"\s+", " ", t).strip()


def _cves(vid, title):
    return sorted(set(re.findall(r"CVE-\d{4}-\d{3,7}", f"{vid} {title}", re.I)))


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


# Heuristic: will IT Ops's Windows patch cycle (Ninja) clear this, or is it manual?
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


def _find_asset_id(s, api, host_name=None, ip=None):
    """Locate the console asset id by host name (exact, then short, then contains) or IP."""
    short = (host_name or "").split(".")[0]
    attempts = []
    if host_name:
        attempts += [("host-name", "is", host_name)]
        if short and short != host_name:
            attempts += [("host-name", "is", short)]
        attempts += [("host-name", "contains", short)]
    if ip:
        attempts += [("ip-address", "is", ip)]
    for field, op, val in attempts:
        if not val:
            continue
        r = s.post(f"{api}/assets/search", params={"page": 0, "size": 1},
                   json={"match": "all", "filters": [{"field": field, "operator": op, "value": val}]},
                   timeout=30, verify=False)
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
                                safety_cap=5000, workers=10, instance="eu"):
    """Per-asset findings + remediation from the on-prem console for this instance
    ("eu" = EU console, "us" = US console). Returns the same shape the triage modal
    renders ({vulns, note, kind, total}).

    detail_cap=None means NO cap: the finding list is fully paginated and every
    finding's detail is fetched (parallel, read-only). safety_cap is a hard upper
    bound so one pathological asset can't trigger tens of thousands of calls."""
    if not available(instance):
        return {"vulns": [], "note": f"Console (v3) credentials not set for the {instance.upper()} instance."}
    try:
        s, api = _client(instance)
        aid = _find_asset_id(s, api, host_name, ip)
        if aid is None:
            return {"vulns": [], "kind": "none",
                    "note": "Not found on the EU on-prem console (by host name or IP)."}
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
            vid = f.get("id")
            if not vid:
                return None
            try:
                d = _g(s, f"{api}/vulnerabilities/{vid}")
            except requests.exceptions.RequestException:
                return None
            if d.status_code != 200:
                return None
            v = d.json()
            cvss = v.get("cvss") or {}
            score = ((cvss.get("v3") or {}).get("score")) or ((cvss.get("v2") or {}).get("score"))
            return {
                "id": vid, "title": v.get("title") or vid,
                "product": _product(vid, v.get("title") or ""),
                "severity": v.get("severity") or "",
                "cvss": round(score, 1) if isinstance(score, (int, float)) else None,
                "cves": _cves(vid, v.get("title") or ""),
                "exploited": bool(v.get("exploits")),
                "malware": bool(v.get("malwareKits")),
                "validation": _validation(f.get("status")),   # confirmed / version-only / potential
                "age_days": _age_days(f.get("since")),         # how long the exposure has been open
                "description": _strip(v.get("description"))[:400],
                "link": "",
                "fix": "",
            }

        # Parallel detail + solution lookups (read-only GETs).
        with ThreadPoolExecutor(max_workers=workers) as ex:
            out = [v for v in ex.map(_detail, finds) if v]
        out.sort(key=lambda x: x.get("cvss") or 0, reverse=True)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            fixes = list(ex.map(lambda v: _solution_text(s, api, v["id"]), out[:sol_cap]))
        for v, fx in zip(out[:sol_cap], fixes):              # remediation text for the worst N
            v["fix"] = fx
        for v in out:                                        # patch-cycle vs manual (uses fix if fetched, else id)
            v["cycle"] = _classify(v["id"], v["fix"], v["title"])
        capped = total_on_record > len(finds)
        return {"vulns": out, "kind": "full", "source": "console-v3", "total": total_on_record,
                "note": "From the EU on-prem console (v3) — full finding list with remediation."
                        + (f" Showing the first {len(finds):,} of {total_on_record:,} findings (safety cap)." if capped else "")}
    except requests.exceptions.RequestException as e:
        return {"vulns": [], "note": f"Console error: {e}"}


if __name__ == "__main__":
    # Usage:  python rapid7_console.py "SOME-HOSTNAME" [eu|us]
    host = sys.argv[1] if len(sys.argv) > 1 else None
    inst = sys.argv[2] if len(sys.argv) > 2 else "eu"
    res = fetch_asset_vulnerabilities(host_name=host, instance=inst)
    print(res.get("note"))
    for v in res.get("vulns", [])[:8]:
        print(f"  [{v['severity']:8}] CVSS {v['cvss']}  {v['title'][:60]}")
        if v["fix"]:
            print(f"      fix: {v['fix'][:120]}")
