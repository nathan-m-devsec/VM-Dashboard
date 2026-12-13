"""
CrowdStrike Falcon reader (READ-ONLY) - which machines have a sensor.

For the Coverage page: every host with a Falcon sensor in the EU tenant, when
it last checked in, its sensor version, and whether it is in reduced
functionality mode. Joined by short host name with Rapid7, NinjaOne and
ManageEngine, it shows the machines nothing is protecting and the ones Rapid7
has never seen.

Discover (Assets) adds the machines CrowdStrike knows of that
have NO sensor: see fetch_discover for what is kept and what is only counted.

The API client has READ scopes only (Hosts, Host groups, Assets, Falcon
Intelligence actors and reports, sensor update policies, Zero Trust). It must
never be given Real Time Response, containment or any write scope: those would
put a remote shell on every endpoint behind this key. This module only ever
asks for a token, reads host, asset and intel records, and revokes the token.

Nothing here sends a host's IP, user or any detection data anywhere; the
record kept is the fields in HOST_FIELDS. That includes who last logged in
(last_login_user / last_login_timestamp), shown on Coverage and in its export; it stays in the local cache and
the browser, and no AI tool reads this cache.

Creds: secrets_store "crowdstrike_eu" / client_id and client_secret (Windows
Credential Manager on a laptop; SECRET__CROWDSTRIKE_EU__CLIENT_ID and
SECRET__CROWDSTRIKE_EU__CLIENT_SECRET files on the server). Run:
    python crowdstrike.py
"""

import sys

try:
    import requests
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

import secrets_store

SERVICE = "crowdstrike_eu"
BASE = "https://api.eu-1.crowdstrike.com"
CACHE_KEY = "crowdstrike_hosts"
PAGE = 5000          # ids per scroll page (the API's maximum)
BATCH = 100          # host records per details call
TIMEOUT = 60
HOST_FIELDS = ("hostname", "platform_name", "product_type_desc", "os_version", "agent_version",
               "last_seen", "first_seen", "status", "reduced_functionality_mode", "machine_domain",
               "last_login_user", "last_login_timestamp")


class CrowdStrikeError(RuntimeError):
    pass


def available():
    return bool(secrets_store.get(SERVICE, "client_id") and secrets_store.get(SERVICE, "client_secret"))


def _token(session):
    cid, sec = secrets_store.get(SERVICE, "client_id"), secrets_store.get(SERVICE, "client_secret")
    if not (cid and sec):
        raise CrowdStrikeError("CrowdStrike credentials are not set up (crowdstrike_eu client_id "
                               "and client_secret).")
    r = session.post(f"{BASE}/oauth2/token", data={"client_id": cid, "client_secret": sec},
                     timeout=TIMEOUT)
    if r.status_code != 201:
        # The status only: the body can echo what was sent.
        raise CrowdStrikeError(f"CrowdStrike refused the sign-in (HTTP {r.status_code}).")
    return r.json()["access_token"], (cid, sec)


def _revoke(session, token, creds):
    try:
        session.post(f"{BASE}/oauth2/revoke", data={"token": token}, auth=creds, timeout=TIMEOUT)
    except requests.RequestException:
        pass        # the token expires on its own in 30 minutes


def _check(r, what):
    if r.status_code == 403:
        raise CrowdStrikeError(f"CrowdStrike refused {what} (HTTP 403): the API client needs "
                               "the Hosts read scope.")
    if r.status_code >= 400:
        raise CrowdStrikeError(f"CrowdStrike answered HTTP {r.status_code} to {what}.")
    return r.json()


def fetch_hosts():
    """Every host with a sensor: [{HOST_FIELDS..., groups}]. Read-only."""
    with requests.Session() as s:
        token, creds = _token(s)
        h = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            ids, offset = [], None
            while True:
                params = {"limit": PAGE, **({"offset": offset} if offset else {})}
                j = _check(s.get(f"{BASE}/devices/queries/devices-scroll/v1", headers=h,
                                 params=params, timeout=TIMEOUT), "the host list")
                got = j.get("resources") or []
                ids += got
                offset = ((j.get("meta") or {}).get("pagination") or {}).get("offset")
                if not got or not offset:
                    break
            hosts = []
            for i in range(0, len(ids), BATCH):
                # A POST, but a read: the details endpoint takes the ids in the body.
                j = _check(s.post(f"{BASE}/devices/entities/devices/v2",
                                  headers={**h, "Content-Type": "application/json"},
                                  json={"ids": ids[i:i + BATCH]}, timeout=TIMEOUT), "host details")
                for d in j.get("resources") or []:
                    row = {k: d.get(k) for k in HOST_FIELDS}
                    row["groups"] = len(d.get("groups") or [])
                    hosts.append(row)
        finally:
            _revoke(s, token, creds)
    if ids and not hosts:
        raise CrowdStrikeError("CrowdStrike listed hosts but returned none of their details.")
    return hosts


# Discover (Assets): machines CrowdStrike knows of WITHOUT a sensor.
#
# Most Discover records are "unsupported" (phones, TVs, printers: nothing can
# run a sensor), and many of the "unmanaged" ones are seen only by laptops,
# almost all on home Wi-Fi (routers, consoles). Neither is a
# coverage gap, and the second can carry home device names, so both are
# COUNTED, never stored. What is kept is the unmanaged machines with real
# evidence of being the organisation's and live: seen on the network by one of our servers
# or domain controllers.
#
# An Active Directory computer object with no other sign of life is counted,
# not kept: in practice such objects (e.g. directory.example.com Windows Servers)
# turned out not to be live. AD is no longer the stronger evidence.
DISCOVER_KEY = "crowdstrike_discover"
DISCOVER_FIELDS = ("hostname", "platform_name", "os_version", "product_type_desc",
                   "system_manufacturer", "machine_domain", "ou", "confidence",
                   "first_seen_timestamp", "last_seen_timestamp")
_CORP_DISCOVERERS = {"Server", "Domain Controller"}


def seen_by(d):
    """'server', 'ad' or 'workstation': the strongest evidence a record has.
    Only 'server' is kept; 'ad' alone is a directory entry, not a live machine."""
    if set(d.get("discoverer_product_type_descs") or []) & _CORP_DISCOVERERS:
        return "server"
    if "Active Directory" in (d.get("data_providers") or []):
        return "ad"
    return "workstation"


def fetch_discover():
    """{"unmanaged": [...], "workstation_only": n, "ad_only": n, "unnamed": n,
    "unsupported": n}.
    Read-only: the Assets read scope. No IPs, MACs, serials or users are kept."""
    with requests.Session() as s:
        token, creds = _token(s)
        h = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            rows, after = [], None
            while True:
                params = {"limit": 100, "filter": "entity_type:'unmanaged'",
                          **({"after": after} if after else {})}
                j = _check(s.get(f"{BASE}/discover/combined/hosts/v1", headers=h, params=params,
                                 timeout=TIMEOUT), "the Discover asset list")
                got = j.get("resources") or []
                rows += got
                after = ((j.get("meta") or {}).get("pagination") or {}).get("after")
                if not got or not after:
                    break
            j = _check(s.get(f"{BASE}/discover/queries/hosts/v1", headers=h,
                             params={"limit": 1, "filter": "entity_type:'unsupported'"},
                             timeout=TIMEOUT), "the Discover asset count")
            unsupported = ((j.get("meta") or {}).get("pagination") or {}).get("total") or 0
        finally:
            _revoke(s, token, creds)
    kept, workstation_only, ad_only, unnamed = [], 0, 0, 0
    for d in rows:
        how = seen_by(d)
        if how == "workstation":
            workstation_only += 1
        elif how == "ad":
            ad_only += 1
        elif not d.get("hostname"):
            unnamed += 1
        else:
            kept.append({**{k: d.get(k) for k in DISCOVER_FIELDS}, "seen_by": how})
    return {"unmanaged": kept, "workstation_only": workstation_only, "ad_only": ad_only,
            "unnamed": unnamed, "unsupported": unsupported}


# Falcon Intelligence: titles and links only.
#
# CrowdStrike's reports and actor profiles are its licensed content. The rule:
# keep TITLES and LINKS, never the text -- no descriptions, no
# report bodies -- so nothing of CrowdStrike's beyond a title can reach a page,
# an export or the AI. The links go to the Falcon console, which needs a sign-in.
# CVE intel ("which CVEs are being exploited, by whom") is a separate scope this
# licence does not include.
INTEL_KEY = "crowdstrike_intel"
INTEL_DAYS = 90
# Countries this dashboard covers, as Falcon names them.
HOME_COUNTRIES = {"United Kingdom", "Ireland"}
# The sectors closest to the organisation's own. Shown first.
NEAR_INDUSTRIES = {"Education", "Healthcare"}


def _values(items):
    return [str(x.get("value")) for x in (items or []) if isinstance(x, dict) and x.get("value")]


def _iso(epoch):
    import datetime
    try:
        return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _paged(session, path, headers, params, what, cap=2000):
    rows, offset = [], 0
    while True:
        j = _check(session.get(f"{BASE}{path}", headers=headers,
                               params={**params, "limit": 500, "offset": offset},
                               timeout=TIMEOUT), what)
        got = j.get("resources") or []
        rows += got
        total = ((j.get("meta") or {}).get("pagination") or {}).get("total") or 0
        offset += len(got)
        if not got or offset >= total or offset >= cap:
            return rows


def fetch_intel(days=INTEL_DAYS):
    """{"reports": [...], "actors": [...]}: titles, links, dates and tags only.
    Actors are kept only when they target the UK or Ireland."""
    import re
    with requests.Session() as s:
        token, creds = _token(s)
        h = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            raw_reports = _paged(s, "/intel/combined/reports/v1", h,
                                 {"filter": f"created_date:>'now-{int(days)}d'",
                                  "sort": "created_date|desc", "fields": "__full__"},
                                 "the intel reports")
            raw_actors = _paged(s, "/intel/combined/actors/v1", h, {"fields": "__full__"},
                                "the intel actors")
        finally:
            _revoke(s, token, creds)
    reports = []
    for r in raw_reports:
        tags = _values(r.get("tags"))
        cves = sorted({m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,}", " ".join([r.get("name") or ""] + tags), re.I)})
        reports.append({"id": str(r.get("id")), "name": r.get("name") or "", "url": r.get("url"),
                        "created": _iso(r.get("created_date")),
                        "type": (r.get("type") or {}).get("name"),
                        "actors": [a.get("name") for a in r.get("actors") or [] if a.get("name")],
                        "countries": _values(r.get("target_countries")),
                        "industries": _values(r.get("target_industries")),
                        "tags": tags, "cves": cves})
    actors = []
    for a in raw_actors:
        countries = set(_values(a.get("target_countries")))
        home = sorted(countries & HOME_COUNTRIES)
        if not home:
            continue
        industries = _values(a.get("target_industries"))
        actors.append({"name": a.get("name") or "", "url": a.get("url"),
                       "last_activity": _iso(a.get("last_activity_date")),
                       "active": bool(a.get("active")),
                       "kind": a.get("animal_classifier"),
                       "motivations": _values(a.get("motivations")),
                       "origins": _values(a.get("origins")),
                       "home": home, "industries": industries,
                       "near": sorted(set(industries) & NEAR_INDUSTRIES)})
    return {"reports": reports, "actors": actors, "days": int(days)}


if __name__ == "__main__":
    try:
        import truststore
        truststore.inject_into_ssl()        # an intercepting proxy may re-sign TLS
    except ImportError:
        pass
    from collections import Counter
    rows = fetch_hosts()
    print(f"Pulled {len(rows)} hosts.")
    print("Platforms:", dict(Counter(r["platform_name"] for r in rows)))
    print("Types:", dict(Counter(r["product_type_desc"] for r in rows)))
    found = fetch_discover()
    print("Discover: kept", len(found["unmanaged"]), dict(Counter(r["seen_by"] for r in found["unmanaged"])),
          "| workstation-only", found["workstation_only"], "| unnamed", found["unnamed"],
          "| unsupported", found["unsupported"])
    intel = fetch_intel()
    print("Intel: reports", len(intel["reports"]), "| UK/IE actors", len(intel["actors"]),
          "| near us", sum(1 for a in intel["actors"] if a["near"]))
