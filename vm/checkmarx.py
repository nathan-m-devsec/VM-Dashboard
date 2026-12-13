"""Checkmarx One: the dependency inventory of what WE build.

WHAT THIS IS FOR. Every other source on this board answers "what is installed on
our machines". This one answers "what is compiled into our product" -- and the
question it was built for is narrower still:

    a package is named in the news; do we run it, where, and does it matter?

That is an INVENTORY lookup, not a detection feed. The news says a package is
malicious; this says whether it is in our dependency tree. The two halves are
deliberately separate, because we cannot do the first half at all -- see below.

WE CANNOT TELL YOU A PACKAGE IS MALICIOUS. Checkmarx's malicious-package
detection is a paid add-on and is NOT licensed on this tenant. The API exposes
`isMalicious` and `aggregated*SuspectedMalwares` and they are false/zero on every
package -- which is indistinguishable from a clean estate and must never
be rendered as one. Nothing here reads those fields, and the page says the
limitation out loud rather than showing a reassuring zero.

GRAPHQL, QUERIES ONLY. The SCA inventory is a single GraphQL endpoint; there are
no REST resources for it. In GraphQL a `query` reads and a `mutation` writes, so
read-only is enforceable rather than merely intended, and _send() refuses
anything that is not a query before the request leaves this process. Introspection
is disabled server-side, so the queries below were taken from the console's own
network traffic.

SCOPE. The OAuth client is assigned to the UK application, so this sees that
application's packages and projects only -- not the tenant-wide total the
console shows, and not the projects that have never been SCA-scanned. Both
facts are reported rather than smoothed over.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request

import secrets_store

SERVICE = "checkmarx_one"
KEYS = ("base_url", "iam_url", "tenant", "client_id", "client_secret")

# Anything that is not a read. Word-bounded so a field named e.g.
# "mutationCount" cannot trip it, and so a comment cannot smuggle one past.
_NOT_A_QUERY = re.compile(r"\b(mutation|subscription)\b", re.IGNORECASE)

# One page of the inventory. 1000 is what the endpoint accepts comfortably;
# tens of thousands of rows is a few dozen round trips, well under a minute.
PAGE = 1000

# Fields taken from the console's own query. Deliberately NOT requested:
# isMalicious and the aggregated*SuspectedMalwares counters -- the licence does
# not cover malware detection, so they are always false/zero and carrying them
# would invite a reader to treat "false" as "checked and clean".
_PACKAGE_FIELDS = """
  packageName packageVersion packageRepository projectName projectId
  relation usage isDevDependency isTest outdated newestVersion releaseDate
  isFixAvailable suggestedFixVersion scanDate applicationIds
  aggregatedCriticalVulnerabilities aggregatedHighVulnerabilities
"""

_PACKAGES_QUERY = """
query ($where: ReportingPackageModelFilterInput, $take: Int!, $cursor: String,
       $usePit: Boolean, $order: [ReportingPackageModelSortInput!]) {
  packagesInventory (where: $where, take: $take, cursor: $cursor,
                     usePit: $usePit, order: $order) {
    items { %s }
    total nextCursor
  }
}
""" % _PACKAGE_FIELDS


def available() -> bool:
    """Are credentials configured? Same shape as the other vendors."""
    return secrets_store.available(SERVICE, KEYS)


def _cfg(key: str) -> str:
    value = secrets_store.get(SERVICE, key)
    if not value:
        raise RuntimeError(
            f"Checkmarx '{key}' is not configured. Run vm/set_checkmarx_key.py.")
    return value.rstrip("/") if key.endswith("_url") else value


def _token() -> str:
    """Client-credentials token. An OAuth client, never an API key: an API key
    inherits every permission of whoever generated it and cannot be scoped."""
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": _cfg("client_id"),
        "client_secret": _cfg("client_secret"),
    }).encode()
    url = f"{_cfg('iam_url')}/auth/realms/{_cfg('tenant')}/protocol/openid-connect/token"
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)["access_token"]
    except urllib.error.HTTPError as exc:
        # These three are distinguishable and each has a different fix, so say
        # which rather than reporting "auth failed".
        hint = {404: "the tenant/realm is wrong",
                401: "the client id or secret is wrong, or the client is not "
                     "enabled for the client_credentials grant",
                400: "the client is not configured for client_credentials"}.get(exc.code, "")
        raise RuntimeError(f"Checkmarx token request failed "
                           f"({exc.code} {exc.reason}){': ' + hint if hint else ''}") from exc


def _send(token: str, query: str, variables: dict) -> dict:
    if _NOT_A_QUERY.search(query):
        raise RuntimeError("refusing to send a non-query GraphQL operation")
    payload = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        f"{_cfg('base_url')}/api/sca/graphql/graphql", data=payload, method="POST",
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json",
                 "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        out = json.load(resp)
    if out.get("errors"):
        raise RuntimeError(f"Checkmarx GraphQL error: {json.dumps(out['errors'])[:300]}")
    return out.get("data") or {}


def fetch_packages() -> dict:
    """The whole package inventory this client can see, cursor-paginated.

    Returns {packages, total, projects, scanned_projects, fetched_s, scope_note}.
    """
    token = _token()
    started = time.time()
    packages: list[dict] = []
    cursor, total = None, None

    while True:
        data = _send(token, _PACKAGES_QUERY, {
            "where": None, "take": PAGE, "cursor": cursor,
            "usePit": False, "order": None})
        inv = data.get("packagesInventory") or {}
        total = inv.get("total")
        items = inv.get("items") or []
        packages.extend(items)
        cursor = inv.get("nextCursor")
        if not cursor or not items:
            break

    # Per-project scan recency. This is the number that decides whether an
    # answer can be trusted: more than half of these projects were last scanned
    # months ago, so "we do not run it" may simply mean "we did not look
    # recently". Carried per project so the page can mark every row.
    last_scan: dict[str, str] = {}
    for p in packages:
        name, scanned = p.get("projectName"), p.get("scanDate")
        if name and scanned and scanned > last_scan.get(name, ""):
            last_scan[name] = scanned

    return {
        "packages": packages,
        "total": total if total is not None else len(packages),
        "project_last_scan": last_scan,
        "projects": len(last_scan),
        "elapsed_s": round(time.time() - started, 1),
        # Stated in the payload so the page cannot forget to say it.
        "malware_detection_licensed": False,
        "scope_note": ("Packages from the Checkmarx applications this client can "
                       "see. Projects never SCA-scanned do not appear at all."),
    }


if __name__ == "__main__":  # python checkmarx.py
    if not available():
        raise SystemExit("No Checkmarx credentials. Run set_checkmarx_key.py first.")
    result = fetch_packages()
    print(f"{result['total']:,} packages across {result['projects']} project(s) "
          f"in {result['elapsed_s']}s")
