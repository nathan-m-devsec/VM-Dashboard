"""
Freshservice reader (READ-ONLY) - Workplace IT asset inventory.

Pulls each asset's hostname + Asset State (In Use / Retired / ...) so the dashboard
can flag stale/decommissioned Workplace IT devices. The bulk assets list with
`include=type_fields` returns Asset State in-line, so ~2500 devices = ~25 paged
calls (well within the 120 req/min limit). Basic auth = API key as username.

Creds from keyring (set_freshservice_key.py). Run:  python freshservice.py
"""

import sys
import time

try:
    import requests
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

import secrets_store

SERVICE = "freshservice"


def _cfg(k):
    return secrets_store.get(SERVICE, k)


def available():
    return bool(_cfg("domain") and _cfg("api_key"))


def _state_key(tf):
    # The Asset State field is 'asset_state_<id>' - id is instance-specific, so match by prefix.
    return next((k for k in tf if k.startswith("asset_state")), None)


def fetch_assets(max_pages=60, max_retries_per_page=5):
    """Return [{hostname, asset_state, end_of_life}] for every asset. Read-only."""
    domain, key = _cfg("domain"), _cfg("api_key")
    if not (domain and key):
        raise RuntimeError("No Freshservice creds. Run:  python set_freshservice_key.py")
    base, auth = f"https://{domain}/api/v2", (key, "X")
    out, page, retries = [], 1, 0
    while page <= max_pages:
        r = requests.get(f"{base}/assets", auth=auth, timeout=30,
                         params={"per_page": 100, "page": page, "include": "type_fields"})
        if r.status_code == 429:                              # rate limited - wait and retry, but BOUNDED
            retries += 1
            if retries > max_retries_per_page:               # don't loop on one page forever (can wedge a worker)
                raise RuntimeError(f"Freshservice kept rate-limiting page {page}; gave up after {max_retries_per_page} retries.")
            time.sleep(min(int(r.headers.get("Retry-After", "5")) + 1, 60))   # cap a hostile/huge Retry-After
            continue
        retries = 0                                           # real response - reset this page's retry budget
        r.raise_for_status()
        assets = r.json().get("assets") or []
        if not assets:
            break
        for a in assets:
            tf = a.get("type_fields") or {}
            sk = _state_key(tf)
            out.append({
                "hostname": a.get("name"),
                "asset_state": (tf.get(sk) if sk else None),
                "end_of_life": bool(a.get("end_of_life")),
            })
        if len(assets) < 100:
            break
        page += 1
    return out


if __name__ == "__main__":
    try:
        rows = fetch_assets()
    except requests.exceptions.RequestException as e:
        sys.exit(f"Could not reach Freshservice: {e}")
    from collections import Counter
    print(f"Pulled {len(rows)} assets.")
    print("Asset State breakdown:", dict(Counter(r["asset_state"] for r in rows)))
    for r in rows[:5]:
        print(f"  {r['hostname']:20} {r['asset_state']}")
