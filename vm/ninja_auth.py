"""
NinjaOne (EU) sign-in
=====================

`get_token()` gets an OAuth token with the client-credentials flow and the
READ-ONLY 'monitoring' scope; `ninja_patches.py` uses it for every NinjaOne
call. Run directly, it is a connection test.

Credentials come through secrets_store: SECRET__NINJA__CLIENT_ID and
SECRET__NINJA__CLIENT_SECRET in the environment (the server), or the
Credential Manager on a laptop, stored once via hidden prompts:
    python -m keyring set exposure-dashboard/ninja client_id
    python -m keyring set exposure-dashboard/ninja client_secret

Run:  python ninja_auth.py      (one read call, to prove the credential works)
"""

import sys

try:
    import requests
except ImportError:
    sys.exit("Missing libraries. Run:  python -m pip install requests keyring")

import secrets_store

BASE = "https://eu.ninjarmm.com"          # EU instance only
TOKEN_URL = f"{BASE}/oauth/token"


def get_token():
    """Exchange client id/secret for a bearer token (monitoring scope = read-only)."""
    client_id = secrets_store.get("ninja", "client_id")
    client_secret = secrets_store.get("ninja", "client_secret")
    if not client_id or not client_secret:
        sys.exit("Missing credentials. Store them first:\n"
                 "  python -m keyring set exposure-dashboard/ninja client_id\n"
                 "  python -m keyring set exposure-dashboard/ninja client_secret")
    resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id.strip(),
            "client_secret": client_secret.strip(),
            "scope": "monitoring",            # READ-ONLY
        },
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


if __name__ == "__main__":
    try:
        token = get_token()
        print("Got an access token (monitoring scope). Testing a read call...")
        r = requests.get(
            f"{BASE}/v2/devices",
            headers={"Authorization": f"Bearer {token}"},
            params={"pageSize": 1},
            timeout=30,
        )
        r.raise_for_status()
        devices = r.json()
        print(f"Success - read {len(devices)} device record back.")
        print("Token + monitoring scope work. NinjaOne is reachable and authorised.")
    except requests.exceptions.HTTPError as e:
        body = e.response.text[:300] if e.response is not None else ""
        sys.exit(f"NinjaOne returned: {e.response.status_code} {e.response.reason}\n{body}")
    except requests.exceptions.RequestException as e:
        sys.exit(f"Could not reach NinjaOne: {e}")
