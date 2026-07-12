"""
NinjaOne (EU) - connection test
===============================

Proves your NinjaOne API credential works, the same way the Rapid7 /validate
step did: it gets an OAuth token using the client-credentials flow with the
READ-ONLY 'monitoring' scope, then makes one read call.

Before running, create a READ-ONLY API app in NinjaOne (see the chat for steps)
and store the two values once, via hidden prompts (nothing saved to history):
    python -m keyring set ninja client_id
    python -m keyring set ninja client_secret

Run:  python ninja_test.py
"""

import sys

try:
    import keyring
    import requests
except ImportError:
    sys.exit("Missing libraries. Run:  python -m pip install requests keyring")

BASE = "https://eu.ninjarmm.com"          # EU instance only
TOKEN_URL = f"{BASE}/oauth/token"


def get_token():
    """Exchange client id/secret for a bearer token (monitoring scope = read-only)."""
    client_id = keyring.get_password("ninja", "client_id")
    client_secret = keyring.get_password("ninja", "client_secret")
    if not client_id or not client_secret:
        raise RuntimeError("Missing credentials. Store them first: "
                 "python -m keyring set ninja client_id, then "
                 "python -m keyring set ninja client_secret")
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
    except RuntimeError as e:
        sys.exit(str(e))
