"""
ManageEngine Endpoint Central (Cloud) - OAuth connection test  [READ-ONLY]
==========================================================================

Endpoint Central authenticates through Zoho OAuth. You generate a refresh token
once (see me_setup.py), then this proves the ongoing chain works:
    refresh_token  ->  short-lived access_token  ->  ready for API calls.

Other scripts import get_access_token() and the DC config from here.

SET YOUR DATA CENTRE: change DC below to match the domain you see when logged
into Endpoint Central (.eu -> "eu", .com -> "com", etc.).

Run:  python me_test.py
"""

import sys

try:
    import requests
    import keyring
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

SERVICE = "manageengine"          # keychain service name for the three secrets
DC = "uk"                         # <-- set to your data centre: com | eu | uk | in | com.au | jp | ca | sa

# Zoho Accounts URL per data centre (used to mint tokens)
ACCOUNTS = {
    "com": "https://accounts.zoho.com",
    "eu": "https://accounts.zoho.eu",
    "uk": "https://accounts.zoho.uk",
    "in": "https://accounts.zoho.in",
    "com.au": "https://accounts.zoho.com.au",
    "jp": "https://accounts.zoho.jp",
    "ca": "https://accounts.zohocloud.ca",
    "sa": "https://accounts.zoho.sa",
}
ACCOUNTS_URL = ACCOUNTS.get(DC)
if not ACCOUNTS_URL:
    sys.exit(f"Unknown DC '{DC}'. Use one of: {', '.join(ACCOUNTS)}")


def get_access_token():
    """Mint a fresh ~1h access token from the stored refresh token.
    Returns (access_token, api_domain)."""
    cid = keyring.get_password(SERVICE, "client_id")
    csec = keyring.get_password(SERVICE, "client_secret")
    rt = keyring.get_password(SERVICE, "refresh_token")
    missing = [k for k, v in [("client_id", cid), ("client_secret", csec), ("refresh_token", rt)] if not v]
    if missing:
        raise RuntimeError("Missing in keychain: " + ", ".join(missing) +
                 ". Store client_id/client_secret, then run me_setup.py to create the refresh_token.")
    # The corporate proxy re-signs external HTTPS with a CA Python doesn't trust,
    # which breaks Zoho's cert verification. Go DIRECT (trust_env=False) — the real
    # Zoho cert verifies fine against the standard bundle, so TLS stays enforced.
    s = requests.Session()
    s.trust_env = False
    r = s.post(f"{ACCOUNTS_URL}/oauth/v2/token", params={
        "refresh_token": rt, "client_id": cid, "client_secret": csec,
        "grant_type": "refresh_token",
    }, timeout=30)
    data = r.json()
    if "access_token" not in data:
        raise RuntimeError(f"Token refresh failed ({ACCOUNTS_URL}): {data}. "
                 "Common causes: wrong DC, expired/revoked refresh token, or mismatched client_id/secret.")
    return data["access_token"], data.get("api_domain")


if __name__ == "__main__":
    print(f"Using data centre '{DC}'  ({ACCOUNTS_URL})")
    try:
        token, api_domain = get_access_token()
    except RuntimeError as e:
        sys.exit(str(e))
    print("Success - minted an access token (valid ~1 hour).")
    print(f"  Zoho api_domain hint: {api_domain}")
    print("OAuth chain works. Next step: a read-only probe to map the patch/inventory endpoints.")
