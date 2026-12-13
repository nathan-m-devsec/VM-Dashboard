"""
One-off setup: store ManageEngine Patch Manager Plus (Cloud, UK) read-only API
credentials in Windows Credential Manager (via keyring).

ManageEngine Cloud uses Zoho OAuth. In the Zoho API console (api-console.zoho.uk)
create a Self Client, then Generate Code with these READ-only scopes and a
10-minute validity:

  PatchManagerPlusCloud.Common.READ,PatchManagerPlusCloud.PatchMgmt.READ,PatchManagerPlusCloud.SOM.READ,PatchManagerPlusCloud.restapi.READ

This script takes the client id, client secret and that code, swaps the code
for a long-lived refresh token, and stores all three under service
"manageengine". Nothing is printed or written to a file. On the server the same
three go in SECRET__MANAGEENGINE__CLIENT_ID / _CLIENT_SECRET / _REFRESH_TOKEN.

Run:  python set_manageengine_key.py
"""

import getpass
import sys

try:
    import keyring
    import requests
except ImportError:
    sys.exit("Run:  python -m pip install requests keyring")

import secrets_store  # noqa: E402  (vm/ is the script's own folder)

SERVICE = "manageengine"
ACCOUNTS = "https://accounts.zoho.uk"

if keyring.get_password(secrets_store.keyring_service(SERVICE), "refresh_token"):
    if input("ManageEngine credentials are already stored. Replace? [y/N] ").strip().lower() != "y":
        sys.exit("Left the existing credentials in place. Nothing changed.")

cid = getpass.getpass("Client ID (hidden): ").strip()
csec = getpass.getpass("Client secret (hidden): ").strip()
code = getpass.getpass("Grant code from the API console (hidden): ").strip()
if not (cid and csec and code):
    sys.exit("All three are needed - nothing saved.")

s = requests.Session()
s.trust_env = False          # the corporate proxy breaks Zoho's TLS on the laptop
try:
    r = s.post(f"{ACCOUNTS}/oauth/v2/token", timeout=30, params={
        "grant_type": "authorization_code", "client_id": cid, "client_secret": csec, "code": code})
    body = r.json()
except (requests.exceptions.RequestException, ValueError) as e:
    sys.exit(f"Could not reach Zoho: {type(e).__name__}")
if not body.get("refresh_token"):
    sys.exit(f"The code was not accepted ({body.get('error') or r.status_code}). It lasts a few minutes: "
             "generate a new one and run this again promptly.")

keyring.set_password(secrets_store.keyring_service(SERVICE), "client_id", cid)
keyring.set_password(secrets_store.keyring_service(SERVICE), "client_secret", csec)
keyring.set_password(secrets_store.keyring_service(SERVICE), "refresh_token", body["refresh_token"])
print(f"Saved under service '{secrets_store.keyring_service(SERVICE)}'. Scopes granted: {body.get('scope') or 'not stated'}")
print("Run the ManageEngine step from the Collection page to test it.")
