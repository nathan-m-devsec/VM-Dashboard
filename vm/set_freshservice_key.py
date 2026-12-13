"""
One-off setup: store the Freshservice API credentials in Windows Credential
Manager (via keyring), so the dashboard can read Workplace IT's asset inventory
(name + Asset State: In Use / Retired).

Freshservice uses Basic auth with the API KEY as the username (any password).
Use a read-only / low-privilege API key. Stored under service "freshservice":
  domain   - e.g. acme.freshservice.com  (the full instance host)
  api_key  - typed hidden, never shown or written to a file

Run:  python set_freshservice_key.py
"""

import sys
import getpass

try:
    import keyring
except ImportError:
    sys.exit("keyring isn't installed. Run:  python -m pip install keyring")

import secrets_store  # noqa: E402  (vm/ is the script's own folder)

SERVICE = "freshservice"

existing = keyring.get_password(secrets_store.keyring_service(SERVICE), "domain")
if existing:
    ans = input(f"Freshservice creds already stored (domain '{existing}'). Replace? [y/N] ").strip().lower()
    if ans != "y":
        sys.exit("Left the existing credentials in place. Nothing changed.")

domain = input("Freshservice domain (e.g. acme.freshservice.com): ").strip().lower()
domain = domain.replace("https://", "").replace("http://", "").rstrip("/")
if not domain.endswith("freshservice.com") and "." not in domain:
    domain += ".freshservice.com"            # allow just the subdomain
if "freshservice" not in domain:
    print(f"Note: '{domain}' doesn't look like a Freshservice host — continuing anyway.")

key = getpass.getpass("Paste the Freshservice API key (hidden), then Enter: ").strip()
if not key:
    sys.exit("No key entered - nothing saved.")

keyring.set_password(secrets_store.keyring_service(SERVICE), "domain", domain)
keyring.set_password(secrets_store.keyring_service(SERVICE), "api_key", key)

if keyring.get_password(secrets_store.keyring_service(SERVICE), "api_key") == key:
    print(f"\nSaved under service '{secrets_store.keyring_service(SERVICE)}' (domain {domain}).")
    print("Done. Refresh Freshservice from the Collection page to test it.")
else:
    print("Saved, but read-back didn't match - check Credential Manager.")
