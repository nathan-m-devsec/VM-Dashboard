"""
One-off setup: store a VulnCheck API token in Windows Credential Manager (via
keyring), for the VulnCheck KEV feed.

VulnCheck KEV lists exploited-in-the-wild CVEs from a wider evidence base than
CISA's catalogue, and usually earlier. The free Community account is enough:
sign up at https://vulncheck.com, then create a token under
Settings -> API Tokens.

Stored under service "vulncheck":
  api_key  - typed hidden, never echoed and never written to a file

Read SERVER-SIDE ONLY by app/collectors/vulncheck.py (through secrets_store).
Nothing is sent to VulnCheck except the token itself, as the Authorization
header on its own API. The feed starts on the next morning refresh.

Run:  python set_vulncheck_key.py
"""

import sys
import getpass

try:
    import keyring
except ImportError:
    sys.exit("keyring isn't installed. Run:  python -m pip install keyring")

import secrets_store  # noqa: E402  (vm/ is the script's own folder)

SERVICE = "vulncheck"

print(__doc__.strip())
print()
key = getpass.getpass("VulnCheck API token (hidden): ").strip()
if not key:
    sys.exit("Nothing entered - no change made.")
if len(key) < 20 or any(c.isspace() for c in key):
    print("Warning: that doesn't look like a VulnCheck token (a long string, no spaces).")
    if input("Store it anyway? [y/N] ").strip().lower() != "y":
        sys.exit("Aborted - no change made.")

keyring.set_password(secrets_store.keyring_service(SERVICE), "api_key", key)
print(f"\nStored under service '{secrets_store.keyring_service(SERVICE)}', key 'api_key'.")
print("Verify with:  python -c \"import keyring; print(bool(keyring.get_password('exposure-dashboard/vulncheck', 'api_key')))\"")
