"""
One-off setup: store Checkmarx One OAuth client credentials in Windows
Credential Manager (via keyring), under the service 'checkmarx_one'.

USE AN OAUTH CLIENT, NOT AN API KEY. A Checkmarx One API key inherits every
permission of whoever generated it and cannot be scoped; an OAuth client is
assigned only the roles you give it. This dashboard is read-only against every
other vendor and Checkmarx must not be the exception, so the client should hold
view-only roles -- nothing that can create, delete, scan, email or touch IAM.

Note that `ast-viewer` carries manage-reports and send-report-email as part of
the composite and they cannot be split out. That is the one residual capability
here; it is recorded rather than hidden.

Stores four values:
  base_url       the API host, e.g. https://eu.ast.checkmarx.net
  iam_url        the auth host, e.g. https://eu.iam.checkmarx.net
  tenant         your tenant name
  client_id      the OAuth client id
  client_secret  the generated secret

WHERE TO READ THESE OFF. Log in to Checkmarx One and look at the address bar.
The host you are on is the region: a URL containing `eu.` means the EU region,
no region prefix usually means US. The tenant name appears in the login URL and
on the account menu. The client id and secret come from
Admin -> OAuth Clients -> <your client>; the secret is only shown when you
generate it, so copy it before leaving the page.

Run:  python set_checkmarx_key.py
"""

import sys
import getpass

try:
    import keyring
except ImportError:
    sys.exit("keyring isn't installed. Run:  python -m pip install keyring")

import secrets_store  # noqa: E402  (vm/ is the script's own folder)

SERVICE = "checkmarx_one"

# US region, confirmed from the tenant's own console URL
# (https://us.ast.checkmarx.net/cxiam/oauthClients). Worth noting it does NOT
# follow the estate: the dashboard is UK/IE scoped, but the Checkmarx tenant is
# hosted in the US, so assuming EU from the business geography is wrong.
#
# Both hosts are offered rather than one derived from the other, because the IAM
# host is not reliably the API host with a word swapped, and guessing it returns
# a 404 that reads exactly like bad credentials.
DEFAULT_BASE = "https://us.ast.checkmarx.net"
DEFAULT_IAM = "https://us.iam.checkmarx.net"

print(f"\nStoring Checkmarx One OAuth client credentials under '{SERVICE}'.")
print("Use a READ-ONLY OAuth client. See the note at the top of this file.\n")

existing = keyring.get_password(secrets_store.keyring_service(SERVICE), "client_id")
if existing:
    ans = input(f"Credentials already stored (client '{existing}'). Replace? [y/N] ").strip().lower()
    if ans != "y":
        sys.exit("Left the existing credentials in place. Nothing changed.")

base = input(f"API base URL [{DEFAULT_BASE}]: ").strip() or DEFAULT_BASE
base = base.rstrip("/")
if not base.startswith("https://"):
    sys.exit("Base URL should start with https://")

iam = input(f"IAM / auth base URL [{DEFAULT_IAM}]: ").strip() or DEFAULT_IAM
iam = iam.rstrip("/")
if not iam.startswith("https://"):
    sys.exit("IAM URL should start with https://")

tenant = input("Tenant name: ").strip()
if not tenant:
    sys.exit("No tenant entered - nothing saved.")

client_id = input("OAuth client id: ").strip()
if not client_id:
    sys.exit("No client id entered - nothing saved.")

# getpass, so the secret never reaches the terminal scrollback or the shell
# history where it would outlive this prompt.
secret = getpass.getpass("OAuth client secret (hidden), then Enter: ")
if not secret:
    sys.exit("No secret entered - nothing saved.")

# An API key is a JWT and is hundreds of characters; a client secret is a short
# opaque string. Pasting the former is an easy mistake -- both are "the secret
# thing you copy out of Checkmarx" -- and it fails later as a 401 that reads
# like a typo rather than like the wrong kind of credential entirely.
#
# It matters beyond convenience: an API key inherits every permission of the
# user who generated it and cannot be scoped, which is the whole reason this
# integration uses an OAuth client. Accepting one here would quietly undo that.
if secret.startswith("eyJ") and secret.count(".") == 2:
    sys.exit(
        "\nThat looks like an API KEY (a JWT), not an OAuth client secret.\n"
        "An API key carries the full permissions of whoever created it and cannot\n"
        "be scoped, so it must not be used here.\n\n"
        "Get the client secret from Admin -> OAuth Clients -> <client> -> Regenerate.\n"
        "It is a short opaque string, not hundreds of characters. Nothing saved.")
if len(secret) > 200:
    sys.exit(f"\nThat secret is {len(secret)} characters, which is far longer than a client\n"
             "secret should be. Check you copied the right value. Nothing saved.")

keyring.set_password(secrets_store.keyring_service(SERVICE), "base_url", base)
keyring.set_password(secrets_store.keyring_service(SERVICE), "iam_url", iam)
keyring.set_password(secrets_store.keyring_service(SERVICE), "tenant", tenant)
keyring.set_password(secrets_store.keyring_service(SERVICE), "client_id", client_id)
keyring.set_password(secrets_store.keyring_service(SERVICE), "client_secret", secret)

if keyring.get_password(secrets_store.keyring_service(SERVICE), "client_secret") == secret:
    print(f"\nSaved under service '{secrets_store.keyring_service(SERVICE)}'.")
    print(f"  api    {base}")
    print(f"  iam    {iam}")
    print(f"  tenant {tenant}")
    print(f"  client {client_id}")
    print("\nThe secret is in Windows Credential Manager, not in any file.")
else:
    print("Saved, but the read-back did not match - check Credential Manager.")
