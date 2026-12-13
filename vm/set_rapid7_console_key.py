"""
One-off setup: store a Rapid7 InsightVM **on-prem Console (v3)** credential set in
Windows Credential Manager (via keyring). UK-only scope, so there is one console:
  UK console -> keyring service 'rapid7_console_uk'  (asset instance "eu")

Unlike the cloud v4 API (X-Api-Key), the on-prem Console API uses HTTP Basic auth
with a Security Console **username + password**. Use a READ-ONLY / view-only role.

Each service stores: base_url (e.g. https://<console-host>:3780), username, password.
The default URL offered is EW_RAPID7_CONSOLE_URL from the environment, if set.

Run:  python set_rapid7_console_key.py
"""

import sys
import getpass

try:
    import keyring
except ImportError:
    sys.exit("keyring isn't installed. Run:  python -m pip install keyring")

import secrets_store  # noqa: E402  (vm/ is the script's own folder)

CONSOLES = {
    # No address hard-coded: the console's URL is configuration (EW_RAPID7_CONSOLE_URL).
    "uk": {"service": "rapid7_console_uk", "region": "UK / EU (asset instance 'eu')",
           "default_base": (__import__("os").environ.get("EW_RAPID7_CONSOLE_URL") or "https://")},
}

which = (sys.argv[1] if len(sys.argv) > 1 else "uk").strip().lower()
if which not in CONSOLES:
    sys.exit("This dashboard is UK-only; the only console is 'uk'.")
cfg = CONSOLES[which]
SERVICE = cfg["service"]
print(f"\nSetting up the {which.upper()} console — {cfg['region']} — keyring service '{secrets_store.keyring_service(SERVICE)}'.")

existing = keyring.get_password(secrets_store.keyring_service(SERVICE), "username")
if existing:
    ans = input(f"Creds already stored for '{secrets_store.keyring_service(SERVICE)}' (user '{existing}'). Replace? [y/N] ").strip().lower()
    if ans != "y":
        sys.exit("Left the existing credentials in place. Nothing changed.")

prompt = f"Console base URL{f' [{cfg['default_base']}]' if cfg['default_base'] != 'https://' else ''}: "
base = input(prompt).strip() or cfg["default_base"]
base = base.rstrip("/")
if not base.startswith("https://") or base == "https://":
    sys.exit("Base URL should be like  https://<console-ip-or-host>:3780")

user = input("Console username (read-only account): ").strip()
if not user:
    sys.exit("No username entered - nothing saved.")

pw = getpass.getpass("Console password (hidden), then Enter: ")
if not pw:
    sys.exit("No password entered - nothing saved.")

keyring.set_password(secrets_store.keyring_service(SERVICE), "base_url", base)
keyring.set_password(secrets_store.keyring_service(SERVICE), "username", user)
keyring.set_password(secrets_store.keyring_service(SERVICE), "password", pw)

if keyring.get_password(secrets_store.keyring_service(SERVICE), "password") == pw:
    print(f"\nSaved under service '{secrets_store.keyring_service(SERVICE)}' (base {base}, user '{user}').")
    print(f"Now test it:  python rapid7_console.py \"SOME-{which.upper()}-HOSTNAME\" {'us' if which == 'us' else 'eu'}")
else:
    print("Saved, but read-back didn't match - check Credential Manager.")
