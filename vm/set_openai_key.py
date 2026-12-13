"""
One-off setup: store the OpenAI API key in Windows Credential Manager (via
keyring). Reserved for the planned AI brief ("summarise today" / "what should
Workplace IT prioritise"); nothing calls OpenAI until that is built.

Stored under service "openai":
  api_key  - typed hidden, never echoed and never written to a file

The key is read SERVER-SIDE ONLY (via secrets_store) and is never sent to the
browser. In the container it comes from the Docker secret
/run/secrets/openai__api_key instead, so this script is laptop-only.

Whatever uses it must not send hostnames, IPs or owners: hosts go out as
placeholders (HOST-1 ...) and the real names are put back locally.

Optional environment overrides (no code change needed):
  EW_OPENAI_MODEL / EW_OPENAI_ASK_MODEL - default gpt-6.2-sol (app/config.py)
  OPENAI_BASE_URL  - default https://api.openai.com/v1  (point at Azure OpenAI or
                     a gateway if the endpoint moves)

Run:  python set_openai_key.py
"""

import sys
import getpass

try:
    import keyring
except ImportError:
    sys.exit("keyring isn't installed. Run:  python -m pip install keyring")

import secrets_store  # noqa: E402  (vm/ is the script's own folder)

SERVICE = "openai"

print(__doc__.strip())
print()
key = getpass.getpass("OpenAI API key (hidden): ").strip()
if not key:
    sys.exit("Nothing entered - no change made.")
if not key.startswith("sk-"):
    print("Warning: that doesn't look like an OpenAI key (they normally start 'sk-').")
    if input("Store it anyway? [y/N] ").strip().lower() != "y":
        sys.exit("Aborted - no change made.")

keyring.set_password(secrets_store.keyring_service(SERVICE), "api_key", key)
print(f"\nStored under service '{secrets_store.keyring_service(SERVICE)}', key 'api_key'.")
print("Verify with:  python -c \"import keyring; print(bool(keyring.get_password('exposure-dashboard/openai', 'api_key')))\"")
