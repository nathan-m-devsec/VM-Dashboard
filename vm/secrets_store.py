"""
Secret resolution — one entry point, three backends
===================================================

`get(service, key)` returns a stored secret, trying in order:

  1. A Docker/file secret at  $SECRETS_DIR/<service>__<key>   (default
     /run/secrets/<service>__<key>). Docker mounts each secret as a
     root-readable file, so it never lands in the image or `docker inspect`.
  2. An environment variable  SECRET__<SERVICE>__<KEY>  (upper case, double
     underscores). This is how the server deployment supplies them: the real
     values live in a deploy-only env file (e.g. /opt/<app>/.env.deploy),
     readable by the service user only, and docker-compose passes them in.
     The full list is in .env.example.
  3. The OS keyring (Windows Credential Manager / macOS Keychain), for local
     development on an analyst's machine. Keyring entries are stored under
     `exposure-dashboard/<service>` (see keyring_service), so this app never
     reads another tool's entries that happen to share a service name.

So the same reader code runs everywhere: on a laptop it reads the keyring; on
the server it reads the environment. Nothing else changes.

Naming, file / environment variable / keyring service:
  ninja__client_id                      SECRET__NINJA__CLIENT_ID   exposure-dashboard/ninja
  rapid7_console_uk_automation__username  SECRET__RAPID7_CONSOLE_UK_AUTOMATION__USERNAME
  freshservice__api_key                 SECRET__FRESHSERVICE__API_KEY
"""

import os
import re

# /run/secrets is Docker's, and only there is it root's. On Windows the same
# path is C:\run\secrets, a folder any local user may create and fill, and
# this source is read first -- so it is used there only when SECRETS_DIR names
# it.
_SECRETS_DIR = os.environ.get("SECRETS_DIR") or ("/run/secrets" if os.name != "nt" else None)


def _from_file(service, key):
    if not _SECRETS_DIR:
        return None
    path = os.path.join(_SECRETS_DIR, f"{service}__{key}")
    try:
        with open(path, "r", encoding="utf-8") as f:
            val = f.read().strip()
        return val or None
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError, OSError):
        return None


def env_name(service, key):
    """The environment variable a secret is read from: SECRET__<SERVICE>__<KEY>."""
    def part(s):
        return re.sub(r"[^A-Za-z0-9]", "_", str(s)).upper()
    return f"SECRET__{part(service)}__{part(key)}"


def _from_env(service, key):
    val = (os.environ.get(env_name(service, key)) or "").strip()
    return val or None


# Every keyring entry this app reads or writes is namespaced, so it can never
# pick up (or overwrite) an entry another tool stored under a bare service name.
KEYRING_PREFIX = "exposure-dashboard/"


def keyring_service(service):
    """The keyring service name for `service`: 'ninja' -> 'exposure-dashboard/ninja'.

    Only the keyring is namespaced; the secret-file name and the
    SECRET__<SERVICE>__<KEY> variable keep the bare service."""
    return KEYRING_PREFIX + service


def _from_keyring(service, key):
    try:
        import keyring
        return keyring.get_password(keyring_service(service), key)
    except Exception:
        # keyring not installed (e.g. slim container) or no backend available.
        return None


def get(service, key):
    """Return the secret for (service, key), or None if no backend has it."""
    if os.environ.get("EW_HOME_DEMO") == "1":
        return None
    return _from_file(service, key) or _from_env(service, key) or _from_keyring(service, key)


def available(service, keys):
    """True only if every key in `keys` resolves for `service` (used by readers to
    decide whether a source is configured before attempting a pull)."""
    return all(get(service, k) for k in keys)
