"""
Where the dashboard keeps its live data -- one answer for both halves.

Kept out of the project folder. A project folder may sit in a cloud-synced
directory, which would re-upload a database of hundreds of MB (and its WAL)
after every refresh and put live estate data -- hostnames, IPs, findings, the
console's certificate pins -- on cloud sync. It lives under the account's
AppData\\Local instead, which is not synced and only that account can read.
Set in .env:

    EW_DATA_DIR      the database's folder: locks, small caches, DB backups
    EW_VM_CACHE_DIR  the VM half's JSON caches (sweeps, Rapid7, NinjaOne, ...)
                     and the console certificate pins
    (EW_DB_PATH      the database file itself -- read by app/config.py)

Resolved from the environment first (app/config.py exports both at start-up,
so the two halves of one process agree -- they share a lock file, and a lock
two sides resolve differently coordinates nothing), then from the project's
.env (a VM script run on its own), then the old in-project defaults. A
relative value is taken from the project root.
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULTS = {"EW_DATA_DIR": "data", "EW_VM_CACHE_DIR": os.path.join("vm", "cache")}


def _from_dotenv(key):
    try:
        with open(os.path.join(ROOT, ".env"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    except OSError:
        pass
    return None


def _resolve(key):
    value = os.environ.get(key) or _from_dotenv(key) or _DEFAULTS[key]
    return os.path.normpath(value if os.path.isabs(value) else os.path.join(ROOT, value))


def data_dir():
    return _resolve("EW_DATA_DIR")


def vm_cache_dir():
    return _resolve("EW_VM_CACHE_DIR")
