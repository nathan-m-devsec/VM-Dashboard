"""Who may take the whole database away, or replace it.

One attack path gets through everything else: a phished Cloudflare
Access sign-in on the server could download the full history in one click
(every host, address and finding -- an attacker's target list), and on a
freshly started server, while the import is still open, replace the database.
Every signed-in person could, because the dashboard has no roles.

So the history export and import (app/routes/transfer.py) and the VM half's
backup download (/vmapi/api/backup, app/vm_mount.py) answer only the people
named in settings.transfer_admins, matched on the verified email Cloudflare
Access signed in. Anyone else gets 403.

On a laptop (EW_ACCESS_IDENTITY off) there is nobody verified to match, and
everyone who can reach 127.0.0.1 already holds the database file, so nothing
changes there.
"""
from __future__ import annotations

from app.config import settings
from app.core.identity import current_user_key

REFUSED = "Exporting or importing the dashboard's history is for the dashboard admin only."


def admins() -> frozenset[str]:
    return frozenset(a.strip().lower() for a in (settings.transfer_admins or "").split(",")
                     if a.strip())


def is_admin() -> bool:
    """True when this request may export, import or back up the database."""
    if not settings.access_identity:
        return True
    return (current_user_key() or "").strip().lower() in admins()
