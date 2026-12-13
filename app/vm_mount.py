"""Mount the VM Dashboard (Flask/WSGI) inside the Exposure Wall app (FastAPI/ASGI).

The two dashboards were built separately and stay separate codebases: this module
is the only seam between them. It does three things and nothing else —

  1. Puts ``vm/`` on sys.path, because that app's modules import each other flat
     (``import cache``, ``from rapid7_assets import ...``) and rewriting ~20 files
     to relative imports would be a large diff with no user-visible benefit.
  2. Imports its Flask app. The file is ``vm/server.py``, NOT ``vm/app.py``: this
     project already has a top-level ``app`` package, and two importable things
     called ``app`` on one sys.path is a bug waiting to be debugged at 2am.
  3. Wraps it as an ASGI app so FastAPI can mount it.

Importing this module is what loads the VM dashboard's dependencies (Flask,
requests, keyring). If they are missing, ``build()`` raises and the caller decides
whether that is fatal — see app/main.py, which serves Exposure Wall without the
VM half rather than refusing to start at all.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

VM_DIR = Path(__file__).resolve().parent.parent / "vm"

# Where the Flask app is mounted. It serves JSON and the bundled PDF libraries --
# it is the DATA layer. The pages people actually look at are Jinja templates in
# this app (app/templates/vm/), styled like the rest of the dashboard, and they
# call this prefix from the browser. One constant must agree with it: API_BASE
# in app/static/vm.js.
MOUNT_PATH = "/vmapi"


async def _refuse(send) -> None:
    from app.core import admins
    body = json.dumps({"detail": admins.REFUSED}).encode()
    await send({"type": "http.response.start", "status": 403,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


def build():
    """Return the VM dashboard as an ASGI app, ready to mount.

    Raises whatever the import raises (ImportError for a missing dependency,
    anything else the module does at import time) rather than swallowing it —
    a VM dashboard that is silently absent is worse than a startup error that
    names the reason.
    """
    vm = str(VM_DIR)
    if vm not in sys.path:
        # Appended, not inserted: this must not shadow real packages for the rest
        # of the process. The names in vm/ are specific enough (server, cache,
        # rapid7_assets) that appending is enough to find them.
        sys.path.append(vm)

    from server import app as flask_app  # noqa: E402  (needs the sys.path above)

    # Starlette's own WSGIMiddleware is deprecated in favour of a2wsgi; prefer
    # a2wsgi when it is installed and fall back so a deployment that has not
    # added the dependency yet still runs.
    try:
        from a2wsgi import WSGIMiddleware
    except ImportError:
        from starlette.middleware.wsgi import WSGIMiddleware

    wsgi = WSGIMiddleware(flask_app)

    async def with_operator(scope, receive, send):
        # Who is making this request, as this app decided it (app/core/identity.py),
        # handed over in the ASGI scope: a2wsgi gives Flask the scope as
        # environ["asgi.scope"], and a scope key -- unlike a header -- is not
        # something a browser can send. The VM half records it on annotations
        # without importing anything from this app.
        if scope.get("type") == "http":
            from app.core.identity import current_user
            # The backup is the VM half's whole accumulated state in one file:
            # the dashboard admin's only (app/core/admins.py).
            if str(scope.get("path") or "").rstrip("/").endswith("/api/backup"):
                from app.core import admins
                if not admins.is_admin():
                    await _refuse(send)
                    return
            scope = {**scope, "ew_operator": current_user()}
        await wsgi(scope, receive, send)

    return with_operator
