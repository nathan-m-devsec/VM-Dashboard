"""A cap on how large a request body may be.

Nothing limited it: one large POST, or a chunked PUT with no Content-Length,
was read whole into memory, and the dashboard runs as one process -- a few GB
of body and it dies. Every form and drawer sends kilobytes, so 2 MiB is far
above anything real; two routes are allowed more because what they carry is
large by design:

  * a piece of a history upload, up to transfer.MAX_CHUNK;
  * the Exposure drawer's Solutions view, which posts the host's own findings
    and their solutions back.

Pure ASGI, wrapped round the whole app, so the /vmapi mount is covered too.
A declared Content-Length over the cap is refused before anything is read; a
chunked body is counted as it arrives and refused the moment it passes.
"""
from __future__ import annotations

import re

from fastapi import HTTPException
from starlette.responses import JSONResponse

MiB = 1024 ** 2
DEFAULT_LIMIT = 2 * MiB

# (method, path pattern, limit). The first that matches wins.
LARGER = (
    ("PUT", re.compile(r"^/api/transfer/upload/[^/]+/\d+$"), 33 * MiB),   # MAX_CHUNK + headroom
    ("POST", re.compile(r"^/api/fix-groups/asset$"), 64 * MiB),
)

DETAIL = "That request is too large."


# Free text a person types (a reason, a note) and the names a form carries.
# The longest stored today is a few hundred characters.
TEXT_MAX = 4000
NAME_MAX = 300


def bounded(field: str, value, limit: int = TEXT_MAX) -> str:
    """`value` as stripped text, or a 400 naming the field if it is too long."""
    text = "" if value is None else str(value).strip()
    if len(text) > limit:
        raise HTTPException(status_code=400,
                            detail=f"{field} is longer than {limit:,} characters.")
    return text


class BodyTooLarge(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=413, detail=DETAIL)


def limit_for(method: str, path: str) -> int:
    for m, pattern, limit in LARGER:
        if method == m and pattern.match(path):
            return limit
    return DEFAULT_LIMIT


class BodyLimit:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = limit_for(scope["method"], scope["path"])

        declared = None
        for name, value in scope.get("headers") or ():
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = None
                break
        if declared is not None and declared > limit:
            await JSONResponse(status_code=413, content={"detail": DETAIL})(scope, receive, send)
            return

        seen, exceeded, started = 0, False, False

        async def counted():
            nonlocal seen, exceeded
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    exceeded = True
                    raise BodyTooLarge()
            return message

        async def watched(message):
            nonlocal started
            # Once the body has been cut off, whatever the app answers is about a
            # body it never got whole (FastAPI calls it a parse error, 400): the
            # 413 below goes out instead.
            if exceeded and not started:
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counted, watched)
        except Exception:
            if not exceeded or started:
                raise
        if exceeded and not started:
            await JSONResponse(status_code=413, content={"detail": DETAIL})(scope, receive, send)
