"""What a failure is called when it is shown to a person.

A library exception's text is written for whoever debugs it: the full URL it
was fetching (the console's internal address and port among them), library
detail, sometimes part of a response body. Shown on a page, that went to
anyone who opened it. So a page gets the kind of failure and, for an HTTP
error, its status -- enough to tell "the VPN is down" from "the key was
refused" -- and the log gets the rest.

The plain RuntimeErrors this code raises itself ("UK console credentials not
set up", "Console sweep returned nothing -- off-VPN...") are already written
for people, so they are shown as they are.
"""


def brief(exc: BaseException) -> str:
    """e.g. "ConnectTimeout", "HTTPError 401"."""
    name = type(exc).__name__
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f"{name} {status}" if isinstance(status, int) else name


def for_people(exc: BaseException) -> str:
    """Our own message as written; anything else, briefly."""
    if type(exc) is RuntimeError and str(exc):
        return str(exc)
    return brief(exc)
