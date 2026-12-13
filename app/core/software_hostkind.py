"""What kind of machine a host is: endpoint, server, other, or not known.

A DELIBERATE TWIN of `hostKind` in app/static/vm.js, together with the
`isEndpoint`, `isServer` and `ENDPOINT_NAME` it is built from. The Coverage page
classifies in the browser and the software views classify here; a host that is
an endpoint on one page and a server on the other is a number nobody can
reconcile. The two must not drift. Change a rule in one file and change it in
the other in the same edit.

The one intended difference is the signature. The JS is handed a map of OS by
short host name and looks the host up itself; this is handed the OS, because
the Python caller has already joined it. Building that key (lower-case, the
part before the first dot, trimmed - `shortName` in the JS) is the caller's
job. Everything after the lookup is the same decision.
"""
from __future__ import annotations

import re

ENDPOINT = "endpoint"
SERVER = "server"
OTHER = "other"
UNKNOWN = "unknown"

# ASCII on purpose, and it is not a style choice. JS `i` and `\b` only know
# ASCII letters, and Python's default is Unicode: without this, `imac\b` stops
# matching "iMac" followed by a non-ASCII letter (Å is a word character to
# Python, a boundary to JS). The fallback also handles internationalized names
# when the host has no corresponding OS record.
_FLAGS = re.IGNORECASE | re.ASCII

_ENDPOINT_OS = re.compile(r"windows (10|11)|macos|mac os", _FLAGS)
_SERVER_WORD = re.compile(r"server", _FLAGS)
_SERVER_OS = re.compile(r"server|linux|ubuntu|red hat|centos|debian", _FLAGS)

# acme + a two-letter site code + lap/dsk (ACMEUK-LAP-DEMO-123, ACMENA_DSK-DEMO-01), or a name
# that says MacBook or iMac. `\b` keeps "imac" from matching inside a longer
# word ("primacy").
#
# Tested against the part of the name before the first dot, so a domain suffix
# cannot supply a match the host itself does not have.
#
# `_DOT` is the JS `.`: it refuses \n, \r, U+2028 and U+2029, where Python's
# refuses only \n. A stray CR inside a name would otherwise match here and not
# in the browser. Read `_DOT*` below as the `.*` in the JS pattern.
_DOT = r"[^\n\r\u2028\u2029]"
_ENDPOINT_NAME = re.compile(
    r"^(acme[a-z]{2}[-_]?(lap|dsk)|" + _DOT + r"*laptop|" + _DOT + r"*macbook|" + _DOT + r"*imac\b)",
    _FLAGS,
)


def _is_endpoint_os(os_release: str) -> bool:
    # A string that says "server" anywhere is not a workstation, whatever else
    # it says ("macOS Server"). This guard is what keeps it out of "endpoint".
    return bool(_ENDPOINT_OS.search(os_release)) and not _SERVER_WORD.search(os_release)


def _is_server_os(os_release: str) -> bool:
    return bool(_SERVER_OS.search(os_release))


def host_kind(hostname: str, os_release: str | None) -> str:
    """Returns exactly one of: 'endpoint', 'server', 'other', 'unknown'.

    The OS is the only thing that can say 'server'. A laptop or desktop name
    says 'endpoint' unless the OS says "server" (otherwise Linux laptops such
    as DemoUser-Laptop would be called servers on their OS alone).
    """
    bare = str(hostname or "").split(".")[0]
    if os_release:
        # Endpoint before server, as in the JS. The two vocabularies overlap on
        # a desktop OS string that also names a Linux distro (a Windows 10 host
        # reporting its Ubuntu subsystem); endpoint wins there. Swapping these
        # two checks changes those answers.
        if _is_endpoint_os(os_release):
            return ENDPOINT
        if _ENDPOINT_NAME.search(bare) and not _SERVER_WORD.search(os_release):
            return ENDPOINT
        if _is_server_os(os_release):
            return SERVER

    # The name is weaker evidence than an OS, so it only ever PROMOTES to
    # endpoint. It must never conclude "server". A name that does not look like
    # a laptop is not thereby a server - that is every other name in the estate,
    # and treating "not an endpoint name" as "server" would make the classifier
    # answer for the hosts it knows least about, dressing a guess up as a
    # finding. It also reads badly wrong in practice: a naming rule alone once
    # took DEMO-MACRO-SRV-01, a server, for a Mac.
    #
    # Not `shortName`: like the JS, this splits on the first dot but neither
    # trims nor lower-cases. The pattern is case-insensitive, and a leading
    # space defeating `^acme` is the JS's behaviour too.
    if _ENDPOINT_NAME.search(bare):
        return ENDPOINT

    # Two different answers to two different questions, and they must stay two.
    # 'other' means we HAVE the OS and it is neither a workstation nor a server
    # family we recognise (FreeBSD, network gear, Windows 7): a real finding
    # about that host. 'unknown' means there is no OS on record and the name did
    # not settle it: a gap in our data. Merge them and either an identified
    # appliance is reported as missing data, or missing data is reported as
    # though the host had been identified and set aside.
    return OTHER if os_release else UNKNOWN
