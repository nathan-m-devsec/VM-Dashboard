"""Match a package named in an advisory against packages we actually pull.

DELIBERATELY LOOSE, AND THE DIRECTION IS A DECISION. A false positive costs
somebody thirty seconds of reading a row that turns out not to apply. A false
negative means an advisory named a package we ship and the board said nothing.
Those are not symmetric, so every judgement call here favours recall.

WHY MATCHING IS NOT STRING EQUALITY. The same library is written differently
in every ecosystem, and advisories use whichever form their ecosystem prefers:

    npm       @astrojs/node          scope + name
    Maven     ch.qos.logback:logback-classic    group:artifact
    Go        github.com/gin-gonic/gin          module path
    PyPI      GitPython                         and gitpython, same thing

So each name is reduced to a SET of keys, and two packages match if any key is
shared. "@astrojs/node" yields {@astrojs/node, astrojs/node}; a Maven
coordinate yields both the full id and the bare artifact.

THE ECOSYSTEM IS NOT A GATE. We no longer have it on the advisory side -- the
collector puts it in `extra`, which Item does not persist -- and requiring it
would drop real matches to buy precision we were told not to want.

WHAT IS GUARDED. Bare generic words are dropped, because a key like "core" or
"api" matches thousands of unrelated packages: that is not a useful false
positive, it is noise that would bury the real ones and get the whole feature
switched off. Everything else is allowed through.
"""
from __future__ import annotations

import re

# A key this short is almost never a distinguishing name, and matching on it
# produces hundreds of rows that share nothing but a common English word.
MIN_KEY = 4

# Dropped as STANDALONE keys only. "@astrojs/node" still matches on
# "astrojs/node"; it just will not also match every package called "node".
GENERIC = frozenset({
    "core", "util", "utils", "common", "commons", "node", "api", "test",
    "tests", "data", "http", "https", "json", "xml", "log", "logs", "logging",
    "client", "server", "lib", "libs", "base", "main", "app", "web", "cli",
    "sdk", "tool", "tools", "parser", "config", "crypto", "net", "io",
})

_SPLIT = re.compile(r"[/:]")


def keys(name: str | None) -> set[str]:
    """Every form this package name might be written as, normalised.

    Returns an empty set for anything too generic or too short to match on,
    which is how a name is excluded rather than by a separate check.
    """
    raw = (name or "").strip().lower()
    if not raw:
        return set()

    out: set[str] = set()

    def add(candidate: str) -> None:
        c = candidate.strip().strip("@").strip()
        if len(c) >= MIN_KEY and c not in GENERIC:
            out.add(c)

    add(raw)
    # The full form without a leading npm "@" - advisories are inconsistent
    # about including it and the inventory stores both.
    add(raw.lstrip("@"))

    # Each path/coordinate segment, and whether the LAST one may stand alone
    # depends on the separator. This is the one place the matcher is not
    # recall-first, because here recall buys nothing real:
    #
    #   SLASH (npm @scope/name, Go module paths) -- the prefix is part of the
    #   IDENTITY. @mui/material and @cat-gen/material are different packages
    #   from different publishers, and no dependency on one can ever pull the
    #   other. Reducing both to "material" matched them anyway, and the live
    #   malware feed produced three such pairs in ten days -- every one of them
    #   a P1 on the board for a package nobody here pulls. That is not a false
    #   positive worth having, it is a guaranteed-wrong answer.
    #
    #   COLON (Maven group:artifact) -- the artifact IS the package, and the
    #   group varies between how an advisory writes a coordinate and how the
    #   inventory stores it. ch.qos.logback:logback-classic and
    #   logback-classic are the same thing, so the bare artifact stays a key.
    #
    # The test is the separator, not a leading "@": the inventory stores some
    # scoped names with the @ stripped ("astrojs/node"), and a rule keyed on
    # the @ would re-open the hole for exactly those.
    parts = [p for p in _SPLIT.split(raw) if p]
    if len(parts) > 1:
        if "/" not in raw:
            add(parts[-1])
        # Maven group:artifact and npm @scope/name both benefit from the
        # two-part form, which is more distinctive than the artifact alone.
        add("/".join(parts[-2:]))
        add(":".join(parts[-2:]))

    return out


def matches(advisory_name: str | None, package_name: str | None) -> bool:
    """Does an advisory about `advisory_name` plausibly concern `package_name`?"""
    a, p = keys(advisory_name), keys(package_name)
    return bool(a & p)


def index(package_names) -> dict[str, set[str]]:
    """Build key -> {package names} once, so matching is a lookup not a scan.

    The index avoids scanning the inventory for every advisory.
    """
    idx: dict[str, set[str]] = {}
    for name in package_names:
        for k in keys(name):
            idx.setdefault(k, set()).add(name)
    return idx


def find(advisory_name: str | None, idx: dict[str, set[str]]) -> set[str]:
    """Package names matching this advisory, via a prebuilt index."""
    hits: set[str] = set()
    for k in keys(advisory_name):
        hits |= idx.get(k, set())
    return hits
