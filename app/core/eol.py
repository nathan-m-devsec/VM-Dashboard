"""Which operating systems in the estate have stopped receiving fixes.

A host on an end-of-life release is not "unpatched" - it is UNPATCHABLE. No
advisory will ever name it again, so every collector this project has is
structurally blind to it: the Fedora 40 hosts here have had no vendor security
update since 2025-05-13, and nothing in the pipeline would ever say so.

That makes it the one exposure the confidence resolver cannot express. A CVE
against an EOL host resolves to CONFIRMED_ABSENT or PRESENT_VERSION_UNKNOWN
like any other, because the resolver asks "is this build below the fix" and
there is no fix to be below.

Release dates come from endoflife.date rather than a table in this file. A
hardcoded EOL list is wrong the moment a release ages out, and being quietly
wrong about which hosts are supported is the failure this module exists to
prevent.
"""
from __future__ import annotations

import re
from datetime import date

# estate marker -> (endoflife.date product, cycle)
#
# Two ways a host names its release, because the estate holds both:
#   * an RPM stream tag in the package version - el9, amzn2023, fc40
#   * the console's own OS string - "Ubuntu Linux 22.04"
# No trailing \b: RHEL writes the minor stream as "el9_8", and "_" is a word
# character, so a boundary never matches there and every el9/el10 host went
# unplaced while el7 (which ends the string) placed fine. The digits simply
# end where a non-digit begins.
STREAM = re.compile(r"\b(el|amzn|fc)(\d+)(?!\d)", re.I)
UBUNTU_OS = re.compile(r"ubuntu[^\d]*(\d+\.\d+)", re.I)

PRODUCT_OF = {"el": "rhel", "amzn": "amazon-linux", "fc": "fedora"}


def release_of(version: str | None, os_release: str | None) -> tuple[str, str] | None:
    """(endoflife product, cycle) for a host, or None if it cannot be placed.

    The OS string is tried FIRST. A Debian version carries no stream tag, and
    an RPM tag inside a package version describes that package's build rather
    than the host - but on an RPM host those agree, so either answers.
    """
    ubuntu = UBUNTU_OS.search(os_release or "")
    if ubuntu:
        return ("ubuntu", ubuntu.group(1))

    stream = STREAM.search(version or "")
    if stream:
        family = PRODUCT_OF.get(stream.group(1).lower())
        if family:
            return (family, stream.group(2))
    return None


def is_eol(eol_value, today: date | None = None) -> bool | None:
    """True / False / None, where None means the source did not say.

    endoflife.date writes a date string, or a bare boolean for releases with no
    scheduled date. Anything unparseable is left unknown rather than guessed -
    calling a supported host unsupported is its own kind of wrong.
    """
    if isinstance(eol_value, bool):
        return eol_value
    if not isinstance(eol_value, str) or not eol_value.strip():
        return None
    try:
        when = date.fromisoformat(eol_value.strip())
    except ValueError:
        return None
    return when < (today or date.today())


# ------------------------------------------------------------ runtimes
#
# The OS check above cannot see a runtime installed from outside the
# distribution. Ondrej Sury's PHP packages (deb.sury.org) install on Ubuntu as
# "Ubuntu" software and carry "+ubuntu22.04.1" in the version, but Ubuntu
# neither builds nor fixes them. Two web servers here run Apache with PHP 7.4
# from there, a release upstream stopped fixing on 2022-11-28, and the board
# called them "version unknown" for PHP2Shell.
# Remi's repository is RHEL's deb.sury.org ("8.2.25-1.el9.remi"): its el9 tag
# would otherwise put it under Red Hat's fixes, which are for Red Hat's builds.
# Recognised before one arrives in the estate.
THIRD_PARTY_BUILD = re.compile(r"deb\.sury\.org|\.remi(?:\.|$)", re.I)

# A PHP package that names its branch: php7.4, php7.4-cli,
# libapache2-mod-php7.4, libphp8.3-embed. Not php-common, whose version (2:93)
# is the packaging's, not PHP's.
_PHP_BRANCH = re.compile(r"^(?:libapache2-mod-|lib)?php(\d+\.\d+)(?:-|$)", re.I)

RUNTIME_NAMES = {"php": "PHP"}


def runtime_name(product: str | None) -> str | None:
    """"php" for PHP itself under any packager's name - PHP, php8.2,
    php7.4-cli, libapache2-mod-php7.4 - else None. Not php-symfony-console and
    the like: a library written in PHP is its own product."""
    name = str(product or "").strip()
    return "php" if name.lower() == "php" or _PHP_BRANCH.match(name) else None


def third_party_repository(version: str | None) -> str | None:
    """Whose build: "deb.sury.org", "Remi", or None for the distribution's own."""
    m = THIRD_PARTY_BUILD.search(str(version or ""))
    if not m:
        return None
    return "deb.sury.org" if "sury" in m.group(0).lower() else "Remi"


def is_third_party_build(version: str | None) -> bool:
    """A package built by a third-party repository rather than the distribution."""
    return bool(THIRD_PARTY_BUILD.search(str(version or "")))


def runtime_release(product: str | None, version: str | None) -> tuple[str, str] | None:
    """("php", "7.4") for a PHP build only upstream's support covers, else None.

    Third-party builds only. A distribution's own PHP is supported for as long
    as that distribution release is - Ubuntu 20.04's 7.4 under ESM, RHEL 9's
    8.0 - and the OS check already says when that ends.
    """
    if not is_third_party_build(version):
        return None
    name = str(product or "").strip()
    m = _PHP_BRANCH.match(name)
    if m:
        return ("php", m.group(1))
    # Remi names RHEL's packages as RHEL does (php, php-cli, php-fpm), so the
    # branch is in the version, which is PHP's own release there.
    if re.fullmatch(r"php(?:-(?:cli|fpm|cgi|common|embedded))?", name, re.I):
        v = re.match(r"(?:\d+:)?(\d+)\.(\d+)\.\d+", str(version or ""))
        if v:
            return ("php", f"{v.group(1)}.{v.group(2)}")
    return None


_UPSTREAM = re.compile(r"^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)")


def upstream_version(version: str | None) -> str | None:
    """PHP's own version inside a sury build: "1:7.4.33-5+ubuntu22.04.1+deb.sury.org+1"
    -> "7.4.33". The epoch and the packaging revision are the repository's."""
    m = _UPSTREAM.match(str(version or "").strip())
    return m.group(1) if m else None


class RuntimeSupport:
    """Which runtime releases upstream has stopped fixing, as the last
    eol-check run read them from endoflife.date."""

    def __init__(self, cycles: dict[str, dict[str, object]], today: date | None = None):
        self.cycles = cycles
        self.today = today

    def ended(self, product: str | None, version: str | None) -> tuple[str, str] | None:
        """("PHP 7.4", "2022-11-28") when this build's release is past end of life."""
        placed = runtime_release(product, version)
        if not placed:
            return None
        value = (self.cycles.get(placed[0]) or {}).get(placed[1])
        if is_eol(value, self.today) is not True:
            return None
        return (f"{RUNTIME_NAMES.get(placed[0], placed[0])} {placed[1]}",
                value if isinstance(value, str) else "")
