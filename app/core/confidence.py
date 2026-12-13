"""The confidence resolver - section 5.

This is what turns "not detected" into an honest answer.

Rules that must hold, and that tests/test_confidence.py enforces:
  * CONFIRMED_ABSENT is only ever returned with positive coverage evidence.
    Never as a default, never as a fallback.
  * The evidence dict is rendered as-is in the analyst drawer. Every number on
    screen is traceable to it.
  * Answerable % = (VULNERABLE + CONFIRMED_ABSENT) / total, per plane, never
    averaged across planes.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import cmp_to_key
from datetime import datetime, timedelta
from typing import Iterable, Sequence

from app.core.matching import (PACKAGE_VENDORS, display_name, edition_year, is_chromium_family,
                               is_chromium_engine, target_sw_ok,
                               is_embedded_runtime, is_windows_channel,
                               java_build_version, openjdk_component, JAVA_LTS,
                               product_key, product_line, products_match, python_msi_version,
                               vendor_key,
                               MOBILE_TARGET_SW, TARGET_SW_OS, mobile_only)
from app.core.versions import (chromium_family_verdict, compare, debian_below_fixed,
                               BOUNDS,
                               rpm_below_fixed, rpm_evr_compare,
                               in_affected_range, is_below_fixed)
from app.core.eol import (RUNTIME_NAMES, is_third_party_build, runtime_name, runtime_release,
                          third_party_repository, upstream_version)
from app.core.hostnames import short_host as _short_host
from app.models import ANSWERABLE, Confidence

DEFAULT_STALE_HOURS = 48


# ---------------------------------------------------------------- inputs
# Plain dataclasses rather than ORM rows so the resolver is testable without
# a database and stays honest about exactly what it depends on.


@dataclass(frozen=True)
class AssetView:
    hostname: str
    site: str
    plane: str
    vendor: str
    product: str
    version: str | None
    last_scanned_at: datetime | None
    agent_present: bool
    credentialed_scan: bool
    ip_address: str | None = None
    # None = the console had no opinion. Only an explicit False withdraws
    # coverage; see _is_covered.
    assessed_for_vulns: bool | None = None
    # "Ubuntu Linux 22.04". Only consulted for platforms whose package versions
    # carry no stream tag of their own - see _platform_ok.
    os_release: str | None = None


def hosts(assets: "Iterable[AssetView]") -> int:
    """How many MACHINES these rows describe.

    The inventory has one row per installed product. Count distinct hosts to
    report machine coverage.

    The row count is still worth keeping - a host running two vulnerable builds
    is two things to fix - so it is reported alongside as package_rows, never
    instead.

    Counted by MACHINE, not by spelling: 15 machines are stored under two
    ("ACME0780" and "acme0780", or with the domain), and Java's CVE-2024-21144
    counted 73 hosts on 67 machines.
    """
    return len({_short_host(a.hostname) for a in assets})


def _is_covered(asset: AssetView) -> bool:
    """Could the toolset have found something on this host?

    Coverage used to mean "an agent is installed, or software came back". Both
    are inferences about whether anyone looked. The console answers that
    directly with assessedForVulnerabilities, and where it says False it
    overrules them: an agent that is installed but has never been assessed is
    exactly the host a CONFIRMED_ABSENT must not be built on.

    Only an explicit False overrules. NULL means the console did not say -
    older rows, seeded rows - and those keep the inference they always had,
    so adding this field cannot silently shrink the estate's coverage.
    """
    if asset.assessed_for_vulns is False:
        return False
    return asset.credentialed_scan or asset.agent_present


@dataclass(frozen=True)
class CveView:
    cve_id: str
    vendor: str | None
    product: str | None
    fixed_versions: list[str] | None = None
    cvss_score: float | None = None
    affected_ranges: list[dict] | None = None
    # "Red Hat" where the score is Red Hat's stand-in for an unscored NVD
    # record (enrich._vendor_cvss); None where it is the record's own.
    cvss_source: str | None = None
    # Red Hat's own record of the CVE for RHEL (collectors/redhat.cve_record),
    # where it has been asked: what redhat_clears reads.
    redhat: dict | None = None
    # The record's text. Read for one thing only: whether a Java CVE is in a
    # component the OpenJDK builds ship (matching.openjdk_component).
    description: str | None = None


def cve_products(cve: CveView) -> list[tuple[str | None, str | None]]:
    """Every (vendor, product) this advisory describes.

    The filed pair first, then any others its ranges carry. Ingest only keeps a
    range for a product the estate actually runs, so this cannot reach a
    product nobody has - and each range keeps its own vendor and product, which
    is what lets the comparison stay scoped.
    """
    out: list[tuple[str | None, str | None]] = [(cve.vendor, cve.product)]
    seen = {(vendor_key(cve.vendor), product_key(cve.product))}
    for rng in (cve.affected_ranges or []):
        product = rng.get("product")
        if not product:
            continue
        vendor = rng.get("vendor") or cve.vendor
        key = (vendor_key(vendor), product_key(product))
        if key in seen:
            continue
        seen.add(key)
        out.append((vendor, product))
    return out


def _is_chromium_sibling(asset: AssetView, cve: CveView) -> bool:
    """A Chromium browser the advisory does not name, but shares an engine with.

    Only when the direct product comparison has already failed: Chrome judged
    against a Chrome advisory uses the full build number, as it always did.
    """
    return (
        is_chromium_family(cve.product)
        and is_chromium_family(asset.product)
        and not products_match(cve.product, asset.product)
    )


# Platforms whose package versions carry no stream tag of their own, so the
# host's OS release is the only thing that can place a fix. Written as a prefix
# on the range's platform field: "ubuntu:22.04".
OS_SCOPED = "ubuntu:"


def _platform_ok(asset: "AssetView", platform: str | None) -> bool:
    """Is this range's platform the one the asset is actually running?

    Distro package versions are only comparable WITHIN a release. RHEL builds
    carry the stream in the release string - 5.14.0-687.42.1.el9_8 - and a fix
    published for el9 says nothing about el7. Compared numerically they look
    like ordinary versions and mislead badly: a fully patched el7 kernel at
    3.10.0-1160.x measured against an el9 fix of 5.14.0-427.x reads "3.10 is
    below 5.14" and reports a patched host as vulnerable.

    A range with no platform is unconstrained, which is every NVD range. One
    WITH a platform only ever applies to a build carrying that tag - and an
    installed version with no tag at all matches nothing, because an RPM fix
    cannot be checked against a version that is not an RPM build.
    """
    if not platform:
        return True

    # A third-party build (deb.sury.org's PHP, Remi's on RHEL) is not the
    # distribution's, whatever its version string says, so the distribution's
    # fix for its own package says nothing about it. Compared anyway, sury's
    # epoch ("1:7.4.33") sorted above Ubuntu 22.04's 8.1.2 fix and two web
    # servers on PHP 7.4 read "not affected" by PHP2Shell; a
    # Remi build carries el9 and would meet Red Hat's.
    if is_third_party_build(asset.version):
        return False

    if platform.startswith(OS_SCOPED):
        # Debian-style versions do not say which release they were built for:
        # the host's OS decides, and a host whose OS we never collected cannot
        # be placed - which is an unknown, not a pass.
        release = platform[len(OS_SCOPED):]
        os_release = (asset.os_release or "").lower()
        return "ubuntu" in os_release and release in os_release

    installed = asset.version
    if not installed:
        return False
    # Anchored so a tag cannot match a LONGER one that starts the same way.
    # "amzn2" sits inside "amzn2023" and "el1" inside "el10", so a plain
    # substring test would apply an Amazon Linux 2 fix to an AL2023 build and
    # judge it against the wrong distribution entirely.
    return re.search(rf"{re.escape(platform)}(?!\d)", installed, re.I) is not None


# A build a Linux distribution packaged: an RPM carrying its stream tag, or any
# package Ubuntu or Debian shipped. Its version is the DISTRIBUTION's, not the
# upstream project's: Ubuntu's 22.04 kernel is 5.15.0-198 for the life of the
# release and Red Hat's el9 kernel is 5.14.0-687.x, each with fixes backported
# into it. Compared against upstream's fixed versions (5.15.210, 6.12.94) every
# one of them reads "below the fix" for every kernel CVE ever published.
_RPM_BUILD = re.compile(r"\.(el\d+|amzn\d+|fc\d+)", re.I)
_DEB_VENDORS = {"ubuntu", "debian", "canonical"}


def is_distro_build(asset: "AssetView") -> bool:
    if asset.version and _RPM_BUILD.search(str(asset.version)):
        return True
    return vendor_key(asset.vendor) in _DEB_VENDORS and not _vendor_repo_deb(asset)


# A browser's own Debian repository package, which the inventory files under
# "Ubuntu" like every deb: google-chrome-stable "156.0.8078.47-1" IS Chrome
# 156.0.8078.47, built by Google, with no Ubuntu revision. Read as Ubuntu's
# build it matched no fix, and 4 such hosts held KEV CVE-2022-2294 and
# CVE-2023-3079 at "version unknown" over 731 hosts the rest of the estate
# cleared. Ubuntu's own chromium-browser carries "ubuntu" in its
# revision and stays a distribution build.
_DISTRO_REVISION = re.compile(r"ubuntu|debian|deb\d|build\d", re.I)


def _vendor_repo_deb(asset: "AssetView") -> bool:
    return (is_chromium_family(asset.product) and bool(asset.version)
            and _DISTRO_REVISION.search(str(asset.version)) is None)


# A Linux host's own operating-system entry, as the inventory records it:
# "Ubuntu / Linux / 22.04", "Red Hat / Enterprise Linux / 9.8", "Rocky / Linux /
# 9.7". Its version is the OS RELEASE, not a build of anything. Judged against a
# package's fixes it gave nonsense either way: "22.04" sorts below Ubuntu's
# kernel fix "112.2", so every Ubuntu 22.04 host read vulnerable to
# CVE-2022-0995, and above "5.15.0-71", so it read patched for others.
# It decides nothing; the packages on the host do.
_LINUX_OS_PRODUCTS = {"linux", "enterpriselinux", "redhatenterpriselinux"}


def is_linux_os_entry(asset: "AssetView") -> bool:
    version = str(asset.version or "").strip()
    return (product_key(asset.product) in _LINUX_OS_PRODUCTS
            and re.fullmatch(r"\d{1,2}(\.\d{1,2})?", version) is not None
            and version in str(asset.os_release or ""))


# A RHEL host's operating-system entry matches every advisory filed under
# "Red Hat Enterprise Linux" - an RHSA for a package outside NOTABLE, or an
# NVD record naming RHEL as a platform - and with no package of the advisory's
# on the host, it held the row at "present, version unknown" for good: 1,295
# board rows, 730 CVEs. RHSA-2026:98982 (Apache mod_http2,
# CVE-2026-119618) showed 34 RHEL hosts, none with mod_http2 installed.
#
# Red Hat's per-CVE record names every package of RHEL's the CVE is in, fixed
# or not (collectors/redhat.cve_record). A host whose package list holds none
# of them is not affected, and is cleared - but only where every part of that
# is evidenced:
#   - the record exists, speaks about RHEL, and is complete and current;
#   - the host is RHEL by its own OS entry, covered, and its package list was
#     captured (at least MIN_PACKAGE_ROWS RPM rows);
#   - Red Hat lists no package for the host's own release as still affected
#     ("Affected", "Fix deferred", "Will not fix", ...): the binary names of
#     an unfixed package are not published, so its absence cannot be shown;
#   - none of the host's packages is a binary the fixes shipped, nor named
#     like a package the record lists as anything but "Not affected".
# Rapid7's own report still makes a cleared host vulnerable (_rapid7_only).
MIN_PACKAGE_ROWS = 100

# Packages a distribution builds from a server's source that carry none of the
# server's code: Apache's command-line tools (ab, htpasswd), its data files,
# manual and directory layout. An advisory fixing the server lists them all, so
# a host holding only the tools read vulnerable to a flaw in a web server it
# does not run: akm-laptop on CVE-2026-119618 (mod_http2), for apache2-utils.
# A companion package counts only on a host that also holds
# the server. A flaw in the tools themselves (an htpasswd bug) is the cost,
# and none has been seen in Apache's advisories here.
_APACHE_SERVER = frozenset(product_key(n) for n in ("apache2", "apache2-bin", "httpd", "httpd-core"))
COMPANION_OF: dict[str, frozenset[str]] = {
    product_key(n): _APACHE_SERVER
    for n in ("apache2-utils", "apache2-data", "apache2-doc",
              "httpd-tools", "httpd-filesystem", "httpd-manual")}
# ".el9_8" and a module build's "+el8.10.0" ("1.module+el8.10.0+23456+abc"):
# a module package missed here would read as not installed.
_RPM_TAG = re.compile(r"[.+](?:el|amzn|fc)\d+", re.I)
_SETTLED_STATES = ("Fixed", "Not affected")


def _rhel_major(asset: "AssetView") -> str | None:
    m = re.match(r"(\d+)", str(asset.version or ""))
    return m.group(1) if m else None


def redhat_clears(asset: "AssetView", cve: "CveView", packages: tuple) -> bool:
    """Is this RHEL host's operating-system entry, the only thing tying it to
    the CVE, shown not affected by Red Hat's own record? See above.
    `packages` is the host's (package names, RPM row count):
    AssetIndex.host_packages."""
    record = cve.redhat or {}
    if not (record.get("found") and record.get("rhel")):
        return False
    if record.get("incomplete") or record.get("stale"):
        return False
    if not is_linux_os_entry(asset) or "red hat" not in str(asset.os_release or "").lower():
        return False
    if not _is_covered(asset):
        return False
    names, rows = packages
    if rows < MIN_PACKAGE_ROWS:
        return False
    major = _rhel_major(asset)
    states = record.get("states") or []
    if any(st.get("major") == major and st.get("state") not in _SETTLED_STATES for st in states):
        return False
    listed = set(record.get("packages") or [])
    listed |= {str(st.get("package") or "").lower() for st in states
               if st.get("state") != "Not affected"}
    return not (names & listed)


def redhat_packages_label(record: dict | None, limit: int = 4) -> str:
    """The packages a record says the CVE is in, for the row: "mod_http2"."""
    states = (record or {}).get("states") or []
    named = sorted({st["package"] for st in states
                    if st.get("package") and st.get("state") != "Not affected"})
    if not named:
        named = sorted({st["package"] for st in states if st.get("package")})
    if not named:
        return ""
    return ", ".join(named[:limit]) + (f" (+{len(named) - limit} more)" if len(named) > limit else "")


def redhat_unfixed(record: dict | None, majors: set[str]) -> str:
    """Packages Red Hat lists as not fixed on these RHEL releases:
    "kernel (Fix deferred) on RHEL 9"."""
    rows = sorted({(st["package"], st["state"]) for st in (record or {}).get("states") or []
                   if st.get("major") in majors and st.get("state") not in _SETTLED_STATES})
    if not rows:
        return ""
    text = ", ".join(f"{p} ({state})" for p, state in rows[:4])
    more = f" (+{len(rows) - 4} more)" if len(rows) > 4 else ""
    return f"{text}{more} on RHEL {', '.join(sorted(majors, key=int))}"


def _is_distro_range(rng: dict) -> bool:
    platform = str(rng.get("platform") or "")
    return platform.startswith(OS_SCOPED) or bool(RPM_PLATFORM.match(platform))


def evidence_for(asset: AssetView, cve: CveView) -> tuple[list[str] | None, list[dict] | None]:
    """The advisory's evidence about the product THIS asset is running.

    A CVE now carries ranges for every product in the estate that it names, not
    just the one it was filed under - Microsoft ships a single advisory across
    a dozen Windows SKUs. That is only safe if an asset is compared solely
    against the ranges describing what it actually runs, so this is the one
    place that decides which evidence applies.

    Fixed versions come from the filed product's bucket, so they are only
    handed back when the asset IS that product. For any other SKU the fix is
    taken from that SKU's own ranges instead - a fixed version compared against
    a different product's build is how a 9.0.x Tomcat was once measured against
    an Oracle 21.1.2 release number.
    """
    ranges = cve.affected_ranges or []
    if asset.vendor == JAVA_SE:
        # An OpenJDK build judged as Java SE (_as_java_se): Oracle's own
        # jre/jdk ranges and nothing else - not GraalVM's, not a distro's.
        mine = java_se_ranges(cve)
        fixed = [r["end_excluding"] for r in mine if r.get("end_excluding")]
        return (fixed or None, mine) if mine else (None, [])
    if not ranges:
        # Upstream's fixed versions say nothing about a distribution's build
        # (is_distro_build): no evidence, which resolves to an unknown.
        return (None, []) if is_distro_build(asset) else (cve.fixed_versions, ranges)

    mine = [r for r in ranges
            if products_match(asset.product, r.get("product"))
            and _platform_ok(asset, r.get("platform"))
            and target_sw_ok(asset.os_release, r.get("target_sw"))]
    if is_distro_build(asset):
        # A distribution's build is judged ONLY by that distribution's own range
        # for this exact package. 4,726 kernel CVEs read
        # VULNERABLE on the board, of which Rapid7 reported 1,632, three ways:
        #   - an upstream range (no platform) compared against the distro's
        #     version: Red Hat's el9 kernel 5.14.0-687.x is "below 5.15.210";
        #   - a near name, a different package with its own fix: Ubuntu 24.04
        #     linux-generic (6.8, fixed in 6.8.0-146) also matched
        #     linux-generic-hwe-24.04 (7.0, fixed in 7.0.0-31), so a patched
        #     6.8.0-147 host was "below a fix";
        #   - a fuzzy name: linux-base, util-linux and pptp-linux judged
        #     against the kernel's "linux" range.
        # No range of its own is undecidable, not vulnerable.
        mine = [r for r in mine if _is_distro_range(r)
                and product_key(r.get("product")) == product_key(asset.product)]
        if not mine:
            return None, []
    if not mine:
        # The asset matched this CVE on the vendor alone, or under a name no
        # range carries. Fall back to the ranges that name no platform -
        # every NVD range - and behave exactly as before for those.
        #
        # But NEVER fall back onto a platform-scoped range. Failing that check
        # means we could not place the host on that release, and judging it
        # anyway is how a host with no OS recorded was compared against an
        # Ubuntu 22.04 fix it may never have been running. No evidence is the
        # honest answer there, which resolves to an unknown.
        #
        # `target_sw` is excluded for the same reason and it is the same kind
        # of claim: cpe:2.3:a:microsoft:edge:-:*:*:*:*:android names Edge FOR
        # ANDROID. Letting the fallback pick it up is how an Android-only bug
        # reached 604 Windows desktops.
        unscoped = [r for r in ranges
                    if not r.get("platform") and not r.get("target_sw")]
        if not unscoped:
            return None, []
        return cve.fixed_versions, unscoped

    if products_match(asset.product, cve.product):
        return cve.fixed_versions, mine

    # A different product of the same advisory. versionEndExcluding is the
    # first fixed build, which is the same rule _affected() applies.
    fixed = [r["end_excluding"] for r in mine if r.get("end_excluding")]
    return fixed or None, mine


# Stream tags that mean the build is an RPM. The range's platform is set by
# rpm.platform_of(), so this is the same vocabulary, read back.
RPM_PLATFORM = re.compile(r"^(el|amzn|fc)\d+$", re.I)


def _rpm_verdict(asset: AssetView, ranges) -> bool | None:
    """Is this RPM build older than the fix published for its own stream?

    `ranges` is already scoped by _platform_ok, so every fix here was published
    for the stream this host is actually running. rpmvercmp rather than the
    dotted-decimal parser, because the ordering digits sit after the tag and
    parse() cannot see past it - see versions.rpm_compare.
    """
    fixes = [r.get("end_excluding") for r in (ranges or []) if r.get("end_excluding")]
    if _bare_upstream(asset.version, fixes):
        return None
    # Red Hat fixes each minor stream on its own (el9_2, el9_4, el9_6, el9_8).
    # A build at or above its own stream's fix has it, whatever a later stream
    # ships: libcap 2.48-10.el9_7.1 read vulnerable against el9_8's build on 8
    # hosts, kernel 5.14.0-362.24.1.el9_3 against el9_7's - 30 hosts on 6
    # findings, none of them reported by Rapid7. Below every
    # stream's fix but its own has none: then any later fix decides, as before.
    own = _own_stream(asset.version, fixes)
    return rpm_below_fixed(asset.version, own or fixes)


def _own_stream(installed, fixes: list) -> list:
    m = _RPM_STREAM.search(str(installed or ""))
    if not m:
        return []
    own = [f for f in fixes
           if (_RPM_STREAM.search(str(f)) or [None, ""])[1].lower() == m.group(1).lower()]
    # One stream tag, two release lines: Amazon Linux 2023 ships kernel 6.1
    # and 6.12, and ALAS fixes both under "amzn2023". A 6.1 build compared
    # with the 6.12 fix read below it - CVE-2025-38352 (KEV) counted two hosts
    # whose 6.1 kernels carry the 6.1 fix. Where the stream's
    # fixes span lines, the host's own line's fix decides.
    lines = {_release_line(f) for f in own}
    if len(lines) > 1:
        same = [f for f in own if _release_line(f) == _release_line(installed)]
        if same:
            return same
    return own


def _release_prefix(version) -> tuple:
    """The release a version's update sits on: 1.8.0.401 -> (1, 8, 0); 11.0.22 -> (11, 0)."""
    parts = [int(p) for p in re.findall(r"\d+", str(version or ""))]
    return tuple(parts[:3] if parts[:1] == [1] else parts[:2])


def _release_line(version) -> tuple | None:
    """(major, minor) of an RPM version, past any epoch: "1:6.1.163-186..." -> (6, 1)."""
    text = str(version or "").split(":", 1)[-1]
    parts = re.findall(r"\d+", text.split("-", 1)[0])[:2]
    return tuple(int(p) for p in parts) if len(parts) == 2 else None


def _debian_verdict(asset: AssetView, ranges) -> bool | None:
    """Is this Debian build older than the fix published for its release?

    `ranges` is already scoped by _platform_ok to the asset's own OS release,
    so every fix here is one that genuinely applies to this host.
    """
    fixes = [r.get("end_excluding") for r in (ranges or []) if r.get("end_excluding")]
    if _bare_upstream(asset.version, fixes):
        return None
    return debian_below_fixed(asset.version, fixes)


def _packages_decide(decided: list) -> list:
    """Drop an undecided bare upstream row (_bare_upstream) from a host whose
    distribution packages were decided.

    A host's worst row wins (undecided_hosts), so the fingerprint "OpenSSL
    3.0.2" left Ubuntu hosts on the fixed libssl3 3.0.2-0ubuntu1.30 at
    "version unknown" once it stopped reading vulnerable. Their packages
    answer; the fingerprint only repeats their upstream number."""
    packaged = {_short_host(a.hostname) for a, v in decided
                if v is not None and is_distro_build(a)
                and "-" in str(a.version or "").split(":", 1)[-1]}
    return [(a, v) for a, v in decided
            if not (v is None and _short_host(a.hostname) in packaged
                    and "-" not in str(a.version or "").split(":", 1)[-1])]


_DEBIAN_SYNC = re.compile(r"(\d+(?:\.\d+)+)-\d+")


def _debian_sync(asset: AssetView) -> AssetView:
    """A Debian package Ubuntu or Debian took unchanged, as its upstream release.

    "4.6.4-1" is upstream 4.6.4 with Debian's first packaging revision: no
    "ubuntuN", no "+debNuM", so no patch of the distribution's own. Against
    NVD's upstream range 4.6.0 to 4.6.4 the revision made it sort above 4.6.4,
    and one Ubuntu 26.04 laptop read "confirmed absent" for 32 Wireshark CVEs
    Rapid7 reports on it. Only on a Debian or
    Ubuntu host, and only for a revision that is a bare number."""
    release = (asset.os_release or "").lower()
    if "ubuntu" not in release and "debian" not in release:
        return asset
    m = _DEBIAN_SYNC.fullmatch(str(asset.version or "").strip())
    return replace(asset, version=m.group(1)) if m else asset


def _bare_upstream(installed, fixes) -> bool:
    """An upstream version string ("3.0.2") compared with a distribution's
    builds ("3.0.2-0ubuntu1.30"), which carry a packaging revision it lacks.

    Rapid7 fingerprints some software from the binary as well as listing the
    package, so an Ubuntu host on the fixed libssl3 3.0.2-0ubuntu1.30 also
    carries "OpenSSL Project OpenSSL 3.0.2". Distributions backport fixes
    without changing the upstream number, so "3.0.2" says nothing about the
    fix, yet it sorts below every 3.0.2-0ubuntuN: about 20 OpenSSL, Edk2 and
    rsync CVEs read 40 hosts against Rapid7's 7, one bare row per host.
Undecided here, the host's packages decide.
    A native package without a revision is compared as before, since its fix
    has none either."""
    text = str(installed or "").split(":", 1)[-1]
    fixes = [str(f) for f in fixes or [] if f]
    return bool(text) and bool(fixes) and "-" not in text and all(
        "-" in f.split(":", 1)[-1] for f in fixes)


def _named_only_on_phones(asset: AssetView, cve: CveView) -> bool:
    """The advisory names this product, but only as it runs on a phone.

    CVE-2026-50387 lists 365 Copilot FOR ANDROID beside twenty Windows builds.
    A desktop install is not that app, so this entry does not describe it - and
    it must not fall through to the Windows builds: compared with those, the 181
    Copilot desktop installs could only ever come out undecided ("version
    unknown") on a Windows GDI flaw that does not touch them. A host
    whose OS is unknown, or that is a phone, is left to the normal path.
    """
    named = [r for r in (cve.affected_ranges or [])
             if products_match(asset.product, r.get("product"))]
    if not mobile_only(named):
        return False
    os_release = (asset.os_release or "").lower()
    if not os_release:
        return False
    phone_tokens = {t for p in MOBILE_TARGET_SW for t in TARGET_SW_OS.get(p, (p,))}
    return not any(t in os_release for t in phone_tokens)


def _advisory_on_other_platforms(asset: AssetView, cve: CveView) -> bool:
    """Every range the advisory holds names an operating system, and this host
    runs none of them.

    CVE-2021-36941 names Office 2019 for macOS and nothing else, and 412
    Windows Office hosts sat at "version unknown"; CVE-2026-62828 is Edge for
    Android, and 125 Windows Edge hosts were held the same way. The WHOLE advisory, not this product's ranges: an Office-for-
    Mac entry beside a Windows product under another name must not clear a
    Windows install (MOBILE_TARGET_SW). A host whose OS is unknown is left to
    the normal path."""
    ranges = cve.affected_ranges or []
    os_release = (asset.os_release or "").lower()
    if not ranges or not os_release:
        return False
    tokens = set()
    for rng in ranges:
        platform = str(rng.get("target_sw") or "").lower()
        if platform not in TARGET_SW_OS or rng.get("platform"):
            return False
        tokens.update(TARGET_SW_OS[platform])
    return not any(t in os_release for t in tokens)


# The vendor an OpenJDK build is judged under once it is read as Java SE.
# No inventory row carries it, so it can only mean that.
JAVA_SE = "Java SE (OpenJDK build)"


def java_se_ranges(cve: CveView) -> list[dict]:
    """Oracle's Java SE ranges on this CVE (NVD's jre/jdk, and its java_se and
    openjdk names, which nvd.py stores as jre)."""
    return [r for r in (cve.affected_ranges or [])
            if vendor_key(r.get("vendor") or cve.vendor) == "oracle"
            and product_key(r.get("product")) in ("jre", "jdk")
            and not r.get("platform") and not r.get("target_sw")]


def reaches_java_builds(cve: CveView) -> bool:
    """Does this CVE speak for the OpenJDK builds as well as Oracle's?"""
    return bool(java_se_ranges(cve)) and openjdk_component(cve.description)


def _as_java_se(asset: AssetView, cve: CveView) -> AssetView:
    """A Temurin, Azul, OpenLogic, Corretto... build, as the Java SE release
    it is, for a CVE Oracle files under Java SE (matching.java_build_version).
    A distribution's own OpenJDK package is not: its advisory's range decides."""
    if is_distro_build(asset) or not reaches_java_builds(cve):
        return asset
    version = java_build_version(asset.vendor, asset.product, asset.version)
    if not version:
        return asset
    return replace(asset, vendor=JAVA_SE, product="JRE", version=version)


def _java_line(version) -> int | None:
    m = re.match(r"^(?:1\.)?(\d+)", str(version or ""))
    return int(m.group(1)) if m else None


def _java_se_verdict(asset: AssetView, cve: CveView) -> bool | None:
    """An OpenJDK build (already _as_java_se) against Oracle's Java SE ranges.

    Oracle assesses every LTS line and lists the ones affected, so an LTS
    line its record does not mention is clear: Java4Shell's list names 17,
    21, 25 and 27, and Java 11 is not affected; a 2020 record listing 11.0.7
    and 14.0.1 predates Java 17. Any other line it leaves out (12, 18, 23...)
    may simply be one Oracle had stopped fixing: unknown, which Rapid7
    settles. A line the record does mention is compared exactly as an Oracle
    row is."""
    mine = _java_line(asset.version)
    lines = {_java_line(r.get(k)) for r in java_se_ranges(cve)
             for k in ("version", "start_including", "start_excluding", "end_including", "end_excluding")
             if r.get(k)} - {None}
    if mine is None or not lines:
        return None
    if mine not in lines:
        return False if mine in JAVA_LTS else None
    return _judge_asset(asset, cve)


def _as_upstream(asset: AssetView) -> AssetView:
    """A third-party runtime build, as the upstream release it packages.

    deb.sury.org ships PHP's own releases: "8.2.25-1+ubuntu22.04.1+deb.sury.org+1"
    IS PHP 8.2.25, under the name php8.2 and the vendor "Ubuntu". Judged as an
    Ubuntu package it matched nothing NVD publishes, and jdo-laptop sat outside
    PHP2Shell (fixed in 8.2.35) once NVD had a record. A
    distribution's own fix never applies to it either (_platform_ok).
    Every other asset is returned as it is."""
    placed = runtime_release(asset.product, asset.version)
    version = upstream_version(asset.version) if placed else None
    if not version:
        return asset
    name = RUNTIME_NAMES.get(placed[0], placed[0])
    return replace(asset, vendor=name, product=name, version=version)


# Userspace built from the kernel's source package. Red Hat and Ubuntu list
# them in a kernel advisory because they ship from the same build, but none of
# them IS the running kernel: CVE-2026-99999 counted 15 product-plane hosts on
# an old python3-perf alone. For a kernel CVE
# they decide nothing; the kernel packages do, and Rapid7 settles the rest.
_KERNEL_USERSPACE = re.compile(
    r"(python3?-perf|perf|bpftool|libperf|rtla|rv|"
    r"kernel-(tools|tools-libs|tools-libs-devel|headers|devel|devel-matched|doc|"
    r"cross-headers|abi-stablelists|srpm-macros)|"
    r"linux-(libc-dev|headers[-\w.]*|tools[-\w.]*|source[-\w.]*|doc|cloud-tools[-\w.]*))", re.I)

# And for the "kernel-" family the other way round, so the next userspace
# package needs no entry: only these ARE a kernel. kernel-libbpf (Amazon
# Linux's libbpf, built from the kernel source) was on no list and took 1,129
# "affected" verdicts from kernel CVEs; Ubuntu's kerneloops crash reporter
# matched them too.
_KERNEL_BUILD = re.compile(
    r"kernel(-(core|modules[-\w]*|debug[-\w]*|rt[-\w]*|64k[-\w]*|uek[-\w]*|default[-\w]*|"
    r"zfcpdump[-\w]*|lpae|azure[-\w]*|aws[-\w]*))?", re.I)


def kernel_userspace(product) -> bool:
    """Built from the kernel's source, or named for it, and not the kernel."""
    name = str(product or "").strip()
    if _KERNEL_USERSPACE.fullmatch(name):
        return True
    return name.lower().startswith("kernel") and not _KERNEL_BUILD.fullmatch(name)


def _kernel_cve(cve: CveView) -> bool:
    return product_key(cve.product) in {"kernel", "linuxkernel"}


def _asset_verdict(asset: AssetView, cve: CveView) -> bool | None:
    """Is this specific host affected? True / False / None (undecidable).

    A published fixed version is the strongest evidence, so it is tried first.
    Where none exists the advisory's affected set is used instead - plenty of
    advisories enumerate what is affected without ever naming a fix.
    """
    if _named_only_on_phones(asset, cve) or _advisory_on_other_platforms(asset, cve):
        return False
    if _kernel_cve(cve) and kernel_userspace(asset.product):
        return None
    upstream = _as_upstream(asset)
    if upstream is asset:
        upstream = _as_java_se(asset, cve)
        if upstream is not asset:
            return _java_se_verdict(upstream, cve)
    verdict = _judge_asset(upstream, cve)
    if verdict is False and upstream is not asset and not _branch_assessed(upstream, cve):
        # Upstream assesses the branches it supports. An advisory listing PHP
        # 8.1 and up says nothing about 7.4 - nobody looked - so a sury 7.4
        # build outside every range is unknown, not clear: judged as cleared,
        # demo-file-03 and -05 read "confirmed absent" for ten PHP CVEs.
        return None
    return verdict


def _branch_assessed(asset: AssetView, cve: CveView) -> bool:
    """Do the advisory's ranges cover this release's branch, or end below it?

    A branch newer than every affected range came after the fix; one inside a
    range's span was assessed. One older than them all, or in a gap between
    them, the advisory does not speak to."""
    def branch(value):
        parts = re.findall(r"\d+", str(value or ""))[:2]
        return tuple(int(p) for p in parts) if len(parts) == 2 else None

    mine = branch(asset.version)
    if mine is None:
        return False
    _fixed, ranges = evidence_for(asset, cve)
    highest = None
    for r in ranges or []:
        lo = branch(r.get("start_including") or r.get("start_excluding") or r.get("version"))
        hi = branch(r.get("end_excluding") or r.get("end_including") or r.get("version"))
        if (lo is None or lo <= mine) and (hi is None or mine <= hi):
            return True
        if hi is not None and (highest is None or hi > highest):
            highest = hi
    return highest is not None and mine > highest


def _judge_asset(asset: AssetView, cve: CveView) -> bool | None:
    fixed_versions, ranges = evidence_for(asset, cve)

    # Debian-style versions need dpkg's ordering, not a dotted-decimal parse.
    # "1:0.5.0-1ubuntu22.04.1" and its fix "...22.04.2" both collapse to
    # (1, 0, 5, 0) under parse(), so every Ubuntu verdict came out undecidable
    # and the whole USN feed answered nothing.
    if any(str(r.get("platform") or "").startswith(OS_SCOPED) for r in (ranges or [])):
        return _soften_absent(_debian_verdict(asset, ranges), cve)

    # RPM builds order after the stream tag, which the dotted-decimal parser
    # cannot read. Same split as Debian above, for the same reason.
    if any(RPM_PLATFORM.match(str(r.get("platform") or "")) for r in (ranges or [])):
        return _soften_absent(_rpm_verdict(asset, ranges), cve)

    edition = _edition_verdict(asset, cve, ranges)
    if edition is not _NOT_AN_EDITION:
        return edition

    if is_windows_channel(asset.version):
        # The estate names a Windows OS by release channel; NVD bounds Windows
        # CVEs by build. A channel says WHICH Windows this is, never which
        # revision, so a build-bounded advisory cannot be decided against it.
        # Nothing answers, not even "every version is affected".
        # Windows is fixed by cumulative update, which a channel cannot show,
        # and NVD's older Windows records name no fixed build at all: they
        # list the edition, "every version". Taken literally, 113 long-patched
        # Server 2016 hosts read vulnerable to 2018's VBScript CVE-2018-8174.
        # Worse, Windows 11 is inventoried as plain "Windows" with "25H2" as
        # its version, so `ranges` held every edition the advisory named, and
        # an unbounded "Windows RT 8.1" entry made 432 Windows 11 laptops
        # vulnerable to PrintNightmare, SMBGhost and Follina. Rapid7 reported
        # none of them. Undecided here, Rapid7's own check, which reads the
        # installed updates, settles the host (scanner_reports.py).
        return None

    if _is_chromium_sibling(asset, cve):
        # Sibling engines share the major but not the build number, so this
        # answers on the major alone rather than comparing Edge's build against
        # Chrome's and calling the difference a version gap.
        return chromium_family_verdict(asset.version, fixed_versions, ranges)

    # Where this product's ranges say where they START, they decide: the fix
    # list alone cannot. Tomcat's CVE-2025-31650 affects 9.0.76 to 9.0.103,
    # and 9.0.43 "below 9.0.104" read vulnerable on about a hundred hosts it
    # never touched; SQL Server's GDR builds (15.0.2190) sat "below" the CU
    # fix (15.0.4460) on the same line and read vulnerable though above their
    # own GDR fix (15.0.2160) - CVE-2026-21262, 227 hosts against about 100.
    asset = _debian_sync(asset)
    started, exact = _start_bounded(asset, ranges)
    if started:
        verdict = in_affected_range(asset.version, started)
        # The exact releases listed beside the ranges can only add an affected
        # build, never take a verdict away: NVD lists Wireshark 4.6.0 beside
        # 4.4.0-4.4.11 for CVE-2025-13499 with a blank update field, and read
        # as a release line naming one update it left 4.6.6 undecided.
        if verdict is not True and exact and in_affected_range(asset.version, exact) is True:
            verdict = True
        # Clear only on a branch the ranges cover. NVD lists VMware Tools
        # 12.5.x and 13.0.x for CVE-2025-41244 while Broadcom's advisory covers
        # 11.x and 12.x too: read as authoritative, 9 hosts on 11.x and 12.3
        # were "not affected". Below every range's branch is
        # unassessed, as for an end-of-life PHP (_branch_assessed); Rapid7
        # settles it. Tomcat 9.0.43 is on the 9.0 branch a range starts in.
        if verdict is False and not _branch_assessed(asset, cve):
            return None
        if verdict is not None:
            return _soften_absent(verdict, cve)

    verdict = is_below_fixed(asset.version, fixed_versions)
    if verdict is not None:
        return _soften_absent(verdict, cve)

    target = product_key(cve.product)

    def same_product(rng: dict) -> bool:
        if not target:
            return True
        rp = product_key(rng.get("product"))
        return not rp or rp == target or target in rp or rp in target

    # Only filter again when the ranges were NOT already scoped to this asset.
    # evidence_for returns every range when the asset matched on vendor alone,
    # and that is the case the cve.product filter was written for.
    #
    # ASK THE RANGES, DO NOT INFER FROM IDENTITY. This was `ranges is not
    # cve.affected_ranges`, which is true whenever evidence_for built a new
    # list - including its fallback, where the ranges describe products the
    # asset does NOT run. That reported "already scoped" for the one branch
    # that is not, disabling this filter exactly when it was needed, and a
    # wildcard range then answered True for a product nobody was running:
    # CVE-2016-3351, an Internet Explorer advisory carrying a bare
    # microsoft:edge entry, marked 156 Chrome and 4 Brave hosts vulnerable
    # while clearing the four hosts that actually ran Internet Explorer.
    #
    # evidence_for filters `mine` on products_match, so either every range
    # describes this asset's product or none does. Asking is cheap -
    # products_match is cached and runs at a 98% hit rate.
    scoped = bool(ranges) and all(
        products_match(asset.product, r.get("product")) for r in ranges
    )
    # "Every version" decides nothing, as for a Windows channel above. It is
    # what NVD writes when it names no version, not a finding that no fix
    # exists: Office 2016's MSI build (16.0.4266.1001) never changes when it
    # is patched, so cpe:...:office_2016 with no bound read every Office 2016
    # and 2019 install vulnerable to CVE-2024-21413 and CVE-2024-38226, patched
    # or not. Not only Microsoft's: chrome:- made every Chrome build on the
    # estate vulnerable to BEAST (CVE-2011-3389) and a 2015 PDFium flaw
    # (CVE-2015-1239), about 970 hosts each, none reported by Rapid7's Chrome
    # checks. Undecided, Rapid7's check settles them; and the
    # other entries cannot clear a product it named in full.
    every = [r for r in ranges or [] if _every_version(r)]
    ranges = [r for r in ranges or [] if not _every_version(r)]
    if not ranges:
        return None
    verdict = in_affected_range(asset.version, ranges, None if scoped else same_product)
    if verdict is False and any(products_match(asset.product, r.get("product")) for r in every):
        return None
    return _soften_absent(verdict, cve)


def _start_bounded(asset: AssetView, ranges) -> tuple[list[dict], list[dict]]:
    """This product's bounded ranges, when any of them names where it starts,
    and the exact releases it lists beside them.

    The exact ones count too: NVD lists Log4Shell as 2.0.1 to 2.15.0 plus four
    exact "2.0" entries (2.0-beta9, rc1, rc2 and 2.0, the qualifier lost), and
    deciding on the bounded ranges alone cleared ACME0786's 2.0-beta9, which
    Rapid7 reports. A wildcard entry is not an exact release."""
    mine = [r for r in ranges or [] if products_match(asset.product, r.get("product"))]
    raw = [r for r in mine if any(r.get(b) for b in BOUNDS)]
    if not any(r.get("start_including") or r.get("start_excluding") for r in raw):
        return [], []
    exact = [r for r in mine if r not in raw
             and str(r.get("version") or "").strip() not in ("", "*", "-")]
    return [_sql_server_cu_line(r) for r in raw], exact


_SQL_BUILD = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:\.\d+)?")


def _sql_server_cu_line(rng: dict) -> dict:
    """A SQL Server range starting partway along a servicing line, widened to
    the start of that line.

    Microsoft ships each fix twice: on the GDR line (15.0.2xxx for 2019) and on
    the CU line (15.0.4xxx). The CU package installs only on the latest
    cumulative update, so NVD starts the CU range there: CVE-2024-21449 reads
    15.0.4375.4 to 15.0.4382.1. Every older CU build lacks the fix too - it
    has to take the latest CU first - but sat below the range's start and read
    "not affected": 48 hosts on 15.0.4365.2, and SQL Server came out 65 hosts
    against Rapid7's 113 on 22 CVEs. The start
    drops to the line's first build (15.0.4000.0), which takes in the older CU
    builds and still leaves the GDR line (15.0.2xxx, judged by its own range)
    alone, as the fix for CVE-2026-21262 needs."""
    if not product_key(rng.get("product")).startswith("sqlserver"):
        return rng
    start = rng.get("start_including") or rng.get("start_excluding")
    m = _SQL_BUILD.fullmatch(str(start or "").strip())
    if not m:
        return rng
    major, minor, build = (int(g) for g in m.groups())
    line_start = f"{major}.{minor}.{build // 1000 * 1000}.0"
    return {**rng, "start_including": line_start, "start_excluding": None}


def _every_version(rng: dict) -> bool:
    version = str(rng.get("version") or "").strip()
    return version in ("", "*", "-") and not any(rng.get(b) for b in BOUNDS)


_NOT_AN_EDITION = object()


def _edition_verdict(asset: AssetView, cve: CveView, ranges: list[dict] | None = None):
    """Judge products whose CPE version field holds a release year.

    Microsoft names Office by edition in the version field
    (cpe:2.3:a:microsoft:office:2016) while the estate names it in the product
    ("Office 2016") and versions it by build (16.0.4266.1001). Comparing those
    two is not a version comparison, and it answered "not affected" for every
    Office host on the board.

    An edition the advisory names is UNDECIDABLE rather than vulnerable: NVD
    publishes no build-level bound for these, so whether this month's build
    carries the fix is not something the advisory says. An edition it does not
    name is a real negative - Office 2016 is genuinely untouched by a CVE that
    lists only 2010 and 2013.
    """
    # Only where the ADVISORY puts the edition in the version field. When the
    # product already names the edition ("windows server 2016"), the version
    # field holds something else entirely - Windows ships semi-annual channels
    # called 2004, 20h2 and 1909, and reading "2004" as an edition year decided
    # that a 2016 host was not affected.
    #
    # That test is per RANGE, not per CVE. It used to read cve.product, which
    # was the same thing back when a CVE carried one product. Now that one
    # advisory carries several, the filed product is often not the one a given
    # range describes: CVE-2026-62882 is filed under "office 2019" and also
    # names outlook:2016, and gating on the filed product skipped the edition
    # logic entirely - so an installed "Outlook 365" build 16.0.20228.20124 was
    # compared against the literal string "2016", came out unequal, and was
    # reported NOT AFFECTED. That is not a version comparison.
    years, by_product = set(), set()
    for rng in ranges or []:
        named = edition_year(rng.get("product"))
        if named is not None:
            by_product.add(named)
            continue
        version = str(rng.get("version") or "").strip()
        if version.isdigit() and len(version) == 4:
            year = int(version)
            if 1990 <= year <= 2035:
                years.add(year)
    if not years:
        return _NOT_AN_EDITION

    installed = edition_year(asset.product)
    if installed is None:
        # A rolling edition such as "Office 365" carries no year to place
        # against the list, so it cannot be ruled in or out.
        return None
    if installed in by_product:
        # The advisory names this edition in a range's PRODUCT too, with its
        # own builds: those decide. CVE-2019-1068 (KEV) lists a bare "sql
        # server" 2014 beside build ranges for "sql server 2016" and "2017",
        # and the 2014 year ruled every 2016 and 2017 host out before their
        # builds were read - 14.0.1000.169, inside the advisory's own range,
        # read "not affected".
        return _NOT_AN_EDITION
    return None if installed in years else False


def _soften_absent(verdict: bool | None, cve: CveView) -> bool | None:
    """Never conclude "not affected" for a runtime that ships bundled.

    The estate's Java is enumerated by the package manager. The scanner finds
    more of it by reading the disk - inside JetBrains apps, inside a monitoring
    agent, as a bare java.dll - so a host whose visible Java is patched may
    still be running an old copy we were never shown. Answering False there
    would be the board's worst kind of statement: a clean bill of health backed
    by evidence that was never collected.
    """
    if verdict is False and is_embedded_runtime(cve.product):
        return None
    return verdict


def _subpackage_of(product: str | None, asset: AssetView) -> bool:
    """A distribution's package named for another package plus "-something" is
    another package: Brotli's python3-brotli is not Ubuntu's python3, and 9
    python3 rows sat "version unknown" in Brotli's drawer. The
    other way stays a match - the kernel's advisory reaches kernel-core."""
    if vendor_key(asset.vendor) not in PACKAGE_VENDORS:
        return False
    mine = str(asset.product or "").strip().lower()
    return bool(mine) and str(product or "").strip().lower().startswith(mine + "-")


def python_interpreter(asset: AssetView) -> AssetView:
    """A Windows Python install's interpreter row as CPython itself, else the
    row (matching.python_msi_version)."""
    version = python_msi_version(asset.vendor, asset.product)
    if version is None:
        return asset
    return replace(asset, vendor="Python", product="Python", version=version)


# How much later another record of the same machine must have been scanned
# before an older record's row for the same product is taken as out of date.
# Keep records scanned close together separate because distinct machines can
# share a hostname.
SUPERSEDED_AFTER = timedelta(days=3)


def latest_records(assets: Iterable[AssetView]) -> list[AssetView]:
    """Drop a product row an older console record of the same machine holds
    when a record scanned at least SUPERSEDED_AFTER later lists that product.

    The console keeps a laptop's old record when it comes back with a new
    address or network card. ACMEUK-LAP-DEMO-717's older record
    still lists Chrome 150.0.7871.115 beside the newer record's 156.0.8078.81,
    so the host read vulnerable to every Chrome CVE since: 11 of the 56
    hosts the board held for CVE-2026-118306 and Rapid7 did not.
    A product the newer record does not list is left alone: nothing says it
    is gone. Each record's rows share one scan time, so this is per record."""
    assets = list(assets)
    newest: dict[tuple, datetime] = {}
    for a in assets:
        if a.last_scanned_at is not None:
            key = (_short_host(a.hostname), vendor_key(a.vendor), product_key(a.product))
            if key not in newest or a.last_scanned_at > newest[key]:
                newest[key] = a.last_scanned_at
    return [a for a in assets
            if a.last_scanned_at is None
            or a.last_scanned_at >= newest[(_short_host(a.hostname), vendor_key(a.vendor),
                                            product_key(a.product))] - SUPERSEDED_AFTER]


class AssetIndex:
    """The `assets` argument of resolve(). Indexes an estate by vendor/product."""

    def __init__(self, assets: Iterable[AssetView], now: datetime | None = None):
        self._assets = [python_interpreter(a) for a in latest_records(assets)]
        self._now = now or datetime.utcnow()
        self._by_vendor: dict[str, list[AssetView]] = {}
        self._by_vp: dict[tuple[str, str], list[AssetView]] = {}
        # Built once: a Chromium advisory has to reach the family across
        # vendors, and rescanning the estate for it per CVE would be the
        # expensive way to ask the same question thousands of times.
        self._chromium: list[AssetView] = []
        # by_product is a pure function of an index that never changes after
        # construction, and a resolve pass asks it the same question for every
        # CVE sharing a vendor and product - thousands of times for Microsoft
        # alone. Without this the partial scan walks the whole vendor footprint
        # each time, which is what turned a resolve into an hour of CPU.
        self._match_cache: dict[tuple[str, str], list[AssetView]] = {}
        # Product alone, ignoring vendor. Only for platform-tagged ranges, where
        # the stream tag is the discriminator - see for_cve.
        self._by_p: dict[str, list[AssetView]] = {}
        self._any_vendor_cache: dict[str, list[AssetView]] = {}
        # Third-party runtime builds by runtime: "php" -> sury's php8.2 rows.
        # Their inventory vendor is "Ubuntu", so NVD's php/php reaches none.
        self._runtimes: dict[str, list[AssetView]] = {}
        # OpenJDK builds the inventory names under their own vendor (Temurin,
        # Azul, OpenLogic...), and Oracle's own named installers.
        self._java_builds: list[AssetView] = []
        self._host_rows: dict[str, AssetView] | None = None
        # short host -> (RPM package names, lower case; RPM row count)
        self._host_pkgs: dict[str, tuple[frozenset, int]] | None = None
        for a in self._assets:
            placed = runtime_release(a.product, a.version)
            if placed:
                self._runtimes.setdefault(placed[0], []).append(a)
            elif not is_distro_build(a) and java_build_version(a.vendor, a.product, a.version):
                self._java_builds.append(a)
            self._by_vendor.setdefault(vendor_key(a.vendor), []).append(a)
            self._by_vp.setdefault((vendor_key(a.vendor), product_key(a.product)), []).append(a)
            self._by_p.setdefault(product_key(a.product), []).append(a)
            if is_chromium_family(a.product):
                self._chromium.append(a)

    def __len__(self) -> int:
        return len(self._assets)

    def hosts_named(self, short_names) -> list[AssetView]:
        """One row per host in this index whose short name is given: how a
        Rapid7 report reaches a host the software inventory lists nothing
        relevant for."""
        if self._host_rows is None:
            self._host_rows = {}
            for a in self._assets:
                self._host_rows.setdefault(_short_host(a.hostname), a)
        return [self._host_rows[h] for h in sorted(short_names) if h in self._host_rows]

    def host_packages(self, hostname: str) -> tuple[frozenset, int]:
        """The RPM packages the inventory lists on a host, by name, lower case
        ("Kernel" is the kernel package, "OpenSSL" openssl), and how many RPM
        rows it holds - for redhat_clears."""
        if self._host_pkgs is None:
            names: dict[str, set] = {}
            rows: dict[str, int] = {}
            for a in self._assets:
                if _RPM_TAG.search(str(a.version or "")):
                    h = _short_host(a.hostname)
                    names.setdefault(h, set()).add(str(a.product or "").lower())
                    rows[h] = rows.get(h, 0) + 1
            self._host_pkgs = {h: (frozenset(n), rows[h]) for h, n in names.items()}
        return self._host_pkgs.get(_short_host(hostname), (frozenset(), 0))

    def _holds_any(self, hostname: str, keys: frozenset[str]) -> bool:
        """Does this host hold any package whose product key is in `keys`?"""
        return any(product_key(n) in keys for n in self.host_packages(hostname)[0])

    def for_cve(self, cve: CveView) -> list[AssetView]:
        """Every asset this advisory could touch: for_cve_split's first half.
        The drawer, reconcile and the audits ask this, so a host Red Hat's
        record clears is gone from all of them alike."""
        return self.for_cve_split(cve)[0]

    def for_cve_split(self, cve: CveView) -> tuple[list[AssetView], list[AssetView]]:
        """(matches, RHEL operating-system entries Red Hat's record clears)."""
        found = self._for_cve_all(cve)
        if not cve.redhat:
            return found, []
        kept: list[AssetView] = []
        cleared: list[AssetView] = []
        for a in found:
            (cleared if redhat_clears(a, cve, self.host_packages(a.hostname)) else kept).append(a)
        return kept, cleared

    def _for_cve_all(self, cve: CveView) -> list[AssetView]:
        """Every asset this advisory could touch, across all the products it names.

        A CVE is filed under one product but routinely describes several: one
        Microsoft advisory covers a dozen Windows SKUs, and looking only under
        the filed name left 36,255 host/CVE pairs where the console flagged a
        host and we held no entry for the product on it.

        Safe because it only WIDENS which assets are considered, never which
        evidence is applied to them - see evidence_for(), where each asset is
        scoped back to the ranges describing its own product.
        """
        seen: dict[int, AssetView] = {}
        for vendor, product in cve_products(cve):
            for asset in self.by_product(vendor, product):
                seen.setdefault(id(asset), asset)

        # A platform-tagged range is matched on product alone, across vendors.
        #
        # The estate calls an RPM's vendor "Linux" - that is what the console's
        # software inventory reports - while Red Hat's own advisory says "Red
        # Hat". vendor_key("Linux") != vendor_key("Red Hat"), so every RHSA
        # reached exactly nothing, which is why the feed had been running for
        # weeks without touching a single host.
        #
        # Dropping the vendor is safe HERE and nowhere else, because `platform`
        # is a far tighter discriminator than a vendor name: the range only
        # applies to a build whose version carries that stream tag, so a
        # Kernel/el9 range can only ever reach an el9 kernel. _platform_ok
        # enforces that when the comparison happens.
        for rng in (cve.affected_ranges or []):
            if not rng.get("platform") or not rng.get("product"):
                continue
            for asset in self.by_product_any_vendor(rng["product"]):
                if _platform_ok(asset, rng["platform"]):
                    seen.setdefault(id(asset), asset)

        # A third-party build of a runtime NVD records under its own name:
        # deb.sury.org's php8.2 for NVD's php/php (see _as_upstream).
        for rng in (cve.affected_ranges or []):
            if rng.get("platform") or rng.get("target_sw"):
                continue
            for asset in self._runtimes.get(product_key(rng.get("product")), ()):
                seen.setdefault(id(asset), asset)
        # An OpenJDK build (Temurin, Azul...) for a CVE in Oracle's Java SE
        # (reaches_java_builds), judged at its Java SE version (_as_java_se).
        if reaches_java_builds(cve):
            for asset in self._java_builds:
                seen.setdefault(id(asset), asset)
        # A server's tools without the server (COMPANION_OF), however they were
        # reached: by a platform range, or by the filed name widening from
        # "apache2" to "apache2-utils".
        return [a for a in seen.values()
                if (server := COMPANION_OF.get(product_key(a.product))) is None
                or self._holds_any(a.hostname, server)]

    def by_product_any_vendor(self, product: str | None) -> list[AssetView]:
        """Assets running this product, whoever the inventory says ships it.

        Deliberately narrow in use: only for_cve calls it, only for a range
        carrying a platform tag. An exact product-key hit only - no partial
        widening - because without a vendor to bound it, a loose name match
        would reach much too far.
        """
        pk = product_key(product)
        if not pk:
            return []
        cached = self._any_vendor_cache.get(pk)
        if cached is None:
            cached = self._by_p.get(pk, [])
            self._any_vendor_cache[pk] = cached
        return cached

    def by_product(self, vendor: str | None, product: str | None) -> list[AssetView]:
        """Assets running this vendor+product.

        Falls back to the whole vendor footprint when the product name does not
        line up, because a vendor-level match is still a real match - it just
        cannot resolve a version, which is exactly PRESENT_VERSION_UNKNOWN.
        """
        vk, pk = vendor_key(vendor), product_key(product)
        if not vk:
            return []
        cached = self._match_cache.get((vk, pk))
        if cached is not None:
            return cached
        exact = self._by_vp.get((vk, pk), [])
        if not pk:
            self._match_cache[(vk, pk)] = exact
            return exact

        # Union, not "exact wins". Returning early on an exact match hid every
        # near-name variant behind it: the estate carries Apache "Log4j" 1.2.x
        # AND "Log4j Core" 2.x, so an exact hit on "log4j" answered with the
        # harmless 1.2 rows and Log4Shell read CONFIRMED_ABSENT while vulnerable
        # 2.8/2.13 builds sat on the same hosts. Same shape for kernel vs
        # kernel-core. products_match is the gate either way, so this widens
        # what is considered without widening what counts as a match.
        partial = [
            a for a in self._by_vendor.get(vk, [])
            if products_match(product, a.product) and not _subpackage_of(product, a)
        ]

        # A Chromium advisory reaches the whole family, whoever ships it. Chrome
        # sits under vendor "google" and Edge under "microsoft", so this looks
        # across vendors - the engine is the thing being judged, not the badge.
        # The engine's own advisories only: an Edge-only flaw Microsoft numbers
        # (CVE-2026-62828, Edge for Android) is not in Chrome or Brave, and
        # reaching them held 606 corporate hosts at "version unknown" on it.
        siblings: list[AssetView] = []
        if is_chromium_engine(product):
            siblings = self._chromium

        matched = list(dict.fromkeys([*exact, *partial, *siblings]))
        self._match_cache[(vk, pk)] = matched
        return matched

    def by_vendor(self, vendor: str | None) -> list[AssetView]:
        return self._by_vendor.get(vendor_key(vendor), [])

    def scan_is_stale(self, vendor: str | None, max_age_hours: int = DEFAULT_STALE_HOURS) -> bool:
        """True when this vendor's footprint has no recent, usable scan.

        An estate we hold no assets for is not "stale" - there is nothing to
        scan. Staleness is a statement about hosts we know exist.
        """
        hosts = self.by_vendor(vendor)
        if not hosts:
            return False
        cutoff = self._now - timedelta(hours=max_age_hours)
        fresh = [
            h for h in hosts
            if h.last_scanned_at is not None and h.last_scanned_at >= cutoff
            and _is_covered(h)
        ]
        return not fresh

    def covered_count(self, vendor: str | None = None) -> int:
        """Hosts we could actually have detected something on.

        Counted over distinct hostnames.
        """
        pool = self.by_vendor(vendor) if vendor else self._assets
        return hosts(a for a in pool if _is_covered(a))

    def uncovered_count(self) -> int:
        """Hosts where nothing looked. A host counts as covered if ANY of its
        rows is, so this is not simply the complement of covered_count."""
        covered = {a.hostname for a in self._assets if _is_covered(a)}
        return len({a.hostname for a in self._assets} - covered)


@dataclass
class CoverageIndex:
    """The `coverage` argument. Can the toolset fingerprint this product at all?

    Rows are (vendor, product, can_fingerprint, scanner). A product of "*" is
    the vendor default, used when no exact product row exists. Coverage is
    deliberately per-product: a scanner that enumerates RHEL kernels does not
    thereby enumerate every RPM Red Hat ships, and treating vendor-level
    coverage as product-level coverage is how a false negative gets made.
    """

    rows: Sequence[tuple[str, str, bool, str | None]] = field(default_factory=list)
    DEFAULT = "*"

    def __post_init__(self) -> None:
        self._vp: dict[tuple[str, str], tuple[bool, str | None]] = {}
        self._v: dict[str, tuple[bool, str | None]] = {}
        for vendor, product, can, scanner in self.rows:
            if product == self.DEFAULT:
                self._v[vendor_key(vendor)] = (can, scanner)
            else:
                self._vp[(vendor_key(vendor), product_key(product))] = (can, scanner)

    def _lookup(self, vendor: str | None, product: str | None):
        vk, pk = vendor_key(vendor), product_key(product)
        hit = self._vp.get((vk, pk))
        if hit is not None:
            return hit
        return self._v.get(vk)

    def can_fingerprint(self, vendor: str | None, product: str | None) -> bool:
        hit = self._lookup(vendor, product)
        # Unknown to the coverage table means unknown to the scanner.
        return bool(hit[0]) if hit else False

    def scanner_for(self, vendor: str | None, product: str | None) -> str | None:
        hit = self._lookup(vendor, product)
        return hit[1] if hit else None


# ---------------------------------------------------------------- the resolver


def resolve(
    cve: CveView,
    assets: AssetIndex,
    coverage: CoverageIndex,
    stale_hours: int = DEFAULT_STALE_HOURS,
    reports=None,
    runtimes=None,
) -> tuple[Confidence, dict]:
    """Return (state, evidence). Evidence is shown verbatim in the UI drawer.

    `reports` (app/core/scanner_reports.py) is what Rapid7's own checks found.
    It decides only the hosts this function could not: see _rapid7_settles,
    and those where it finds the CVE in other software: _add_rapid7_elsewhere.
    `runtimes` (app/core/eol.RuntimeSupport) is which runtime releases upstream
    has stopped fixing: see _note_unsupported. Neither ever clears a host."""
    matches, cleared = assets.for_cve_split(cve)
    versioned = [a for a in matches if a.version and not is_linux_os_entry(a)]
    decided = _packages_decide([(a, _asset_verdict(a, cve)) for a in versioned])
    state, evidence = _resolve(cve, assets, coverage, stale_hours, reports, runtimes, matches,
                               decided, cleared)
    if cleared and evidence.get("decided_by") != "redhat_packages":
        evidence = {**evidence, "hosts_cleared_by_redhat": hosts(cleared),
                    "redhat_packages": redhat_packages_label(cve.redhat)}
    if (state is Confidence.PRESENT_VERSION_UNKNOWN and evidence.get("os_entry_only")
            and cve.redhat):
        unfixed = redhat_unfixed(cve.redhat, {m for a in matches if (m := _rhel_major(a))})
        if unfixed:
            evidence = {**evidence, "redhat_unfixed": unfixed}
    return _add_rapid7_elsewhere(state, evidence, cve, assets, matches, decided, reports)


def _cleared_by_redhat(cve: CveView, cleared: list[AssetView]) -> tuple[Confidence, dict]:
    """CONFIRMED_ABSENT: every host the CVE reached was a RHEL operating-system
    entry, and Red Hat's record shows none of them holds a package it is in."""
    record = cve.redhat or {}
    releases = sorted({f"{display_name(a.vendor, a.product) or a.product} {a.version}"
                       for a in cleared})
    named = redhat_packages_label(record)
    evidence = {
        "hosts_with_coverage": hosts(cleared),
        "affected_builds_found": 0,
        "scanner": "software inventory (package list), against Red Hat's record",
        "decided_by": "redhat_packages",
        "redhat_packages": named or "none listed",
        "redhat_checked": str(record.get("checked") or "")[:10],
        "rhel_releases": ", ".join(releases[:4]),
        "note": "None of these RHEL hosts has a package Red Hat lists for this CVE",
    }
    if all(st.get("state") == "Not affected" for st in record.get("states") or []):
        evidence["redhat_rhel_not_affected"] = "yes"
    return Confidence.CONFIRMED_ABSENT, evidence


def _resolve(cve, assets, coverage, stale_hours, reports, runtimes, matches, decided,
             cleared=()):
    can_see = coverage.can_fingerprint(cve.vendor, cve.product)

    if not matches:
        settled = _rapid7_only(cve, assets, reports)
        if settled:
            return settled
        if cleared:
            return _cleared_by_redhat(cve, list(cleared))
        if not can_see:
            # We would not find this even if it were here. Absence of evidence.
            return Confidence.OUTSIDE_TOOLSET, {
                "asset_matches": 0,
                "fingerprint_coverage": "none",
                "vendor_in_estate": "yes" if assets.by_vendor(cve.vendor) else "no",
                "note": "Scanner cannot identify this product; zero is not a negative result",
            }
        if assets.scan_is_stale(cve.vendor, max_age_hours=stale_hours):
            return Confidence.NOT_SCANNED, {
                "asset_matches": 0,
                "scan_age": "stale",
                "vendor_hosts_in_estate": hosts(assets.by_vendor(cve.vendor)),
                "hosts_scanned_within_window": 0,
                "window_hours": stale_hours,
                "note": "Hosts exist for this vendor but none carry a recent credentialed scan",
            }
        # We looked, with coverage, and found nothing. A real negative.
        covered = assets.covered_count(cve.vendor) or assets.covered_count()
        return Confidence.CONFIRMED_ABSENT, {
            "hosts_with_coverage": covered,
            "affected_builds_found": 0,
            "scanner": coverage.scanner_for(cve.vendor, cve.product) or "credentialed scan",
            "scan_age": f"under {stale_hours}h",
        }

    # A Linux host's OS entry carries a release number, not a build: it is
    # matched (the host does run the product) but decides nothing (`decided`
    # is taken from versioned rows only, in resolve).
    # Every host's verdict, an unversioned row counting as "cannot tell".
    unversioned = [(a, None) for a in matches if not (a.version and not is_linux_os_entry(a))]

    state, evidence = _judge(cve, matches, decided, unversioned, reports)
    _note_unnamed(state, evidence, cve, decided + unversioned, reports)
    _note_unsupported(evidence, decided + unversioned, runtimes)
    return _add_rapid7_unlisted(state, evidence, cve, assets, matches, reports)


def _add_rapid7_unlisted(state, evidence, cve, assets, matches, reports):
    """Count the hosts Rapid7 reports this CVE on where the inventory lists no
    row for the product at all - the same evidence as _rapid7_only, for a CVE
    the inventory does see elsewhere.

    Rapid7 reports Office's CVE-2026-64907 on three hosts; one has an Office
    row, two have none. The board said 4, three of them Office 2019 installs
    called vulnerable by an "every version" entry nobody could check; without
    those it said 1. The two are affected on Rapid7's word, said
    as such."""
    if reports is None:
        return state, evidence
    listed = {_short_host(a.hostname) for a in matches}
    unlisted = assets.hosts_named(reports.hosts_reporting(cve) - listed)
    if not unlisted:
        return state, evidence
    evidence = {**evidence, "rapid7_hosts_without_inventory_row": len(unlisted),
                "rapid7_as_of": reports.as_of_text}
    if state is not Confidence.VULNERABLE:
        state = Confidence.VULNERABLE
        evidence.update({"decided_by": "rapid7", "rapid7_reported_hosts": 0})
    return state, evidence


def rapid7_counted(cve, matches, decided, reports) -> set[str]:
    """Short names of the hosts a finding already counts as affected: a
    version below the fix, Rapid7's report where the version could not be
    compared, and Rapid7's report where the inventory lists no row for the
    product. The drawer's "affected" list is the same set."""
    listed = {_short_host(a.hostname) for a in matches}
    counted = {_short_host(a.hostname) for a, verdict in decided if verdict is True}
    if reports is None:
        return counted
    unversioned = [(a, None) for a in matches if not (a.version and not is_linux_os_entry(a))]
    counted |= {_short_host(h) for h in undecided_hosts(decided + unversioned)
                if reports.reported(h, cve)}
    return counted | (reports.hosts_reporting(cve) - listed)


def _add_rapid7_elsewhere(state, evidence, cve, assets, matches, decided, reports):
    """Count the hosts Rapid7 reports this CVE on under another product's
    check (scanner_reports.elsewhere), where nothing else counted them.

    Node2Shell (CVE-2026-111497) is a flaw in Brotli, and the board counted
    the 68 Linux hosts with a libbrotli package below their distribution's
    fix. Rapid7 reports it on 67 more - in Node.js on 55, in Visual Studio on
    12 - and the row said "Rapid7's own check reports it on none of them".
A host the version comparison cleared is counted too: the
    copy Rapid7 found is not the package we compared. Rapid7's silence still
    decides nothing."""
    if reports is None:
        return state, evidence
    where = reports.elsewhere(cve)
    if not where:
        return state, evidence
    counted = rapid7_counted(cve, matches, decided, reports)
    extra = {_short_host(a.hostname) for a in assets.hosts_named(where)} - counted
    if not extra:
        return state, evidence
    evidence = {**evidence, "rapid7_elsewhere_hosts": len(extra),
                "rapid7_elsewhere": reports.elsewhere_summary(cve, extra),
                "rapid7_as_of": reports.as_of_text}
    if state is not Confidence.VULNERABLE:
        # The hosts the comparison could not decide stay undecided, and the
        # row says so: CVE-2026-50324 read "present, version unknown" on 701
        # Windows hosts, and "vulnerable, 37" alone would hide the other 664.
        unversioned = [(a, None) for a in matches if not (a.version and not is_linux_os_entry(a))]
        left = {_short_host(h) for h in undecided_hosts(decided + unversioned)} - extra - counted
        if left:
            evidence["version_not_comparable_hosts_left"] = len(left)
        state = Confidence.VULNERABLE
        evidence.setdefault("rapid7_reported_hosts", 0)
        evidence["decided_by"] = "rapid7"
    return state, evidence


def _judge(cve, matches, decided, unversioned, reports) -> tuple[Confidence, dict]:
    """The state, from per-row verdicts already taken."""
    if not decided:
        settled = _rapid7_settles(cve, matches, unversioned, reports)
        if settled:
            return settled
        evidence = {
            "product_family_matches": hosts(matches),
            "package_rows": len(matches),
            "version_resolved": 0,
            "note": "Product is present but no build string was captured for any host",
        }
        # Only the operating system's own entry: CVE-2025-31277 read "Apple
        # Safari is present on 28 hosts" for RHEL servers whose one related
        # row is "Enterprise Linux 9.6". No package is listed.
        if matches and all(is_linux_os_entry(a) for a in matches):
            evidence["os_entry_only"] = ", ".join(sorted(
                {f"{display_name(a.vendor, a.product) or a.product} {a.version}" for a in matches})[:4])
            evidence["note"] = "Only the operating system's own entry matches; no package is listed"
        return Confidence.PRESENT_VERSION_UNKNOWN, evidence

    versioned = [a for a, _ in decided]
    vulnerable = [a for a, verdict in decided if verdict is True]
    undecidable = [a for a, verdict in decided if verdict is None]

    if vulnerable:
        fixed, source = _fixes_applied(vulnerable, cve)
        evidence = {
            "product_family_matches": hosts(matches),
            "version_resolved_below_fixed": hosts(vulnerable),
            "package_rows": len(matches),
            "package_rows_below_fixed": len(vulnerable),
            **_by_product(vulnerable),
            "fixed_versions": fixed,
            "fix_source": source,
            "sites_affected": ", ".join(sorted({a.site for a in vulnerable})),
            "cvss": cve.cvss_score if cve.cvss_score is not None else "not scored",
            **_cvss_by(cve),
        }
        evidence.update(_matched_product(vulnerable, matches, cve))
        # The host drawer lists Rapid7's reports on hosts the comparison could
        # not decide as affected too, so the row counts them as well, apart
        # (the drawer showed more affected hosts than the row).
        if reports is not None:
            found = [h for h in undecided_hosts(decided + unversioned)
                     if reports.reported(h, cve)]
            if found:
                evidence["rapid7_reported_hosts"] = len(found)
                evidence["rapid7_as_of"] = reports.as_of_text
            evidence.update(_rapid7_agreement(vulnerable, cve, reports))
        return Confidence.VULNERABLE, evidence
    settled = _rapid7_settles(cve, matches, decided + unversioned, reports)
    if settled:
        return settled

    if undecidable:
        # Hosts are present and versioned, but nothing published lets us compare.
        # That is an unknown, not a clean bill of health.
        return Confidence.PRESENT_VERSION_UNKNOWN, {
            "product_family_matches": hosts(matches),
            "version_resolved": hosts(versioned),
            "package_rows": len(matches),
            # Hosts with at least one row we could compare - NOT versioned
            # minus undecidable, which double-counts a host holding both.
            "comparable_against_published_data": hosts(
                a for a, verdict in decided if verdict is not None),
            # Builds a distribution packaged with no advisory of its own for
            # them (is_distro_build): the version IS known, so "capture the
            # build string" would be the wrong thing to tell anyone.
            "distro_builds_without_advisory": hosts(
                a for a, verdict in decided if verdict is None and is_distro_build(a)
                and not is_third_party_build(a.version)),
            "note": (
                "This runtime ships bundled inside other applications, so the "
                "software inventory does not enumerate every copy on a host"
                if is_embedded_runtime(cve.product) else
                "No fixed version or affected range published for these release lines"
            ),
        }

    return Confidence.CONFIRMED_ABSENT, {
        "product_family_matches": hosts(matches),
        "version_resolved": hosts(versioned),
        "package_rows": len(matches),
        "all_outside_affected_set": True,
        "fixed_versions": ", ".join(cve.fixed_versions or []) or "affected set enumerated",
    }


def _cvss_by(cve) -> dict:
    """Who scored it, where it was not the CVE record: shown in the drawer
    beside the score, so a Red Hat 9.8 is never read as NVD's."""
    return {"cvss_scored_by": cve.cvss_source} if getattr(cve, "cvss_source", None) else {}


# What a Chromium advisory's hosts are called when Edge or Brave is among them
# (_matched_product).
CHROMIUM_HOSTS = "Chromium-based browser"

# Vendors whose advisories name their own build of someone else's product.
_DISTRIBUTIONS = {vendor_key(v) for v in ("Amazon", "Red Hat", "Ubuntu", "Debian", "SUSE",
                                          "Rocky Linux", "AlmaLinux", "Oracle Linux")}


def _matched_product(vulnerable, matches, cve) -> dict:
    """The product the affected hosts run, where it is not the one the CVE is
    filed under: CVE-2024-6387 (regreSSHion) is filed under Apple macOS, and
    its why text read "4 of 68 Apple macOS hosts" for OpenSSH on Rocky Linux;
    CVE-2023-41993's Oracle Java hosts read as macOS ones. One
    product only - several are the by-product line's to list.

    Where the affected hosts run several, the one EVERY affected host runs is
    named: the Linux kernel TCP flaw (CVE-2026-98432) is filed under an Amazon
    "Bpftool6.12" build, and its hosts run "Linux Kernel" (26) and "Linux
    python3-perf" (1, also a kernel host), so the text read "26 Amazon
    Bpftool6.12 hosts". Where no one product covers them all,
    nothing is named - "N of M X hosts" must never count hosts X is not on.

    A distribution's build of the same product is renamed too, but only to that
    product and only where no host drops out of the count: once the collector
    filed that flaw under Amazon's "Kernel6.12" advisory, "Kernel" matched the
    hosts' "Linux Kernel" by product alone and the text read "26 of 27 Amazon
    Kernel6.12 hosts" for Red Hat and Amazon kernels alike. Any
    wider and "17 of 35 Red Hat OpenSSL hosts" became "17 of 17", and Red Hat
    kernels read as python3-perf ones.

    A Chromium advisory reaches Edge and Brave too (AssetIndex.by_product), so
    its count is every Chromium browser's hosts: Chrome 157's text read "706 of
    731 Google Chrome hosts" over Edge 580 and Chrome 528. Where
    the affected hosts run a sibling, they are named as the family."""
    same = [a for a in vulnerable if products_match(a.product, cve.product)]
    if same and any(_is_chromium_sibling(a, cve) for a in vulnerable):
        return {"affected_product": CHROMIUM_HOSTS, "affected_product_hosts": hosts(matches)}
    distro_build = vendor_key(cve.vendor) in _DISTRIBUTIONS
    if same and not (distro_build and all(vendor_key(a.vendor) != vendor_key(cve.vendor)
                                          for a in same)):
        return {}

    def name_of(a):
        return display_name(a.vendor, a.product) or a.product

    on: dict[str, set] = {}
    product_of: dict[str, str] = {}
    for a in vulnerable:
        on.setdefault(name_of(a), set()).add(_short_host(a.hostname))
        product_of.setdefault(name_of(a), a.product)
    every = set().union(*on.values())
    running = {n: hosts(a for a in matches if name_of(a) == n) for n in on}
    candidates = on.items()
    if same:
        family = hosts(matches)
        candidates = [(n, hs) for n, hs in candidates
                      if products_match(product_of[n], cve.product) and running[n] >= family]
    covering = sorted((n for n, hs in candidates if hs == every),
                      key=lambda n: (-running[n], n.lower(), n))
    if not covering:
        return {}
    name = covering[0]
    return {"affected_product": name, "affected_product_hosts": running[name]}


_HOST_RANK = {True: 2, None: 1, False: 0}


def _not_cleared_hosts(verdicts) -> set[str]:
    """Hosts whose worst verdict is affected or "cannot tell"."""
    worst: dict[str, int] = {}
    for asset, verdict in verdicts:
        key = _short_host(asset.hostname)
        worst[key] = max(worst.get(key, 0), _HOST_RANK[verdict])
    return {h for h, rank in worst.items() if rank}


def undecided_hosts(verdicts) -> list[str]:
    """Hosts whose worst verdict is "cannot tell": no row of theirs below a
    fix, and at least one that could not be compared. A host with a patched
    and an unversioned copy is undecided, never clear."""
    worst: dict[str, bool | None] = {}
    named: dict[str, str] = {}
    for asset, verdict in verdicts:
        key = _short_host(asset.hostname)      # one machine, however spelled
        named.setdefault(key, asset.hostname)
        current = worst.get(key, False)
        if key not in worst or _HOST_RANK[verdict] > _HOST_RANK[current]:
            worst[key] = verdict
    return [named[k] for k, v in worst.items() if v is None]


def _rapid7_settles(cve, matches, verdicts, reports) -> tuple[Confidence, dict] | None:
    """VULNERABLE, labelled as Rapid7's, when Rapid7's own check reports this
    CVE on a host the version comparison could not decide.

    Only undecided hosts: a host the dashboard decided keeps its verdict, so a
    Rapid7 report never overrides a version match and the reconcile
    cross-check still compares two independent judgements. Never a negative:
    Rapid7 reports what it finds, so its silence decides nothing."""
    if reports is None:
        return None
    undecided = undecided_hosts(verdicts)
    if not undecided:
        return None
    named = {a.hostname: a for a in matches}
    found = [h for h in undecided if reports.reported(h, cve)]
    if not found:
        return None
    return Confidence.VULNERABLE, {
        "product_family_matches": hosts(matches),
        "decided_by": "rapid7",
        "rapid7_reported_hosts": len(found),
        "version_not_comparable_hosts": len(undecided),
        "rapid7_as_of": reports.as_of_text,
        "package_rows": len(matches),
        "sites_affected": ", ".join(sorted({named[h].site for h in found})),
        "cvss": cve.cvss_score if cve.cvss_score is not None else "not scored",
        **_cvss_by(cve),
    }


def _note_unnamed(state: Confidence, evidence: dict, cve, verdicts, reports) -> None:
    """Say so where Rapid7 found this CVE on more hosts than it names.

    The sweep keeps SWEEP_HOST_CAP host names per check beside the true count. A host the
    version comparison could not decide, and that Rapid7 did not name, may be
    one of the rest - so a count of affected hosts is then a floor, short by at
    most the smaller of those hosts and the hosts Rapid7 left unnamed. Nothing
    is added where every undecided host is already counted, or none is left."""
    if reports is None:
        return
    unnamed = reports.unnamed(cve)
    if not unnamed:
        return
    undecided = undecided_hosts(verdicts)
    left = [h for h in undecided if not reports.reported(h, cve)]
    if not left:
        return
    named, total = unnamed
    evidence["rapid7_hosts_in_all"] = total
    evidence["rapid7_hosts_named"] = named
    evidence["rapid7_unnamed_here_at_most"] = min(len(left), total - named)
    if state is Confidence.VULNERABLE:
        evidence["count_is_a_floor"] = True


def _note_unsupported(evidence: dict, verdicts, runtimes) -> None:
    """Say which hosts not cleared run a runtime release upstream stopped fixing.

    demo-file-03 and -05 serve PHP 7.4 through Apache from deb.sury.org; the
    board said "version unknown" for PHP2Shell, true but far too quiet for a
    release with no upstream fixes since 2022. It changes no
    verdict. Where NVD's ranges reach the release the host is affected and
    this says why upgrading is the only fix; where nothing decides it the host
    stays undecided - and is named for what it is."""
    if runtimes is None:
        return
    open_hosts = _not_cleared_hosts(verdicts)
    ended: dict[str, set] = {}
    for asset, verdict in verdicts:
        if verdict is not False and _short_host(asset.hostname) in open_hosts:
            release = runtimes.ended(asset.product, asset.version)
            if release:
                ended.setdefault(_short_host(asset.hostname), set()).add(release)
    if not ended:
        return
    releases = sorted({r for rs in ended.values() for r in rs})
    evidence["hosts_on_unsupported_release"] = len(ended)
    evidence["unsupported_releases"] = ", ".join(
        f"{name} (upstream support ended {when})" if when else name for name, when in releases)


def _rapid7_agreement(vulnerable: list[AssetView], cve: CveView, reports) -> dict:
    """Of the hosts the version comparison found, how many Rapid7's own check
    reports too - and of the rest, how many run a third party's build, which
    Rapid7 has no check for. PHP2Shell's 6 hosts read as one number: 2 were
    Windows PHP Rapid7 also reports, 4 deb.sury.org builds it does not.
"""
    below: dict[str, list[AssetView]] = {}
    for a in vulnerable:
        below.setdefault(_short_host(a.hostname), []).append(a)
    # A report under another product's name agrees too: Rapid7 calls Cisco
    # Secure Client "cisco-anyconnect", and CVE-2026-76462's 429 hosts read
    # "Rapid7's own check reports it on none of them" beside 369 reports.
    where = reports.elsewhere(cve)
    agree = {h for h, rows in below.items() if h in where or reports.reported(rows[0].hostname, cve)}
    out = {"rapid7_also_reports": len(agree)}
    repos: dict[str, str] = {}
    for h, rows in below.items():
        repo = next((r for r in (third_party_repository(a.version) for a in rows) if r), None)
        if repo and h not in agree:
            repos[h] = repo
    if repos:
        out["version_only_third_party"] = len(repos)
        out["third_party_repository"] = ", ".join(sorted(set(repos.values())))
    return out


def _by_product(vulnerable: list[AssetView]) -> dict:
    """Hosts per product, where one CVE's affected hosts run several.

    HTTP/2 Rapid Reset (CVE-2023-44487) is filed under Tomcat and also reaches
    .NET, ASP.NET, Visual Studio and Jenkins; the row said "Apache Tomcat" over
    all of them.

    Group related packages by runtime or the matching package name prefix."""
    names = {(vendor_key(a.vendor), str(a.product or "?").strip().lower()) for a in vulnerable}
    root: dict[tuple, tuple] = {}
    for v, p in names:
        runtime = runtime_name(p)
        if runtime:
            root[(v, p)] = ("", runtime)
            continue
        owners = [q for w, q in names if w == v and p.startswith(q + "-")]
        root[(v, p)] = (v, min(owners, key=len)) if owners else (v, p)
    # One source package's binaries under names with no common root are one
    # product too: sssd ships libsss_idmap and sssd-client, samba libwbclient
    # and samba-common. CVE-2026-12610's line read eight sssd "products" over
    # the same five hosts.
    builds: dict[tuple, dict[str, set]] = {}
    for a in vulnerable:
        family = root[(vendor_key(a.vendor), str(a.product or "?").strip().lower())]
        builds.setdefault(family, {}).setdefault(_short_host(a.hostname), set()).add(
            str(a.version or ""))
    owner = _merge_siblings(builds)
    members: dict[tuple, set] = {}
    for family, head in owner.items():
        members.setdefault(head, set()).add(family[1])
    per: dict[tuple, set] = {}
    label: dict[tuple, str] = {}
    for a in vulnerable:
        key = (vendor_key(a.vendor), str(a.product or "?").strip().lower())
        family = owner[root[key]]
        if family[0] == "" and family[1] in RUNTIME_NAMES:
            label[family] = RUNTIME_NAMES[family[1]]
        elif len(members[family]) > 1:
            label[family] = display_name(a.vendor, _source_name(members[family]))
        elif key == family or family not in label:
            label[family] = display_name(a.vendor, a.product) or a.product or "?"
        per.setdefault(family, set()).add(_short_host(a.hostname))
    # Two families with one name are one product to the reader: Brotli's line
    # read "Node.js 68, ..., Node.js 1" over "Node.js" and "Node.js LTS" rows.
    by_label: dict[str, set] = {}
    for family, hs in per.items():
        by_label.setdefault(label[family], set()).update(hs)
    if len(by_label) < 2:
        return {}
    # Ties alphabetically, whatever the case: a package keeps its lowercase
    # name now, and "Linux Kernel" took the last place from "Linux buildah".
    ranked = sorted(by_label.items(), key=lambda kv: (-len(kv[1]), kv[0].lower(), kv[0]))
    return {"affected_hosts_by_product": ", ".join(f"{name} {len(hs)}" for name, hs in ranked[:8])}


def _merge_siblings(builds: dict[tuple, dict[str, set]]) -> dict[tuple, tuple]:
    """family -> the family it is one product with.

    `builds` holds each family's installed versions per host. Only a
    distribution's packages merge, and only within one vendor; the family on
    most hosts heads its group. Never the kernel's: python3-perf and bpftool
    are built from its source, and a kernel CVE is decided apart from them
    (kernel_userspace), so "By product" keeps them apart too."""
    families = sorted(builds, key=lambda f: (-len(builds[f]), f))
    owner = {f: f for f in families}

    def merges(f):
        return (f[0] in PACKAGE_VENDORS and owner[f] == f and f[1] != "kernel"
                and not f[1].startswith("kernel-") and not kernel_userspace(f[1]))

    for i, head in enumerate(families):
        if not merges(head):
            continue
        for other in families[i + 1:]:
            if merges(other) and other[0] == head[0] and _same_build(builds[head], builds[other]):
                owner[other] = head
    return owner


def _same_build(a: dict[str, set], b: dict[str, set]) -> bool:
    """Whether two packages are binaries of one source package build.

    Each maps host -> the version strings installed there, e.g.
    {"host1": {"2.9.4-6.el9_4.1"}}. A kernel host can hold several at once.

    Strict, because a wrong merge hides a product and a missed one only lists
    it: the same builds on every host both are on, more than one host where
    each is on more than one, and every build with its release ("-6.el9_4.1"),
    which two unrelated packages do not share by chance."""
    shared = a.keys() & b.keys()
    if len(shared) < min(2, len(a), len(b)):
        return False
    return all(a[h] == b[h] and all(v and "-" in v for v in a[h]) for h in shared)


def _source_name(names: set[str]) -> str:
    """The name a group of sibling packages is known by: the first word most of
    them share ("sssd" for sssd-client, sssd-common, sssd-kcm), or else the
    shortest name ("libxml2" beside python3-libxml2). Split at "-" only:
    "libsss_idmap" names no family. Ties go to the shorter, then the first
    alphabetically, so the label never depends on set order."""
    words = Counter(n.split("-", 1)[0] for n in names)
    word, n = min(words.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))
    return word if n > 1 else min(names, key=lambda x: (len(x), x))


# A condition an advisory states for the flaw to be reachable at all, which
# the inventory cannot see. Said in the action, never used to clear a host:
# that a setting is off by default is not evidence it is off here.
PRECONDITIONS = {
    "CVE-2023-44487": "Tomcat is affected only where HTTP/2 is enabled on a connector "
                      "(off by default); check server.xml for an UpgradeProtocol "
                      "Http2Protocol element.",
}


def _rapid7_only(cve, assets: AssetIndex, reports) -> tuple[Confidence, dict] | None:
    """VULNERABLE, labelled as Rapid7's, for a CVE whose product the software
    inventory does not list at all but Rapid7's own check reports on hosts in
    this plane.

    Windows components such as Defender's Malware Protection Engine may have
    scanner findings without a matching software row. A missing scanner
    finding provides no evidence either way."""
    if reports is None:
        return None
    found = assets.hosts_named(reports.hosts_reporting(cve))
    if not found:
        return None
    evidence = {
        "decided_by": "rapid7",
        "inventory_lists_product": "no",
        # What Rapid7's check calls the product: the label, where NVD's filing
        # names something else (scanner_reports.rapid7_label).
        "rapid7_product": reports.label_for(cve),
        "rapid7_reported_hosts": len(found),
        "rapid7_as_of": reports.as_of_text,
        "sites_affected": ", ".join(sorted({a.site for a in found if a.site})),
        "cvss": cve.cvss_score if cve.cvss_score is not None else "not scored",
        **_cvss_by(cve),
    }
    unnamed = reports.unnamed(cve)
    if unnamed:
        named, total = unnamed
        evidence.update({"rapid7_hosts_in_all": total, "rapid7_hosts_named": named,
                         "rapid7_unnamed_here_at_most": total - named,
                         "count_is_a_floor": True})
    return Confidence.VULNERABLE, evidence


# ---------------------------------------------------------------- reporting


def _fixes_applied(vulnerable: list[AssetView], cve: CveView) -> tuple[str, str]:
    """The fixes the vulnerable hosts were actually measured against, and whose.

    It used to be the CVE's upstream list whatever had decided: CVE-2026-52935
    was found on 29 RHEL 10.2 hosts by RED HAT's el10 fix, 6.12.0-211.67.1,
    while the drawer and the AI said "below the fixed release (5.10.259,
    5.15.210, ...)" and "upgrade to" those - versions no RHEL host will ever
    carry. Returns (text, "distribution" | "upstream" | "mixed"
    | "listed"): "listed" when no fix is published but the vendor enumerates
    the affected releases and the host runs one of them (Cisco's CSAF).
    """
    by_source: dict[str, set[str]] = {}
    upstream: set[str] = set()
    listed: dict[str, set[str]] = {}
    for a in vulnerable:
        packaged = _as_upstream(a)
        a = packaged if packaged is not a else _as_java_se(a, cve)
        fixed, ranges = evidence_for(a, cve)
        if not (fixed or cve.fixed_versions):
            for r in ranges or []:
                if r.get("version") and compare(a.version, r["version"]) == 0:
                    # Whose list: Cisco's own advisory, or NVD's record.
                    whose = "Cisco's advisory" if r.get("source") == "cisco_csaf" else "NVD"
                    listed.setdefault(whose, set()).add(str(r["version"]))
        distro = [r for r in ranges or [] if _is_distro_range(r) and r.get("end_excluding")]
        if distro:
            for r in _clearing_fixes(a, distro):
                by_source.setdefault(_fix_source(r), set()).add(str(r["end_excluding"]))
        else:
            # No fix list on the record, but the ranges end at one: CVE-2023-44487
            # read "below the fixed release (not published)" over Apache's own
            # 8.5.94 / 9.0.81 / 10.1.14.
            # Where a range ends at its LAST AFFECTED release instead, say so:
            # Tomcat's Rapid Reset ranges end at 8.5.93 / 9.0.80 / 10.1.13, and
            # 86 product-plane hosts read "upgrade to not published".
            # The CVE's own fix list is the FILED product's: macOS 14.0 is no
            # fix for the Oracle Java hosts CVE-2023-41993 counts. Oracle names the last affected update on each line, so
            # the fix is the one after it. A host ON the named update is
            # said as listed, above.
            own = cve.fixed_versions if products_match(a.product, cve.product) else None
            upstream.update(str(v) for v in (fixed or own or [
                r["end_excluding"] for r in ranges or [] if r.get("end_excluding")] or [
                f"after {r['end_including']}" for r in ranges or [] if r.get("end_including")] or [
                f"after {r['version']}" for r in ranges or []
                if vendor_key(r.get("vendor")) == "oracle" and r.get("version")
                and compare(a.version, r["version"]) not in (None, 0)
                and _release_prefix(a.version) == _release_prefix(r["version"])]))
    parts = [f"{label}: {', '.join(sorted(v)[:3])}" for label, v in sorted(by_source.items())]
    if upstream:
        parts.append(("upstream: " if by_source else "") + ", ".join(sorted(upstream)[:12]))
    source = ("mixed" if by_source and upstream else "distribution" if by_source else "upstream")
    if listed and not by_source and not upstream:
        return "; ".join(f"{whose} lists {', '.join(sorted(v)[:4])} as affected"
                         for whose, v in sorted(listed.items())), "listed"
    return "; ".join(parts[:6]) or "not published", source


_RPM_STREAM = re.compile(r"\.(el\d+_\d+|el\d+|amzn\d+|fc\d+)(?![\w])", re.I)


def _clearing_fixes(asset: AssetView, distro: list[dict]) -> list[dict]:
    """Of a stream's fixes, the ones that would clear this host.

    Red Hat publishes one el9 fix per minor stream (9.2, 9.4, 9.6, 9.8). The
    first three, sorted, were the ones shown: CVE-2026-99999 told five RHEL 9.8
    hosts on 5.14.0-687.58.1 to go to 5.14.0-570.150.1, older than what they
    run, and left out the 5.14.0-687.59.1 that fixes them. For an
    RPM build: the fix for its own minor stream, else the lowest one above it.
    Anything else keeps every fix its release lists."""
    m = _RPM_STREAM.search(str(asset.version or ""))
    if not m:
        return distro
    try:
        above = [r for r in distro if rpm_evr_compare(asset.version, str(r["end_excluding"])) < 0]
    except (TypeError, ValueError):
        return distro
    if not above:
        return distro
    stream = m.group(1).lower()
    own = [r for r in above if (_RPM_STREAM.search(str(r["end_excluding"])) or [None, ""])[1].lower() == stream]
    if own:
        return own
    lowest = min(above, key=cmp_to_key(lambda x, y: rpm_evr_compare(str(x["end_excluding"]),
                                                                       str(y["end_excluding"]))))
    return [r for r in above if r["end_excluding"] == lowest["end_excluding"]]


def _fix_source(rng: dict) -> str:
    """'Ubuntu 24.04', 'Red Hat el10': whose fix, for which release."""
    platform = str(rng.get("platform") or "")
    if platform.startswith(OS_SCOPED):
        return f"Ubuntu {platform[len(OS_SCOPED):]}"
    return f"{rng.get('vendor') or 'the distribution'} {platform}".strip()


def answerable_pct(states: Iterable[Confidence | str]) -> float:
    """(VULNERABLE + CONFIRMED_ABSENT) / total. Caller splits by plane first."""
    values = [s if isinstance(s, Confidence) else Confidence(s) for s in states]
    if not values:
        return 0.0
    answered = sum(1 for v in values if v in ANSWERABLE)
    return round(answered / len(values) * 100, 1)


def why_text(state: Confidence, cve: CveView, evidence: dict) -> str:
    """The 'why this confidence state' paragraph in the drawer."""
    return _why_state(state, cve, evidence) + _why_notes(evidence)


def _why_notes(evidence: dict) -> str:
    out = ""
    if evidence.get("affected_hosts_by_product"):
        out += f" By product: {evidence['affected_hosts_by_product']}."
    below = evidence.get("version_resolved_below_fixed")
    if isinstance(evidence.get("rapid7_also_reports"), int) and isinstance(below, int) and below:
        agree = evidence["rapid7_also_reports"]
        out += (" Rapid7's own check reports it there too." if agree == below == 1
                else f" Rapid7's own check reports it on all {below} too." if agree == below
                else " Rapid7's own check reports it on none of them." if not agree
                else f" Rapid7's own check reports it on {agree} of the {below} too.")
        if evidence.get("version_only_third_party"):
            out += (f" {evidence['version_only_third_party']} of the rest run "
                    f"{evidence['third_party_repository']} builds, which Rapid7 does not report.")
    unlisted = evidence.get("rapid7_hosts_without_inventory_row") or 0
    if unlisted and (evidence.get("rapid7_reported_hosts") or evidence.get("version_resolved_below_fixed")):
        out += (f" Rapid7's own check also reports it on {unlisted} host(s) where the software "
                "inventory lists no row for this product.")
    elsewhere = evidence.get("rapid7_elsewhere_hosts") or 0
    if elsewhere and (unlisted or evidence.get("rapid7_reported_hosts")
                      or evidence.get("version_resolved_below_fixed")):
        out += (f" Rapid7's checks for other software also report it on {elsewhere} more "
                f"host(s) ({evidence.get('rapid7_elsewhere')}): a copy that software carries, "
                "or the same product under another name.")
    if evidence.get("hosts_cleared_by_redhat"):
        out += (f" {evidence['hosts_cleared_by_redhat']} other RHEL host(s) hold none of the "
                f"packages Red Hat lists for it ({evidence.get('redhat_packages')}) and are not "
                "counted.")
    if evidence.get("hosts_on_unsupported_release"):
        out += (f" {evidence['hosts_on_unsupported_release']} of these host(s) run "
                f"{evidence.get('unsupported_releases')}, as a third-party build "
                "(deb.sury.org) the distribution does not patch. No fix this board can read "
                "covers that release.")
    if evidence.get("rapid7_hosts_in_all"):
        out += (f" Rapid7 counts {evidence['rapid7_hosts_in_all']:,} hosts with this CVE across "
                f"the estate but names {evidence.get('rapid7_hosts_named', 0):,} of them (its "
                "sweep keeps 1,000 names per check), so up to "
                f"{evidence.get('rapid7_unnamed_here_at_most', 0):,} more host(s) here may have it"
                + (": this count is a floor." if evidence.get("count_is_a_floor") else "."))
    return out


def _why_state(state: Confidence, cve: CveView, evidence: dict) -> str:
    product = (product_line(cve.vendor, cve.product, cve.affected_ranges)
               or display_name(cve.vendor, cve.product) or "this product")
    if state is Confidence.VULNERABLE and evidence.get("inventory_lists_product") == "no":
        product = evidence.get("rapid7_product") or product
        return (
            f"The software inventory does not list {product}, so no version could be "
            "compared - but Rapid7's own check reports this CVE on "
            f"{evidence.get('rapid7_reported_hosts', 0)} host(s) (as of "
            f"{evidence.get('rapid7_as_of')}). The evidence is Rapid7's finding, not a "
            "version comparison."
        )
    unlisted = evidence.get("rapid7_hosts_without_inventory_row") or 0
    elsewhere = evidence.get("rapid7_elsewhere_hosts") or 0
    if (state is Confidence.VULNERABLE and elsewhere and not unlisted
            and not evidence.get("rapid7_reported_hosts")
            and not evidence.get("version_resolved_below_fixed")):
        return (
            f"No {product} row the inventory holds is shown affected, but Rapid7's checks for "
            f"other software report this CVE on {elsewhere} host(s) ({evidence.get('rapid7_elsewhere')}; "
            f"as of {evidence.get('rapid7_as_of')}): a copy that software carries, or {product} "
            "under another name. The evidence is Rapid7's finding, not a version comparison."
            + (f" The other {evidence['version_not_comparable_hosts_left']} {product} host(s) "
               "could not be compared with a published fix, so they are not counted."
               if evidence.get("version_not_comparable_hosts_left") else "")
        )
    if (state is Confidence.VULNERABLE and unlisted and not evidence.get("rapid7_reported_hosts")
            and not evidence.get("version_resolved_below_fixed")):
        return (
            f"No {product} row the inventory holds is shown affected, but Rapid7's own check "
            f"reports this CVE on {unlisted} host(s) where the software inventory lists no "
            f"{product} (as of {evidence.get('rapid7_as_of')}). The evidence is Rapid7's "
            "finding, not a version comparison."
        )
    if state is Confidence.VULNERABLE and evidence.get("decided_by") == "rapid7":
        return (
            f"Rapid7's own check reports this CVE on {evidence.get('rapid7_reported_hosts', 0)} "
            f"of the {evidence.get('version_not_comparable_hosts', 0)} {product} hosts whose "
            "version the dashboard could not compare with a published fix (Rapid7, as of "
            f"{evidence.get('rapid7_as_of')}). The evidence is Rapid7's finding, not a version "
            "comparison."
        )
    if state is Confidence.VULNERABLE:
        # The product the affected hosts run, where it is not the filed one
        # (_matched_product).
        of = (f"{evidence['affected_product_hosts']} {evidence['affected_product']} hosts"
              if evidence.get("affected_product")
              else f"{evidence.get('product_family_matches', 0)} {product} hosts")
        if evidence.get("fix_source") == "listed":
            return (
                f"Inventory resolves {evidence.get('version_resolved_below_fixed', 0)} of "
                f"{of} to an affected "
                f"release ({evidence.get('fixed_versions')}). No fixed version is published in a "
                "form this board reads, so the published list of affected releases is the "
                "evidence."
                + (f" Rapid7's own check also reports it on {evidence['rapid7_reported_hosts']} "
                   "more host(s) whose version could not be compared (as of "
                   f"{evidence.get('rapid7_as_of')})." if evidence.get("rapid7_reported_hosts") else "")
            )
        whose = ("the fix their distribution published"
                 if evidence.get("fix_source") == "distribution" else "the fixed release")
        # Edge and Brave number their builds differently: they are judged on
        # the Chromium release alone (chromium_family_verdict).
        siblings = ("; Edge and Brave by their Chromium release"
                    if evidence.get("affected_product") == CHROMIUM_HOSTS else "")
        return (
            f"Inventory resolves {evidence.get('version_resolved_below_fixed', 0)} of "
            f"{of} to a build below "
            f"{whose} ({evidence.get('fixed_versions', 'unpublished')}{siblings}). The version "
            "comparison is the evidence, not the product name alone."
            + (f" Rapid7's own check also reports it on {evidence['rapid7_reported_hosts']} "
               "more host(s) whose version could not be compared (as of "
               f"{evidence.get('rapid7_as_of')})." if evidence.get("rapid7_reported_hosts") else "")
        )
    if state is Confidence.PRESENT_VERSION_UNKNOWN:
        if evidence.get("os_entry_only") and evidence.get("redhat_unfixed"):
            return (
                f"The only related row on these {evidence.get('product_family_matches', 0)} hosts "
                f"is the operating system itself ({evidence['os_entry_only']}), and Red Hat lists "
                f"{evidence['redhat_unfixed']}: no fix has shipped for it, and Red Hat does not "
                "publish which installed packages an unfixed one covers, so these hosts cannot "
                "be shown clear. Not shown vulnerable, and not shown safe."
            )
        if evidence.get("os_entry_only"):
            return (
                f"The inventory lists no {product} on these "
                f"{evidence.get('product_family_matches', 0)} hosts: the only related row on "
                f"each is the operating system itself ({evidence['os_entry_only']}). The advisory "
                "reaches that system through its packages, and the inventory lists none of them "
                "here, so there is nothing to compare. Not shown vulnerable, and not shown safe."
            )
        if evidence.get("distro_builds_without_advisory"):
            # Not "the build string was not captured": these builds' version is
            # known, and the AI would repeat the wrong reason.
            return (
                f"{product} is present on {evidence.get('product_family_matches', 0)} hosts and "
                "their builds are known, but on "
                f"{evidence['distro_builds_without_advisory']} of them it is a Linux "
                "distribution's own build with no advisory from that distribution for it, and "
                "upstream's fixed versions do not apply to a distribution's builds. Present is "
                "not the same as vulnerable, and it is not the same as safe either."
            )
        if evidence.get("version_resolved"):
            # Not "the build string ... was not captured": the hosts report a
            # build (CVE-2026-76462's all report 5.1.12.146); what is missing
            # is the advisory's fixed release, and the AI would repeat the wrong reason.
            return (
                f"{product} is present on {evidence.get('product_family_matches', 0)} hosts and "
                f"their versions are known ({evidence['version_resolved']} host(s) resolved), but "
                "the advisory publishes no fixed version or affected versions this dashboard "
                "could compare them with. Present is not the same as vulnerable, and it is not "
                "the same as safe either."
            )
        return (
            f"{product} is present on {evidence.get('product_family_matches', 0)} hosts, but the "
            "build string needed to compare against the fixed release was not captured. Present "
            "is not the same as vulnerable, and it is not the same as safe either."
        )
    if state is Confidence.NOT_SCANNED:
        return (
            f"Hosts running {product} exist in the inventory, but none carries a credentialed "
            f"scan or agent inside the {evidence.get('window_hours', DEFAULT_STALE_HOURS)}-hour "
            "window. The scanner has not looked recently enough to be quoted."
        )
    if state is Confidence.OUTSIDE_TOOLSET:
        return (
            f"The scanner returns zero matches, but {product} is not in the fingerprint set and "
            "would not appear even if it were deployed. Absence of evidence, not evidence of "
            "absence - this needs a human to answer, not a dashboard."
        )
    if evidence.get("decided_by") == "redhat_packages":
        n = evidence.get("hosts_with_coverage", 0)
        lead = ("Red Hat's record shows Red Hat Enterprise Linux is not affected"
                f" ({evidence.get('redhat_packages')}), and "
                if evidence.get("redhat_rhel_not_affected") else "")
        return (
            f"{lead}{'none' if lead else 'None'} of the {n} RHEL host(s) here "
            f"({evidence.get('rhel_releases')}) has a package Red Hat lists for this CVE "
            f"({evidence.get('redhat_packages')}): checked against each host's package list in "
            f"the software inventory and Red Hat's own record of the CVE (as of "
            f"{evidence.get('redhat_checked')}). The operating system's entry was the only link. "
            "A host that installs one of those packages is judged by its version from the next "
            "refresh."
        )
    return (
        f"Credentialed coverage spans {evidence.get('hosts_with_coverage', evidence.get('product_family_matches', 0))} "
        "hosts and none runs an affected build. Coverage is evidenced, so this is a genuine "
        "negative rather than a gap."
    )


def recommended_action(state: Confidence, cve: CveView, evidence: dict) -> str:
    """Advisory only. Nothing here auto-remediates, auto-tickets or auto-notifies."""
    condition = PRECONDITIONS.get(str(cve.cve_id).upper())
    return (_action_for_state(state, cve, evidence) + _action_notes(evidence)
            + (f" {condition}" if condition and state is Confidence.VULNERABLE else ""))


def _action_notes(evidence: dict) -> str:
    out = ""
    if evidence.get("hosts_on_unsupported_release"):
        out += (f" Move the {evidence['hosts_on_unsupported_release']} host(s) on "
                f"{evidence.get('unsupported_releases')} to a supported release; until then, "
                "check deb.sury.org's changelog for a fix to this CVE in the installed branch.")
    if evidence.get("count_is_a_floor"):
        out += (f" Rapid7's console lists all {evidence.get('rapid7_hosts_in_all', 0):,} hosts it "
                f"finds this on; this board has names for {evidence.get('rapid7_hosts_named', 0):,}.")
    if evidence.get("rapid7_elsewhere_hosts") and evidence.get("decided_by") != "rapid7":
        out += (f" On the {evidence['rapid7_elsewhere_hosts']} host(s) Rapid7 finds it in other "
                f"software ({evidence.get('rapid7_elsewhere')}), update that software: the fix is "
                "in its own release, not the package above.")
    return out


def _action_for_state(state: Confidence, cve: CveView, evidence: dict) -> str:
    if state is Confidence.VULNERABLE and evidence.get("decided_by") == "rapid7":
        reported = ((evidence.get("rapid7_reported_hosts") or 0)
                    + (evidence.get("rapid7_hosts_without_inventory_row") or 0)
                    + (evidence.get("rapid7_elsewhere_hosts") or 0))
        return (
            f"Apply the fix Rapid7 gives for this CVE (its solution, on the Sweeps page) on the "
            f"{reported} host(s) it reports. "
            "Confirm an owner for each before the change window."
        )
    if state is Confidence.VULNERABLE:
        n = evidence.get("version_resolved_below_fixed", 0)
        if evidence.get("fix_source") == "listed":
            return (
                f"Upgrade the {n} host(s) off the affected release ({evidence.get('fixed_versions')}) "
                "to the fixed release the vendor names. Check first whether the advisory "
                "needs a specific module or setting these hosts may not have. Confirm an owner for "
                "each before the change window."
            )
        if evidence.get("fix_source") == "distribution":
            return (
                f"Apply the distribution's update on the {n} confirmed host(s): "
                f"{evidence.get('fixed_versions')} or later. "
                "Confirm an owner for each before the change window."
            )
        return (
            f"Patch or upgrade the {n} confirmed host(s) to {evidence.get('fixed_versions') or 'the vendor fixed release'}. "
            "Confirm an owner for each before the change window."
        )
    if state is Confidence.PRESENT_VERSION_UNKNOWN:
        if evidence.get("os_entry_only") and evidence.get("redhat_unfixed"):
            return (
                "Nothing to patch yet: Red Hat has not shipped a fix for this release. Read "
                "Red Hat's page for this CVE for a mitigation, and check whether the package it "
                "names is installed on these hosts. Rapid7's check settles them if it finds one."
            )
        if evidence.get("os_entry_only"):
            return (
                "Nothing to patch from this board: no affected package is listed on these hosts. "
                "Rapid7's check settles them if it finds one; a host whose packages the inventory "
                "does not list needs its software inventory enabled."
            )
        if evidence.get("distro_builds_without_advisory"):
            return (
                "Check the distribution's own advisory for this CVE (Ubuntu USN, Red Hat RHSA, "
                "Amazon ALAS) for these packages, and Rapid7's check on these hosts. The builds "
                "are already known; what is missing is the distribution's word on them."
            )
        if evidence.get("version_resolved"):
            return (
                "Read the vendor's advisory for its fixed release and compare it with the "
                "installed versions; Rapid7's check settles it once Rapid7 has one. Check too "
                "whether the advisory needs a specific module or setting these hosts may not have."
            )
        return (
            "Resolve deployed build strings for the matched hosts - enable software inventory on "
            "the scan template, or ask the owning team. Until then this stays an unknown."
        )
    if state is Confidence.NOT_SCANNED:
        return (
            "Get a credentialed scan or agent onto these hosts. Reporting them as clear while the "
            "scan is stale is the failure mode this board exists to stop."
        )
    if state is Confidence.OUTSIDE_TOOLSET:
        return (
            "Ask the owning team directly. The scanner cannot answer this and must not be quoted "
            "as if it had. Wiring the vendor advisory feed is the durable fix."
        )
    if evidence.get("decided_by") == "redhat_packages":
        return ("No action: none of these RHEL hosts has a package this CVE is in. Rapid7's "
                "own check would still flag a host it finds it on.")
    return "No action. Retained to show what a real negative looks like beside the unknowns."
