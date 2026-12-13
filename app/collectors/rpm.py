"""Turning RPM package builds into affected ranges.

Shared by every RPM-based distribution feed - Red Hat, Amazon Linux, Fedora,
Rocky. They all publish the same thing: an advisory listing the package builds
that carry the fix, in NVR form.

    kernel-0:5.14.0-427.42.1.el9_4.x86_64
    iperf3-3.19.1-1.amzn2023.0.1.x86_64

The estate names Linux software by package - "Kernel", "bash", "util-linux" -
which is exactly what those advisories list, so packages are the thing to match
on. Filing an advisory under a platform name instead ("Enterprise Linux") is
how the Red Hat feed ran for weeks reaching nothing at all.

The stream tag is what keeps it honest. Package versions are only comparable
WITHIN a release: an el7 kernel at 3.10.0-1160.x measured against an el9 fix of
5.14.0-427.x reads "3.10 is below 5.14" and reports a patched host vulnerable.
See confidence._platform_ok, which is the other half of this.
"""
from __future__ import annotations

import re

# kernel-0:5.14.0-427.42.1.el9_4.x86_64 -> name, epoch, version, release, arch
NVR = re.compile(
    r"^(?P<name>[A-Za-z0-9._+-]+?)-(?:(?P<epoch>\d+):)?"
    r"(?P<version>[0-9][^-]*)-(?P<release>[^-]+?)\.(?P<arch>[a-z0-9_]+)$"
)

# The distribution stream a build was made for. Deliberately an explicit list
# of known families rather than "anything after a dot": a release string is
# full of dots, and treating an arbitrary one as a platform would invent
# streams that do not exist.
PLATFORM = re.compile(r"\.(el\d+|amzn\d+|fc\d+)(?:[._]|$)", re.I)

# Storage bound. An advisory can ship hundreds of builds - debuginfo, devel and
# one per architecture - and they collapse to far fewer distinct packages.
MAX_RANGES = 240


def label(package_name: str) -> str:
    """"kernel-tools-libs" -> "Kernel Tools Libs", to read on a wall."""
    return " ".join(part.capitalize() for part in re.split(r"[-_]", package_name))


def headline_product(package: str | None, ranges: list[dict]) -> str | None:
    """The range product the advisory is ABOUT: the one named like its package.

    Taking ranges[0] filed ALAS2023-2026-3251, a "kernel6.12" update, under
    "Bpftool6.12" - the first build the page happened to list - and the Linux
    kernel TCP flaw read as "Amazon Bpftool6.12".
    """
    if not ranges:
        return None
    want = label(package or "").lower()
    if want:
        for r in ranges:
            if r["product"].lower() == want:
                return r["product"]
        for r in ranges:
            if r["product"].lower().startswith(want):
                return r["product"]
    return ranges[0]["product"]


# OpenShift's builds of RHEL packages: "conmon-2.1.12-7.rhaos4.18.el9". They
# end in ".el9" but are OpenShift's, shipped in OpenShift advisories, and a
# RHEL host's conmon 2.1.12-1.el9 measured against one read "below the fix":
# 585 such ranges on 28 CVEs, 41 of them on board rows reading vulnerable,
# CVE-2024-9341 on 13 RHEL hosts Rapid7 reports none of.
# OpenStack ("el9ost") and Satellite ("el8sat") never matched PLATFORM.
LAYERED = re.compile(r"\.rhaos\d", re.I)


def platform_of(release: str | None) -> str | None:
    """"1.amzn2023.0.1" -> "amzn2023"; "427.42.1.el9_4" -> "el9"; an
    OpenShift build ("7.rhaos4.18.el9") -> None: it is not RHEL's."""
    if not release or LAYERED.search(release):
        return None
    match = PLATFORM.search(f".{release}")
    return match.group(1).lower() if match else None


def parsed(packages: list[str]) -> list[re.Match]:
    return [m for m in (NVR.match(p) for p in packages) if m]


def ranges(vendor: str, packages: list[str]) -> list[dict]:
    """One affected range per distinct package build, tagged with its stream.

    A build with no recognisable stream tag publishes NO range: nothing would
    bound the comparison, and an unbounded RPM range is worse than none.
    """
    out: dict[tuple, dict] = {}
    for m in parsed(packages):
        release = m.group("release")
        platform = platform_of(release)
        if not platform:
            continue
        name = label(m.group("name"))
        # The FULL release, tag and all. It used to be truncated at the stream
        # tag, on the reasoning that versions.parse() stopped there anyway so
        # nothing could be recovered by keeping it - which was true until
        # rpm_compare existed.
        #
        # Amazon writes a rebuild counter after the tag ("1.amzn2023.0.12"
        # against "...0.13") and that counter is the only thing distinguishing
        # a patched build from an unpatched one. Truncating made them equal,
        # so a host one rebuild behind read as fixed: 69 host/CVE pairs, 15% of
        # every miss on the board, all of them a false "not affected".
        #
        # The tag is still carried separately in `platform`, which is what
        # keeps el7 from being compared against el9. Keeping it here as well is
        # harmless: rpm_compare only ever sees builds already scoped to one
        # stream by _platform_ok.
        fixed = f"{m.group('version')}-{release}"
        key = (name, platform, fixed)
        if key in out:
            continue
        out[key] = {
            "vendor": vendor, "product": name, "platform": platform,
            "version": None, "update_qualified": False,
            "base_version": None, "update_level": None,
            "start_including": None, "start_excluding": None,
            "end_including": None,
            # versionEndExcluding semantics: the first FIXED build.
            "end_excluding": fixed,
        }
    return list(out.values())[:MAX_RANGES]
