"""Which installed software the Software page is asking a question about.

Use the operating system to cover distribution packages and built-in
components. Give standalone applications their own software entries.
"""
from __future__ import annotations

import re

# Vendors whose packages ARE the operating system -- on Linux. The same names
# also publish ordinary applications: a vendor-only test would hide 22
# third-party products installed on Windows and Mac machines, the AWS CLI on
# 151 and the CloudWatch agent on 146 among them, and Rancher Desktop (SUSE) on
# 43 laptops. So a distro vendor's product is only an OS package where it is
# found on Linux hosts alone; anywhere else it is something somebody installed.
# See in_scope(linux_only=...).
OS_VENDOR_TERMS = ("ubuntu", "red hat", "redhat", "amazon", "rocky", "centos",
                   "debian", "suse", "canonical", "fedora")

# An operating system that is plainly not Linux. Matched positively, so a host
# whose OS the console never fingerprinted counts as Linux here and its distro
# packages stay out of the register, as before.
_NOT_LINUX_OS = re.compile(r"windows|mac ?os|os x|darwin", re.I)


def is_non_linux_os(os_release: str | None) -> bool:
    return bool(os_release and _NOT_LINUX_OS.search(os_release))

# Windows in-box components, which the vendor test cannot catch: they carry the
# same "Microsoft" vendor as Office and Visual Studio, which are exactly the
# things that must survive this filter.
#
# The discriminator is the DOT. Microsoft's shipped applications are named with
# spaces -- "Office 365", "Visual Studio 2022", "SQL Server 2019" -- while the
# in-box UWP and shell packages are dotted identifiers: Microsoft.LockApp,
# MicrosoftWindows.Client.CBS, windows.immersivecontrolpanel. That is a property
# of Microsoft's own package naming, not a guess about the words, so it stays
# right as products come and go.
_INBOX_PREFIX = re.compile(r"^(microsoft|microsoftwindows|windows)\.", re.I)

# Named in-box components that predate the dotted convention, plus the bare OS
# fingerprint row. Anchored and matched whole-word so "Internet Explorer" does
# not also catch a third-party product that mentions it.
_INBOX_NAMED = re.compile(
    r"^(msxml|internet explorer|windows media player|windows powershell|"
    r"windows defender|windows|microsoft windows)$", re.I)

# Kept ON PURPOSE despite looking in-box, because each is a real security
# decision someone can act on:
#   Edge     -- a browser, exactly the question Chrome raises, and removable
#   .NET *   -- versioned, separately patched, and a genuine attack surface
# Listed rather than left to the rules above so that a later tightening of those
# rules cannot silently swallow them.
_ALWAYS_KEEP = re.compile(r"^(edge|microsoft edge|\.net\b)", re.I)


def is_os_package(vendor: str | None) -> bool:
    """Distro-maintained, therefore not a per-product judgement."""
    v = (vendor or "").strip().lower()
    return any(term in v for term in OS_VENDOR_TERMS)


def is_inbox_component(vendor: str | None, product: str | None) -> bool:
    """A Windows component that ships and patches with the OS.

    Only ever true for Microsoft-vendor software: a third-party product whose
    name happens to start with "Windows." is still third-party, and the vendor
    check is what stops this rule reaching outside Microsoft's own namespace.
    """
    v = (vendor or "").strip().lower()
    p = (product or "").strip()
    if "microsoft" not in v:
        return False
    if _ALWAYS_KEEP.match(p):
        return False
    return bool(_INBOX_PREFIX.match(p) or _INBOX_NAMED.match(p))


def in_scope(vendor: str | None, product: str | None, *, linux_only: bool = True) -> bool:
    """Should this product appear on the third-party software register?

    `linux_only`: whether every host it is installed on runs Linux (or an OS
    the console did not name). A distro vendor's product is excluded only then;
    found on a Windows or Mac machine, it is third-party software like any
    other. Callers that cannot know default to the old answer."""
    if not (product or "").strip():
        return False
    if is_os_package(vendor) and linux_only:
        return False
    return not is_inbox_component(vendor, product)
