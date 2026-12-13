"""Every link the board draws is http(s) and goes where it says.

The feed items' own links were checked where they came in; the vendor
advisory link was not, and the enrich step kept any URL that merely CONTAINED
an advisory host. Pinned here: both are now checked by parsing, and the drawer
emits nothing that is not http(s).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.core import links
from app.jobs.enrich import is_advisory_url

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("url", [
    "https://access.redhat.com/errata/RHSA-2026:1234",
    "https://ubuntu.com/security/notices/USN-7000-1",
    "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
    "https://www.oracle.com/security-alerts/cpujul2026.html",
    "http://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1",
])
def test_a_real_advisory_is_kept(url):
    assert is_advisory_url(url)


@pytest.mark.parametrize("url", [
    "javascript:alert(1)//access.redhat.com",
    "https://evil.example/?access.redhat.com",
    "https://access.redhat.com.evil.example/errata",
    "https://ubuntu.com/blog/not-security",
    "https://github.com/someone/advisories",
    "ftp://access.redhat.com/x",
    "",
    None,
])
def test_anything_else_is_not(url):
    assert not is_advisory_url(url)


def test_the_drawer_never_links_a_script():
    out = links.for_cve("CVE-2026-1", advisory_url="javascript:alert(1)", vendor="Acme")
    assert all(l["url"].startswith(("https://", "http://")) for l in out)
    assert not any("javascript" in l["url"] for l in out)


def test_the_advisory_link_is_checked_where_it_comes_in():
    text = (ROOT / "app" / "jobs" / "collect.py").read_text(encoding="utf-8")
    assert '"advisory_url": raw.url' not in text
