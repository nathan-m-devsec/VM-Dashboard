"""Canonical source links.

Every number on this board is supposed to be traceable. That means traceable
to a URL a human can open, not just to a source name printed as text - if an
analyst has to go and search for the advisory themselves, the provenance claim
is decorative.

Link builders live here rather than in templates so the same CVE produces the
same links wherever it appears, and so a feed changing its URL scheme is one
edit rather than six.
"""
from __future__ import annotations

import re

from app.core.ai_guard import safe_url

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
RHSA_RE = re.compile(r"^RH[SBE]A-\d{4}:\d+$", re.IGNORECASE)
GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", re.IGNORECASE)


def nvd(cve_id: str) -> str | None:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}" if CVE_RE.match(cve_id or "") else None


def kev(cve_id: str) -> str:
    """The KEV catalogue has no per-CVE page; this is its search for one."""
    return (
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        f"?search_api_fulltext={cve_id}"
    )


def epss(cve_id: str) -> str:
    """The exact API call the EPSS collector makes, so a score can be checked."""
    return f"https://api.first.org/data/v1/epss?cve={cve_id}&scope=time-series"


def redhat_cve(cve_id: str) -> str | None:
    return f"https://access.redhat.com/security/cve/{cve_id}" if CVE_RE.match(cve_id or "") else None


def advisory(advisory_id: str | None) -> str | None:
    """Vendor advisory page for an RHSA or a GHSA."""
    if not advisory_id:
        return None
    if RHSA_RE.match(advisory_id):
        return f"https://access.redhat.com/errata/{advisory_id.upper()}"
    if GHSA_RE.match(advisory_id):
        return f"https://github.com/advisories/{advisory_id}"
    return None


def for_cve(
    cve_id: str,
    *,
    advisory_id: str | None = None,
    advisory_url: str | None = None,
    vendor: str | None = None,
    on_kev: bool = False,
    has_epss: bool = False,
) -> list[dict]:
    """Every external reference we can offer for one CVE, deduplicated.

    Ordered by how directly each one supports what the board is claiming: the
    vendor advisory first (it is what the fixed version came from), then the
    databases the enrichment came from.
    """
    out: list[dict] = []
    seen: set[str] = set()

    def add(label: str, url: str | None, kind: str) -> None:
        # Every href on the drawer is http(s), whatever is stored: the advisory link comes from a feed or an import.
        url = safe_url(url)
        if not url or url in seen:
            return
        seen.add(url)
        out.append({"label": label, "url": url, "kind": kind})

    url = advisory_url or advisory(advisory_id)
    distro = _distribution(url)
    if distro and vendor and not _same_distribution(distro, vendor):
        # A distribution's errata for another vendor's product (PHP2Shell's
        # RHSA) is not the vendor's advisory: said as what it is, after NVD,
        # which links the vendor's own.
        add("NVD", nvd(cve_id), "database")
        add(f"{distro} advisory", url, "advisory")
    else:
        add("Vendor advisory", url, "advisory")
    if (vendor or "").strip().lower() in {"red hat", "redhat"}:
        add("Red Hat CVE page", redhat_cve(cve_id), "advisory")
    add("NVD", nvd(cve_id), "database")
    if on_kev:
        add("CISA KEV", kev(cve_id), "database")
    if has_epss:
        add("FIRST EPSS", epss(cve_id), "database")

    return out


_DISTRIBUTION_HOSTS = (("access.redhat.com", "Red Hat"), ("ubuntu.com/security", "Ubuntu"),
                       ("alas.aws.amazon.com", "Amazon Linux"))


def _distribution(url: str | None) -> str | None:
    return next((name for host, name in _DISTRIBUTION_HOSTS if host in str(url or "")), None)


def _same_distribution(distro: str, vendor: str | None) -> bool:
    v = (vendor or "").strip().lower().replace(" ", "")
    return v in {"redhat", "red hat"} if distro == "Red Hat" else v in {
        "ubuntu", "canonical"} if distro == "Ubuntu" else v in {"amazon", "amazonlinux"}


def best(cve_id: str, **kwargs) -> str | None:
    """One link, for places with room for exactly one (the action queue)."""
    links = for_cve(cve_id, **kwargs)
    return links[0]["url"] if links else None
