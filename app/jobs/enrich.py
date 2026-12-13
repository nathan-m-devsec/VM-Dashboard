"""Enrich: fill gaps in CVE records and rebuild the advisory-coverage panel.

The advisory-coverage table is rebuilt FROM THE INVENTORY on every run, not
maintained by hand. A vendor appears there because hosts running it exist, and
it is marked unwired because no configured source covers it. That is what makes
the panel a real gap report rather than a to-do list someone forgot to update.
"""
from __future__ import annotations

import logging
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone

from sqlalchemy import distinct, func, or_, select
from sqlalchemy.orm import Session

from app.collectors import redhat
from app.models import AdvisoryCoverage, Asset, Cve, Finding, FindingState, KevEntry, Source

log = logging.getLogger("exposurewall.enrich")

# Which configured source covers which estate vendor. A vendor absent from this
# map has no feed, however many hosts run it.
VENDOR_FEEDS = {
    "Red Hat": "Red Hat Security Data",
    "Microsoft": "NVD CVE API",
    "VMware": "NVD CVE API",
    "PaperCut": "NVD CVE API",
    "Apache": "NVD CVE API",
    "Atlassian": "NVD CVE API",
    "Kubernetes": "Kubernetes CVE feed",
    "Jenkins": "Jenkins security advisories",
    # Vendor PSIRT feeds: the five largest unwired footprints
    # that publish one. Each is cut to the products the estate runs.
    "Cisco": "Cisco Security Advisories",
    "Oracle": "Oracle security alerts",
    "Palo Alto Networks": "Palo Alto Networks security advisories",
    "SonicWall Inc.": "SonicWall PSIRT",
    "Google": "Chrome Releases",
    "pip": "GitHub Advisory DB",
    "npm": "GitHub Advisory DB",
}

# Vendors whose feed this build added. The panel says so rather than just
# showing green, because "Red Hat is covered" is only meaningful next to the
# fact that it was the gap that lost RHSA coverage in the first place.
NEWLY_WIRED_NOTES = {
    "Red Hat": (
        "WIRED IN THIS BUILD via the Red Hat Security Data API. This was the gap: "
        "RHSAs were previously only seen if a news feed happened to cover them"
    ),
    "Cisco": "Cisco PSIRT RSS, kept to Secure Client/AnyConnect, Webex, ASA and ASDM",
    "Oracle": ("Oracle security alerts; each advisory's affected-products table is read "
               "for Java SE and MySQL"),
    "Palo Alto Networks": "Palo Alto PSIRT RSS, kept to the GlobalProtect app",
    "SonicWall Inc.": "SonicWall PSIRT RSS, kept to the NetExtender Windows client",
    "Google": "Chrome only, via Chrome Releases (desktop stable channel)",
}

# Why a vendor in the estate has no feed. Shown verbatim in the Intake view.
UNWIRED_NOTES = {
    "BeyondTrust Corporation": ("Advisory page sits behind a Cloudflare bot check and "
                                "publishes no feed; seen via NVD and KEV only"),
    "Pure Storage": "No public advisory feed identified",
    "Veeam": "Advisories sit behind a support login",
}

FOOTPRINT_UNITS = {
    "Cisco": "devices",
    "Pure Storage": "arrays",
    "Kubernetes": "clusters",
    "PaperCut": "servers",
    "pip": "declared packages",
    "npm": "declared packages",
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def run(session: Session) -> dict:
    counts = {
        "advisory_coverage": _rebuild_advisory_coverage(session),
        "cves_backfilled": _backfill_from_kev(session),
        "advisory_urls_cleared": _clear_non_advisory_urls(session),
        "cvss_from_red_hat": _vendor_cvss(session),
    }
    session.commit()
    return counts


# Red Hat's score for a CVE the NVD has not scored yet. The NVD
# backlog leaves new CVEs unscored for weeks - 2,530 with open findings that
# morning - and an unscored CVE ranks on everything but its severity: the
# Linux kernel TCP flaw Red Hat rates 9.8 sat at 0.52 reading "not scored".
# Only CVEs with an open finding are asked about, each at most weekly, and the
# score is labelled as Red Hat's wherever it is shown. NVD's own score, when
# it arrives, replaces it (collect clears cvss_source).
VENDOR_CVSS_CAP = 3000
VENDOR_CVSS_RECHECK = timedelta(days=7)


def _vendor_cvss(session: Session, fetch=None) -> int:
    """Fill unscored CVEs with Red Hat's CVSS v3. Never raises."""
    fetch = fetch or redhat.cvss3_scores
    since = _utcnow() - VENDOR_CVSS_RECHECK
    ids = list(session.execute(
        select(Cve.cve_id)
        .where(Cve.cvss_score.is_(None),
               or_(Cve.cvss_checked_at.is_(None), Cve.cvss_checked_at < since),
               Cve.cve_id.in_(select(Finding.cve_id).where(Finding.state == FindingState.OPEN.value)))
        .order_by(Cve.cve_id.desc())
        .limit(VENDOR_CVSS_CAP)
    ).scalars())
    if not ids:
        return 0
    try:
        scores, asked = fetch(ids)
    except Exception as exc:  # noqa: BLE001 - a lookup is never worth the run
        log.warning("Red Hat CVSS lookup skipped: %s", exc)
        return 0
    now, filled = _utcnow(), 0
    for row in session.execute(select(Cve).where(Cve.cve_id.in_(list(asked)))).scalars():
        row.cvss_checked_at = now
        hit = scores.get(row.cve_id)
        if hit and row.cvss_score is None:
            row.cvss_score, row.cvss_vector = hit
            row.cvss_source = "Red Hat"
            filled += 1
    session.flush()
    log.info("Red Hat CVSS: %d of %d unscored CVE(s) filled", filled, len(ids))
    return filled


# Hosts that actually publish vendor advisories. Anything else stored in
# advisory_url is a news article that got there before the lane rules tightened.
ADVISORY_HOSTS = (
    "access.redhat.com",
    # The other two distro collectors. Their absence here was not a filter
    # working as intended: the Ubuntu collector sets 926 advisory URLs and this
    # deleted every one of them on the next enrich, which is why the last run
    # reported "advisory_urls_cleared: 924". The collector re-added them, the
    # next run cleared them again - so a USN's own advisory link was reachable
    # only in the minutes between collect and enrich, and never on the board.
    "ubuntu.com/security",
    "alas.aws.amazon.com",
    "github.com/advisories",
    "github.com/kubernetes/",   # the Kubernetes project's own tracking issues
    "jenkins.io/security",
    "kubernetes.io",
    "nvd.nist.gov",
    "msrc.microsoft.com",
    "atlassian.com",
    "sec.cloudapps.cisco.com",
    "oracle.com/security-alerts",
    "security.paloaltonetworks.com",
    "psirt.global.sonicwall.com",
    "support.broadcom.com",
)


def _clear_non_advisory_urls(session: Session) -> int:
    """Drop advisory URLs that are not advisories.

    The drawer labels this link "Vendor advisory". A news article behind that
    label is worse than no link at all - it tells an analyst they have checked
    the vendor when they have not.
    """
    cleared = 0
    rows = session.execute(select(Cve).where(Cve.advisory_url.is_not(None))).scalars()
    for cve in rows:
        if not is_advisory_url(cve.advisory_url):
            cve.advisory_url = None
            cleared += 1
    if cleared:
        log.info("cleared %d advisory URL(s) that were not advisories", cleared)
    return cleared



def is_advisory_url(url: str | None) -> bool:
    """An http(s) address on one of ADVISORY_HOSTS (that host or a subdomain of
    it, under the path the entry names).

    Parsed, not searched: a substring test passed
    `javascript:alert(1)//access.redhat.com` and
    `https://evil.example/?access.redhat.com`."""
    try:
        parts = urlsplit((url or "").strip())
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or not host:
        return False
    path = parts.path or "/"
    for entry in ADVISORY_HOSTS:
        want_host, _, want_path = entry.partition("/")
        if host != want_host and not host.endswith("." + want_host):
            continue
        if not want_path or path.startswith("/" + want_path):
            return True
    return False

# ---------------------------------------------------------------- coverage panel


def _rebuild_advisory_coverage(session: Session) -> int:
    """One row per vendor in the estate, wired or not, counted from the inventory."""
    footprints = session.execute(
        select(Asset.vendor, func.count(distinct(Asset.hostname)))
        .group_by(Asset.vendor)
    ).all()

    live_sources = {
        s.name: s
        for s in session.execute(select(Source).where(Source.enabled.is_(True))).scalars()
    }

    existing = {row.vendor: row for row in session.execute(select(AdvisoryCoverage)).scalars()}
    seen: set[str] = set()

    for vendor, host_count in footprints:
        if not vendor:
            continue
        seen.add(vendor)
        feed_name = VENDOR_FEEDS.get(vendor)
        source = live_sources.get(feed_name) if feed_name else None
        wired = source is not None

        unit = FOOTPRINT_UNITS.get(vendor, "hosts")
        row = existing.get(vendor)
        fields = {
            "footprint_label": f"{host_count:,} {unit}",
            "footprint_count": host_count,
            "feed_wired": wired,
            "feed_url": source.url if source else None,
            "notes": (
                NEWLY_WIRED_NOTES.get(vendor, f"Covered by {feed_name}") if wired
                else UNWIRED_NOTES.get(vendor, "No advisory feed wired for this vendor")
            ),
        }
        if row is None:
            session.add(AdvisoryCoverage(vendor=vendor, **fields))
        else:
            for key, value in fields.items():
                setattr(row, key, value)

    # Vendors we hold no assets for but still track as a known gap (Veeam).
    for vendor, note in UNWIRED_NOTES.items():
        if vendor in seen:
            continue
        row = existing.get(vendor)
        fields = {
            "footprint_label": "not in inventory",
            "footprint_count": 0,
            "feed_wired": False,
            "feed_url": None,
            "notes": note,
        }
        if row is None:
            session.add(AdvisoryCoverage(vendor=vendor, **fields))
        else:
            for key, value in fields.items():
                setattr(row, key, value)
        seen.add(vendor)

    return len(seen)


# ---------------------------------------------------------------- CVE backfill


def _backfill_from_kev(session: Session) -> int:
    """KEV names the vendor and product for CVEs that arrived without either."""
    thin = list(
        session.execute(
            select(Cve).where((Cve.vendor.is_(None)) | (Cve.product.is_(None)))
        ).scalars()
    )
    if not thin:
        return 0

    kev = {
        k.cve_id: k
        for k in session.execute(
            select(KevEntry).where(KevEntry.cve_id.in_([c.cve_id for c in thin]))
        ).scalars()
    }

    filled = 0
    for cve in thin:
        entry = kev.get(cve.cve_id)
        if entry is None:
            continue
        if not cve.vendor and entry.vendor:
            cve.vendor = entry.vendor
        if not cve.product and entry.product:
            cve.product = entry.product
        if not cve.description and entry.name:
            cve.description = entry.name
        filled += 1

    log.info("backfilled %d CVE record(s) from KEV", filled)
    return filled


if __name__ == "__main__":  # python -m app.jobs.enrich
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from app.db import init_db, session_scope

    init_db()
    with session_scope() as s:
        for k, v in run(s).items():
            print(f"{k:>20}: {v}")
