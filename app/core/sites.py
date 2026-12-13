"""Which hosts a site contains - the console's answer, not our placement.

`Asset.site` is one site per host, deliberately: every per-host percentage on
the board depends on each machine being counted exactly once. Choosing that one
site is lossy. If every host in a smaller site is assigned to another site,
the smaller site can disappear from charts that only use primary placement.

So the chart reads MEMBERSHIP and the totals read PLACEMENT. The two answer
different questions and are allowed to differ: memberships sum to more than the
host count, because a host in two sites is in two sites.
"""
from __future__ import annotations

from sqlalchemy import distinct, select
from sqlalchemy.orm import Session

from app.models import Asset, AssetSite


def hosts_by_site(session: Session) -> dict[str, set[str]]:
    """site -> the hostnames it contains.

    Falls back to the primary placement when no membership has been collected -
    a database seeded with mock assets, or one whose last sweep predates the
    membership table. The fallback is the old, partitioned answer, so the chart
    degrades to what it used to show rather than to nothing.
    """
    rows = session.execute(select(AssetSite.site, AssetSite.hostname)).all()
    if not rows:
        rows = session.execute(select(Asset.site, Asset.hostname).distinct()).all()

    out: dict[str, set[str]] = {}
    for site, hostname in rows:
        if site:
            out.setdefault(site, set()).add(hostname)
    return out


def covered_hostnames(session: Session, clause) -> set[str]:
    """Hosts with a credentialed scan or an agent on at least one software row."""
    return set(
        session.execute(select(distinct(Asset.hostname)).where(clause)).scalars()
    )
