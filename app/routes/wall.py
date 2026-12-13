"""/api/wall - one payload for every tile on the big screen.

The wall is read at ten feet. It gets a single request so the tiles cannot
disagree with each other about what time it is.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core import links
from app.core.lanes import LANES, LANE_ORDER
from app.core.sites import covered_hostnames, hosts_by_site
from app.core.timerange import cutoff, published_since
from app.db import get_session
from app.models import (
    ANSWERABLE,
    Action,
    AdvisoryCoverage,
    Asset,
    CONFIDENCE_UI,
    Confidence,
    Cve,
    Disposition,
    EpssScore,
    Finding,
    Item,
    ItemDisposition,
    JobRun,
    KevEntry,
    Plane,
    Referral,
    Source,
    Vendor,
    covered_asset_clause,
)
from app.routes.health import source_health, unwired_vendors

router = APIRouter()

# What supplies each plane, READ FROM THE ASSETS rather than declared.
#
# The pair that used to sit here was hardcoded, and it went stale silently:
# "Rapid7 + Device42 (seeded)" and "Checkmarx SBOM only (seeded)" were still on
# screen long after the inventory job started deleting every seeded row and
# taking BOTH planes from the console's own production tags. 556 product-plane
# hosts, every one of them from Rapid7, under a caption crediting an SBOM that
# has never been connected.
#
# That is the precise failure this board exists to prevent - a true number
# under a false provenance - so the label is now derived. When Checkmarx does
# land, its assets carry their own source_system and this updates itself.
SOURCE_SYSTEM_LABEL = {
    "rapid7-console-uk": "Rapid7 InsightVM (UK console)",
    "checkmarx": "Checkmarx One SBOM",
    "device42": "Device42",
    "seed-checkmarx": "seeded mock SBOM",
    "seed-device42": "seeded mock CMDB",
    "seed-rapid7-eu": "seeded mock scanner",
}


def plane_sources(session: Session) -> dict[str, str]:
    """plane -> a human label naming every system that supplied it."""
    rows = session.execute(
        select(Asset.plane, Asset.source_system).distinct()
    ).all()
    found: dict[str, set[str]] = {}
    for plane, system in rows:
        found.setdefault(plane, set()).add(system or "unknown")
    return {
        plane: " + ".join(sorted(SOURCE_SYSTEM_LABEL.get(s, s) for s in systems))
        for plane, systems in found.items()
    }


PLANE_LABEL = {
    Plane.CORPORATE.value: "Corporate estate",
    Plane.PRODUCT.value: "Product & production",
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------- tiles


def answerable_by_plane(session: Session) -> list[dict]:
    """Computed separately per plane. Never averaged - see confidence.py."""
    rows = session.execute(
        select(Finding.plane, Finding.confidence, func.count())
        .group_by(Finding.plane, Finding.confidence)
    ).all()

    totals: dict[str, int] = {}
    answered: dict[str, int] = {}
    for plane, confidence, count in rows:
        totals[plane] = totals.get(plane, 0) + count
        if Confidence(confidence) in ANSWERABLE:
            answered[plane] = answered.get(plane, 0) + count

    sources = plane_sources(session)
    out = []
    for plane in (Plane.CORPORATE.value, Plane.PRODUCT.value):
        tracked = totals.get(plane, 0)
        ans = answered.get(plane, 0)
        out.append(
            {
                "plane": plane,
                "label": PLANE_LABEL[plane],
                "answerable_pct": round(ans / tracked * 100, 1) if tracked else 0.0,
                "tracked": tracked,
                "answered": ans,
                # "no inventory source" rather than a vendor name: an empty
                # plane must not borrow credibility from a system that supplied
                # nothing to it.
                "source_label": sources.get(plane) or "no inventory source",
            }
        )
    return out


def confidence_distribution(session: Session) -> list[dict]:
    counts = dict(
        session.execute(
            select(Finding.confidence, func.count()).group_by(Finding.confidence)
        ).all()
    )
    return [
        {
            "key": ui["key"],
            "state": state.value,
            "label": ui["label"],
            "color": ui["color"],
            "count": counts.get(state.value, 0),
        }
        for state, ui in CONFIDENCE_UI.items()
    ]


def answerable_trend(session: Session, days: int = 14) -> list[float]:
    """Corporate answerable % per day, from when each finding was first seen.

    Honest about its own limits: a finding that did not exist on day 3 is not
    counted on day 3. On a fresh database this is a short, flat line, and that
    is the truthful shape rather than a generated curve.
    """
    rows = session.execute(
        select(Finding.first_seen, Finding.confidence).where(
            Finding.plane == Plane.CORPORATE.value
        )
    ).all()
    if not rows:
        return []

    today = _utcnow().date()
    start = today - timedelta(days=days - 1)

    # One pass over the findings, then one pass over the days. The obvious
    # shape - re-filtering every finding once per day - is 14 x 13,474 here,
    # and it was the single largest cost on the front page: 188,637 date()
    # calls and 94,139 enum constructions for a fourteen-point sparkline.
    #
    # Bucketed by the day a finding FIRST appeared, so the running totals below
    # reproduce "everything seen on or before this day" exactly. Anything older
    # than the window lands in the first bucket, which is where it was already
    # being counted.
    answerable_values = {c.value for c in ANSWERABLE}
    appeared: dict[date, list[int]] = defaultdict(lambda: [0, 0])
    for first, confidence in rows:
        if not first:
            continue
        day = first.date()
        if day > today:
            continue
        bucket = appeared[start if day < start else day]
        bucket[0] += 1
        bucket[1] += int(confidence in answerable_values)

    series: list[float] = []
    seen = answered = 0
    for offset in range(days - 1, -1, -1):
        total, ans = appeared.get(today - timedelta(days=offset), (0, 0))
        seen += total
        answered += ans
        if not seen:
            # No findings existed yet. Emitting 0% here would draw a cliff that
            # never happened; a short line is the truthful shape.
            continue
        series.append(round(answered / seen * 100, 1))
    return series


def unpatchable(session: Session) -> list[dict]:
    """Releases in the estate that the vendor has stopped fixing.

    Read from the stored eol-check run rather than recomputed: placing a
    release needs a call to endoflife.date, and a page render must never depend
    on a third party being up.

    This is the one exposure the confidence resolver cannot express. It asks
    "is this build below the published fix"; on a dead release there is no fix
    to be below, so a CVE against an unpatchable host resolves exactly like a
    patched one and the board says nothing.
    """
    record = session.execute(
        select(JobRun)
        .where(JobRun.job == "eol-check", JobRun.status == "ok")
        .order_by(JobRun.started_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if record is None:
        return []
    summary = record.summary or {}
    # Runtimes after the OS releases: PHP 7.4 from deb.sury.org on Ubuntu is
    # as unpatched as Ubuntu 18.04, and was invisible beside it.
    return (summary.get("releases_unsupported") or []) + (summary.get("runtimes_unsupported") or [])


def unpatchable_hosts(session: Session) -> int | None:
    """Distinct hosts on any end-of-life release, OS or runtime: a host on both
    is one host. None from a run that predates the count (the page sums rows)."""
    record = session.execute(
        select(JobRun)
        .where(JobRun.job == "eol-check", JobRun.status == "ok")
        .order_by(JobRun.started_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    return (record.summary or {}).get("hosts_unpatchable") if record else None


def blind_spot(session: Session) -> tuple[int, list[dict]]:
    """Hosts no scanner and no agent covers, by site.

    A host counts as covered if ANY of its software rows carries a credentialed
    scan or an agent, so a single covered row does not hide an uncovered host
    and vice versa.

    The per-site rows use console MEMBERSHIP, so a site is never shown as empty
    just because its hosts were placed elsewhere. The headline is counted over
    DISTINCT HOSTNAMES rather than by summing the rows, because a host in two
    sites appears in two rows and must still be one blind spot.
    """
    membership = hosts_by_site(session)
    covered_hosts = covered_hostnames(session, covered_asset_clause())

    unscanned = {
        site: len(hosts - covered_hosts) for site, hosts in membership.items()
    }
    blind_hosts = {h for hosts in membership.values() for h in hosts} - covered_hosts

    # Only sites that actually have a blind spot. Before real site names there
    # was one bar and the question did not arise; with twenty, listing the
    # sixteen fully-covered ones as empty bars buries the four that are not.
    # blind_total stays the estate-wide figure either way.
    sites = [
        {"site": site, "unscanned": unscanned[site], "known": len(membership[site])}
        for site in sorted(membership, key=lambda s: (-unscanned[s], s))
        if unscanned[site]
    ]
    return len(blind_hosts), sites


def lane_counts(
    session: Session, since: str = "all"
) -> tuple[list[dict], dict[str, int]]:
    """Per-lane dispositions for items published inside the range.

    `since` matters: these counts sit beside a filtered list under a range
    control, so a lifetime figure here would contradict the rows below it.
    """
    # THE JOIN IS ONLY FOR THE RANGE FILTER, so it is only worth paying for when
    # there is a range. Over "all time" published_since adds no WHERE clause,
    # and the join was still making SQLite walk 38,872 dispositions and do a
    # rowid lookup into `item` for every one of them to answer a question that
    # never looked at `item`. That is the single biggest cost on both the wall
    # and the intake page, which call this on every load.
    base = select(ItemDisposition.lane, ItemDisposition.disposition, func.count())
    if cutoff(since) is not None:
        base = base.join(Item, Item.id == ItemDisposition.item_id)
        base = published_since(base, since)
    rows = session.execute(
        base.group_by(ItemDisposition.lane, ItemDisposition.disposition)
    ).all()

    by_lane: dict[str, dict[str, int]] = {}
    for lane, disposition, count in rows:
        by_lane.setdefault(lane, {})[disposition] = count

    sources_per_lane = dict(
        session.execute(
            select(Source.lane, func.count()).group_by(Source.lane)
        ).all()
    )
    # The watchlist lane has no feed of its own - every collected item is
    # matched against the sub-processor register, so its scope is the register.
    vendor_count = session.execute(
        select(func.count()).select_from(Vendor).where(Vendor.active.is_(True))
    ).scalar() or 0

    out = []
    for key in LANE_ORDER:
        lane = LANES[key]
        counts = by_lane.get(key, {})
        actioned = counts.get(Disposition.ACTIONED.value, 0)
        filed = counts.get(Disposition.FILED.value, 0)
        dropped = counts.get(Disposition.DROPPED.value, 0)
        n_sources = sources_per_lane.get(key, 0)
        scope = (
            f"{vendor_count} vendors" if key == "watchlist"
            else f"{n_sources} feed" + ("s" if n_sources != 1 else "")
        )
        out.append(
            {
                "key": key,
                "label": lane.label,
                "sources": scope,
                "gate_label": lane.gate_label,
                "may_drop": lane.may_drop,
                "description": lane.description,
                "incoming": actioned + filed + dropped,
                "actioned": actioned,
                "filed": filed,
                "dropped": dropped,
            }
        )

    # Item-level totals: an item is only DROPPED if every lane dropped it.
    totals = _item_totals(session, since)
    return out, totals


def _item_totals(session: Session, since: str = "all") -> dict[str, int]:
    rows = session.execute(
        published_since(
            select(ItemDisposition.item_id, ItemDisposition.disposition)
            .join(Item, Item.id == ItemDisposition.item_id),
            since,
        )
    ).all()
    rank = {
        Disposition.ACTIONED.value: 3,
        Disposition.FILED.value: 2,
        Disposition.DROPPED.value: 1,
    }
    best: dict[int, str] = {}
    for item_id, disposition in rows:
        if item_id not in best or rank[disposition] > rank[best[item_id]]:
            best[item_id] = disposition

    totals = {"actioned": 0, "filed": 0, "dropped": 0}
    for disposition in best.values():
        totals[disposition] += 1
    totals["reviewed"] = len(best)
    return totals


def _raise_with(session: Session):
    """plane -> the raising-to matrix's area name (Workplace IT, Cloud Ops...), or a
    function answering None when the matrix cannot be read. Which team fixes
    it; the security team is small and knows who in it is on what, so there is
    no analyst to assign."""
    try:
        from app.core import raising

        matrix = raising.current(session)["matrix"]
        names = {a["id"]: a["name"] for a in matrix["areas"]}
        return lambda plane: names.get(raising.area_of(matrix, "", plane))
    except Exception:  # noqa: BLE001 -- a label must never cost the queue
        return lambda plane: None


def queue(session: Session, limit: int | None = 6) -> list[dict]:
    now = _utcnow()
    rows = list(
        session.execute(
            select(Action)
            .where(Action.state == "open")
            # The order score.py ranked them in (they are written in it):
            # priority, then score. By opened_at it showed September's rows
            # first whatever the ranking said.
            .order_by(Action.id)
        ).scalars()
    )[:limit]
    team_for = _raise_with(session)

    # Resolve a source link per row: the vendor advisory for a CVE finding, or
    # the article itself for an item that arrived with no CVE. A queue row a
    # human cannot click through to is a row they have to go and search for.
    finding_ids = [a.finding_id for a in rows if a.finding_id]
    item_ids = [a.item_id for a in rows if a.item_id]

    findings = {
        f.id: f
        for f in session.execute(select(Finding).where(Finding.id.in_(finding_ids))).scalars()
    } if finding_ids else {}
    cves = {
        c.cve_id: c
        for c in session.execute(
            select(Cve).where(Cve.cve_id.in_([f.cve_id for f in findings.values()]))
        ).scalars()
    } if findings else {}
    # Only CISA's: this decides whether to offer the CISA catalogue link.
    kev_ids = set(session.execute(
        select(KevEntry.cve_id).where(KevEntry.source == "cisa")).scalars())
    item_urls = dict(
        session.execute(select(Item.id, Item.url).where(Item.id.in_(item_ids))).all()
    ) if item_ids else {}

    out = []
    for a in rows:
        url = None
        source_label = None
        if a.finding_id and a.finding_id in findings:
            finding = findings[a.finding_id]
            cve = cves.get(finding.cve_id)
            url = links.best(
                finding.cve_id,
                advisory_id=(cve.advisory_id if cve else None),
                advisory_url=(cve.advisory_url if cve else None),
                vendor=(cve.vendor if cve else None),
                on_kev=finding.cve_id in kev_ids,
            )
            source_label = finding.cve_id
        elif a.item_id:
            url = item_urls.get(a.item_id)
            source_label = "source"

        age = (now - a.opened_at).days if a.opened_at else 0
        # A named owner team if the finding carries one; otherwise the team
        # the raising-to matrix sends the finding's estate to. "unassigned"
        # was never a person, and read as one.
        owner = a.owner if a.owner and a.owner != "unassigned" else None
        finding = findings.get(a.finding_id) if a.finding_id else None
        team = owner or (team_for(finding.plane) if finding else None)
        out.append(
            {
                "priority": a.priority,
                "title": a.title,
                "detail": a.detail,
                "owner": owner,
                "raise_with": team,
                "plane": finding.plane if finding else None,
                "age_days": max(age, 0),
                "hot": a.priority == "P1",
                "url": url,
                "source_label": source_label,
            }
        )
    return out


def caught_rows(session: Session, limit: int = 4) -> list[dict]:
    """Things the old pipeline could not have produced.

    Every row here is real: an advisory that arrived from a vendor feed with no
    news coverage, or an item with no CVE that a single relevance gate would
    have deleted.
    """
    out: list[dict] = []

    # 1. An advisory that arrived from the vendor, matched against inventory.
    rhsa = session.execute(
        select(Item, ItemDisposition)
        .join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .join(Source, Source.id == Item.source_id)
        .where(
            Source.name == "Red Hat Security Data",
            ItemDisposition.disposition != Disposition.DROPPED.value,
        )
        .order_by(ItemDisposition.score.desc(), Item.published_at.desc())
    ).first()
    if rhsa:
        item, disp = rhsa
        out.append(
            {
                "tag": "INVENTORY",
                "title": item.title[:130],
                "what": (
                    f"{item.summary or ''}"
                    " The lane starts from the RHEL hosts in the inventory and pulls "
                    "advisories for what we run, rather than waiting for someone to write "
                    "about it."
                )[:520],
                # Plain text: the page escapes it (disp.reason is data), so a
                # <b> here showed on the Wall as a literal "<b>inventory</b>".
                "route": f"Matched on inventory · {disp.reason}",
                "miss": "Not in any news feed",
                "url": item.url,
            }
        )

    # 2. Items with no CVE that a single relevance gate would have deleted.
    # One row per lane, chosen PER LANE rather than from a shared top-N.
    #
    # This took the best 12 non-CVE items by score and then deduplicated by
    # lane, which is not the same thing: situational items file at 0.2 and the
    # watchlist actions at 0.85, so all twelve came back watchlist and AI, and
    # the AWARENESS slot was defined but permanently empty. 209 situational
    # items were on the board and none of them was ever the row.
    tags = {"watchlist": "SUPPLY CHAIN", "ai_intel": "AI SURFACE", "situational": "AWARENESS"}
    no_cve = []
    for lane in tags:
        best = session.execute(
            select(Item, ItemDisposition)
            .join(ItemDisposition, ItemDisposition.item_id == Item.id)
            .where(
                Item.cve_id.is_(None),
                ItemDisposition.lane == lane,
                ItemDisposition.disposition != Disposition.DROPPED.value,
            )
            .order_by(ItemDisposition.score.desc(), Item.published_at.desc())
            .limit(1)
        ).first()
        if best:
            no_cve.append(best)

    seen_lanes: set[str] = set()
    for item, disp in no_cve:
        if len(out) >= limit:
            break
        if disp.lane in seen_lanes:
            continue
        seen_lanes.add(disp.lane)
        # How many more of this lane there are, and where to read them. The
        # tile shows one row per lane out of 415 non-CVE items, which is right
        # for a proof and useless as a destination - so each row says how much
        # it is standing in for and links to the page that holds the rest.
        held = session.execute(
            select(func.count())
            .select_from(ItemDisposition)
            .join(Item, Item.id == ItemDisposition.item_id)
            .where(
                Item.cve_id.is_(None),
                ItemDisposition.lane == disp.lane,
                ItemDisposition.disposition != Disposition.DROPPED.value,
            )
        ).scalar() or 1
        out.append(
            {
                "tag": tags.get(disp.lane, disp.lane.upper()),
                "title": item.title[:130],
                "what": (item.summary or "")[:520],
                "route": disp.reason,
                "miss": "No CVE · no asset match",
                "url": item.url,
                "lane_total": held,
                # watchlist and ai_intel already have pages; the other two did
                # not, which is what /intel was built for.
                "more_href": {"watchlist": "/supply", "ai_intel": "/ai"}.get(
                    disp.lane, "/intel"),
            }
        )

    return out[:limit]


def ai_stats(session: Session) -> list[dict]:
    from seed.ai_content import VECTORS

    ai_items = session.execute(
        select(func.count(distinct(ItemDisposition.item_id))).where(
            ItemDisposition.lane == "ai_intel",
            ItemDisposition.disposition != Disposition.DROPPED.value,
        )
    ).scalar() or 0

    ai_actioned = session.execute(
        select(func.count(distinct(ItemDisposition.item_id))).where(
            ItemDisposition.lane == "ai_intel",
            ItemDisposition.disposition == Disposition.ACTIONED.value,
        )
    ).scalar() or 0

    from app.routes.ai import real_referrals
    referrals_open = session.execute(
        select(func.count()).select_from(
            real_referrals().where(Referral.state != "actioned").subquery())
    ).scalar() or 0

    applies = sum(1 for v in VECTORS if v["applies"] == "yes")

    return [
        {"label": "New attack vectors tracked", "value": len(VECTORS), "alert": True},
        {"label": "Of those, applicable to Acme", "value": applies, "alert": True},
        {"label": "AI advisories collected this run", "value": ai_items, "alert": ai_items > 0},
        {"label": "Of those, actioned", "value": ai_actioned, "alert": ai_actioned > 0},
        {"label": "Raised to owning teams, still open", "value": referrals_open, "alert": False},
    ]


def estate_summary(session: Session) -> dict:
    hosts = session.execute(select(func.count(distinct(Asset.hostname)))).scalar() or 0
    rows = session.execute(select(func.count()).select_from(Asset)).scalar() or 0
    planes = dict(
        session.execute(
            select(Asset.plane, func.count(distinct(Asset.hostname))).group_by(Asset.plane)
        ).all()
    )
    cves = session.execute(select(func.count()).select_from(Cve)).scalar() or 0
    kev = session.execute(select(func.count()).select_from(KevEntry)).scalar() or 0
    epss_days = session.execute(
        select(func.count(distinct(EpssScore.as_of_date)))
    ).scalar() or 0
    return {
        "hosts": hosts,
        "software_rows": rows,
        "corporate_hosts": planes.get(Plane.CORPORATE.value, 0),
        "product_hosts": planes.get(Plane.PRODUCT.value, 0),
        "cves_tracked": cves,
        "kev_entries": kev,
        "epss_days": epss_days,
    }


# ---------------------------------------------------------------- endpoint


@router.get("/api/queue")
def queue_api(limit: int = 0, session: Session = Depends(get_session)) -> dict:
    """The open action queue in the order score.py ranked it, each row with the
    team it is raised with. `limit` 0 is all of it (Posture asks for 5)."""
    rows = queue(session, limit or None)
    total = session.execute(select(func.count()).select_from(Action).where(Action.state == "open")).scalar() or 0
    return {"queue": rows, "total": total,
            "p1": session.execute(select(func.count()).select_from(Action).where(
                Action.state == "open", Action.priority == "P1")).scalar() or 0}


@router.get("/api/wall")
def wall(session: Session = Depends(get_session)) -> dict:
    blind_total, blind_sites = blind_spot(session)
    lanes, totals = lane_counts(session)

    return {
        "generated_at": _utcnow(),
        "mock_inventory": settings.mock_inventory,
        "queue": queue(session),
        "planes": answerable_by_plane(session),
        "confidence": confidence_distribution(session),
        "answerable_trend": answerable_trend(session),
        "blind_total": blind_total,
        "blind_sites": blind_sites,
        "intake": lanes,
        "intake_totals": totals,
        "caught": caught_rows(session),
        "ai_stats": ai_stats(session),
        "feeds": source_health(session),
        "unwired": unwired_vendors(session),
        "unpatchable": unpatchable(session),
        "unpatchable_hosts": unpatchable_hosts(session),
        "estate": estate_summary(session),
    }
