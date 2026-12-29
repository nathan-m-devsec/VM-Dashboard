"""/api/threats - the analyst table, the detail drawer, and the EPSS movers.

The drawer renders the evidence dict verbatim. Every number an analyst sees is
traceable to what the resolver actually had in front of it.
"""
from __future__ import annotations

import json
import re
import time
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.core import links
from app.core.bodylimit import bounded
from app.core.confidence import AssetIndex, AssetView, CveView, _asset_verdict, is_linux_os_entry
from app.core.hostnames import short_host as _short_name
from app.core.matching import clean_summary, display_name, strip_leading_product
from app.core.sites import covered_hostnames, hosts_by_site
from app.core.identity import current_user
from app.db import get_session
from app.models import (
    Asset,
    CONFIDENCE_UI,
    Confidence,
    Cve,
    DecisionHistory,
    EpssScore,
    Finding,
    FindingState,
    Item,
    KevEntry,
    Source,
    covered_asset_clause,
)

router = APIRouter()

# vulnerable > unknown > absent, when one host carries several matching builds
_VERDICT_RANK = {True: 2, None: 1, False: 0}

# Time ranges offered on the views. Keyed by the value the UI sends.
#
# Filtered on the CVE's PUBLISHED date, not when we happened to collect it or
# when NVD last touched the record. NVD re-enriches its corpus in bulk, so
# "modified" clusters everything into the last few weeks and tells you nothing
# about whether something is new. Published is the axis people actually mean
# when they ask "what happened today".
# Defined in core so the intake and wall views cannot drift from this one.
from app.core.timerange import DEFAULT_RANGE, TIME_RANGES  # noqa: F401

UNKNOWN_STATES = {
    Confidence.PRESENT_VERSION_UNKNOWN.value,
    Confidence.NOT_SCANNED.value,
    Confidence.OUTSIDE_TOOLSET.value,
}


EPSS_FLAT = "no change"


def epss_pct(score: float) -> str:
    """0.456 -> "45.6%"; under 1% keeps two decimals ("0.04%")."""
    pct = score * 100
    return f"{pct:.2f}%" if 0 < pct < 1 else f"{pct:.1f}%"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _fmt(value) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


def _epss_history(session: Session, cve_ids: list[str], days: int = 30) -> dict[str, list[tuple]]:
    if not cve_ids:
        return {}
    cutoff = date.today() - timedelta(days=days)
    rows = session.execute(
        select(EpssScore.cve_id, EpssScore.as_of_date, EpssScore.score)
        .where(EpssScore.cve_id.in_(cve_ids), EpssScore.as_of_date >= cutoff)
        .order_by(EpssScore.cve_id, EpssScore.as_of_date)
    ).all()
    out: dict[str, list[tuple]] = {}
    for cve_id, as_of, score in rows:
        out.setdefault(cve_id, []).append((as_of, score))
    return out


def _bare_year(value) -> bool:
    """ColdFusion's "fix" of 2021 was NVD's "< 2021": the end of the old editions,
    not a release anyone installs."""
    return bool(re.fullmatch(r"(19|20)\d\d", str(value or "").strip()))


# Descriptions that say nothing of the flaw: VulnCheck's stand-in for a KEV
# entry NVD has not written up, and NVD's reserved and rejected markers. A row
# keeps its CVE id as the title rather than read "VulnCheck reports this CVE as
# exploited in the wild".
_STOCK_DESCRIPTION = re.compile(
    r"(vulncheck reports this cve as exploited|\*\* ?(reserved|reject)|rejected reason)", re.I)


def _row(finding: Finding, cve: Cve | None, kev: bool, history: list[tuple]) -> dict:
    state = Confidence(finding.confidence)
    ui = CONFIDENCE_UI[state]
    evidence = finding.evidence or {}
    # Rapid7 named fewer hosts than it found this on (confidence._note_unnamed).
    floor = bool(evidence.get("count_is_a_floor"))
    label, short = ui["label"], ui["short"]
    if state is Confidence.PRESENT_VERSION_UNKNOWN and evidence.get("hosts_on_unsupported_release"):
        # Still undecided, but on a release upstream no longer fixes: said, not
        # left to read as an ordinary unknown (confidence._note_unsupported).
        label, short = "Present, unsupported release", "Unsupported rel."

    # Shown as percentages (Posture said 45.6%, here 0.456);
    # the change is in percentage points. `epss_score` keeps the number.
    epss_label, delta_label, epss_score = "—", "—", None
    if history:
        latest = epss_score = history[-1][1]
        epss_label = epss_pct(latest)
        if len(history) > 1:
            delta = (latest - history[0][1]) * 100
            delta_label = f"{delta:+.1f} pts" if abs(delta) >= 0.05 else EPSS_FLAT

    name = finding.cve_id
    product = ""
    by_kev = False
    if cve:
        product = evidence.get("product_line") or display_name(cve.vendor, cve.product)
    if evidence.get("inventory_lists_product") == "no" and evidence.get("rapid7_product"):
        # Decided by Rapid7 alone: its check names the product (confidence._rapid7_only).
        product = f"{evidence['rapid7_product']} (per Rapid7)"
    elif evidence.get("kev_product"):
        # The filing names another vendor's product; KEV names the flaw's own
        # (resolve.kev_label).
        product = f"{evidence['kev_product']} (per KEV)"
        by_kev = True
    # Every row reads by its flaw, with the id on the line under it. Only the
    # KEV-labelled rows had a title; the rest showed their id twice.
    desc = clean_summary(cve.description) if cve else ""
    if desc and not _STOCK_DESCRIPTION.match(desc):
        # Prose usually opens by naming the product again; the column beside it
        # already says that, so drop the repetition where it still reads well.
        name = strip_leading_product(desc[:110], product)
    if by_kev and cve and cve.advisory_id and cve.origin == "redhat":
        product = f"{cve.advisory_id} · {product}"

    age = (_utcnow() - finding.first_seen).days if finding.first_seen else 0

    return {
        "id": finding.id,
        "cve_id": finding.cve_id,
        "name": name or finding.cve_id,
        "product": product or finding.cve_id,
        "plane": finding.plane,
        "confidence": state.value,
        "confidence_key": ui["key"],
        "confidence_label": label,
        "confidence_short": short,
        "confidence_color": ui["color"],
        "confidence_cls": ui["cls"],
        "assets": (f"{finding.asset_count:,}" + ("+" if floor else "")) if finding.asset_count else "—",
        "asset_count": finding.asset_count,
        "asset_count_is_floor": floor,
        "epss": epss_label,
        "epss_score": epss_score,
        "epss_delta": delta_label,
        "kev": kev,
        "age_days": max(age, 0),
        "owner": finding.owner_team or "—",
        "state": finding.state or FindingState.OPEN.value,
        "state_reason": finding.state_reason,
        "state_by": finding.state_by,
        "review_at": finding.review_at,
        "review_overdue": bool(finding.review_at and finding.review_at < _utcnow()),
        "ticket": "—",  # advisory only: nothing raises a ticket
        "score": finding.score,
    }


# How bad a confidence state is, for rolling a product group up to its WORST
# finding. A group is never averaged: the mean EPSS of 4,826 kernel CVEs buries
# the one KEV entry that actually needs reading, which is the opposite of what
# a summary is for. Same rule the Wall already follows for answerable %.
CONFIDENCE_SEVERITY = {
    Confidence.VULNERABLE.value: 4,
    Confidence.PRESENT_VERSION_UNKNOWN.value: 3,  # known present, version unresolved
    Confidence.NOT_SCANNED.value: 2,              # no coverage on the host
    Confidence.OUTSIDE_TOOLSET.value: 1,          # cannot be seen at all
    Confidence.CONFIRMED_ABSENT.value: 0,
}


def _cve_product_names(session: Session) -> dict[str, str]:
    """cve_id -> the product label the table shows.

    The label is derived (vendor + product), not stored, so grouping and search
    have to derive it the same way the row does or the group counts would not
    match the rows inside it. 685 vendor/product pairs across ~9k CVEs, so
    building this per request is cheaper than keeping a second copy in sync.
    """
    rows = session.execute(select(Cve.cve_id, Cve.vendor, Cve.product)).all()
    names = {cid: display_name(vendor, product) for cid, vendor, product in rows}
    # A CVE spanning a product line carries the line's name on its findings
    # (resolve.run): one field out of the JSON, not every CVE's ranges.
    line = func.json_extract(Finding.evidence, "$.product_line")
    names.update(session.execute(
        select(Finding.cve_id, line).where(line.is_not(None)).distinct()).all())
    return names


def _group_label(cve_id, rapid7_product, kev_product, line, names) -> str:
    """The product label a finding's group heads (threat_groups). Search,
    drill-down and muting match this, so what is on screen is what is found."""
    return (f"{rapid7_product} (per Rapid7)" if rapid7_product
            else f"{kev_product} (per KEV)" if kev_product
            else line or names.get(cve_id) or cve_id)


def _finding_labels(session: Session) -> list[tuple[int, str, str]]:
    """(finding id, CVE id, the label its group shows) for every finding. A row
    reading "Google Brotli (per KEV)" was not found by "brotli": the match was
    against NVD's "Node.js", a name nowhere on screen."""
    names = _cve_product_names(session)
    rows = session.execute(select(
        Finding.id, Finding.cve_id,
        func.json_extract(Finding.evidence, "$.rapid7_product"),
        func.json_extract(Finding.evidence, "$.kev_product"),
        func.json_extract(Finding.evidence, "$.product_line"),
    )).all()
    return [(fid, cid, _group_label(cid, r7, kev, line, names)) for fid, cid, r7, kev, line in rows]


def _listed(values):
    """`values` as a one-column select from a single bound JSON array, for IN
    and NOT IN. One variable per value put a search for "cve" past SQLite's
    32,766 and it answered 500."""
    each = func.json_each(json.dumps(sorted(values))).table_valued("value")
    return select(each.c.value)


def _latest_epss(session: Session) -> dict[str, float]:
    """The most recent EPSS score per CVE."""
    newest = (
        select(EpssScore.cve_id, func.max(EpssScore.as_of_date).label("as_of"))
        .group_by(EpssScore.cve_id)
        .subquery()
    )
    rows = session.execute(
        select(EpssScore.cve_id, EpssScore.score).join(
            newest,
            (EpssScore.cve_id == newest.c.cve_id)
            & (EpssScore.as_of_date == newest.c.as_of),
        )
    ).all()
    return {cve_id: score for cve_id, score in rows}


def _filtered(
    session: Session,
    plane: str | None,
    confidence: str | None,
    state: str | None,
    since: str | None,
    q: str | None = None,
    product: str | None = None,
    exclude: list[str] | None = None,
    kev: bool = False,
):
    """The one place the analyst filters are applied.

    Both the flat table and the grouped view go through this, so a group saying
    "792" and the rows that open underneath it cannot disagree.
    """
    stmt = select(Finding).order_by(Finding.score.desc())

    # A search looks across every date: Brotli, published before the default
    # 7 days, came back as nothing while its group sat on "All time".
    if q and q.strip():
        key = "all"
    else:
        key = since if since in TIME_RANGES else DEFAULT_RANGE
    days = TIME_RANGES[key]
    if days is not None:
        cutoff = _utcnow() - timedelta(days=days)
        stmt = stmt.where(Finding.cve_id.in_(select(Cve.cve_id).where(Cve.published_at >= cutoff)))

    # Default view is undecided work. Accepted and closed findings are filtered
    # out, never hidden - "all" and the explicit states bring them straight back.
    if state in (None, "", "open"):
        stmt = stmt.where(Finding.state == FindingState.OPEN.value)
    elif state != "all":
        stmt = stmt.where(Finding.state == state)
    if plane and plane != "all":
        stmt = stmt.where(Finding.plane == plane)
    if confidence and confidence != "all":
        if confidence == "unknown":
            stmt = stmt.where(Finding.confidence.in_(UNKNOWN_STATES))
        else:
            stmt = stmt.where(Finding.confidence == confidence)
    # On a KEV list (CISA's or VulnCheck's: the board's kev flag is either).
    # Server-side so a KEV view is exact rather than a client filter over a
    # capped page of rows (the Overview and Wall banner).
    if kev:
        stmt = stmt.where(Finding.cve_id.in_(select(KevEntry.cve_id)))

    # Search, drill-down and muting all resolve through the derived label.
    if q or product or exclude:
        labels = _finding_labels(session)
        if exclude:
            # Muted products. Applied server-side so the flat table and the
            # grouped table agree - muting something in one view and having it
            # reappear in the other would make the mute untrustworthy.
            unwanted = set(exclude)
            dropped = {f for f, _c, label in labels if label in unwanted}
            stmt = stmt.where(Finding.id.not_in(_listed(dropped)))
        if product:
            wanted = {f for f, _c, label in labels if label == product}
            stmt = stmt.where(Finding.id.in_(_listed(wanted)))
        if q:
            # Product name and CVE id only. Searching descriptions would make
            # "chrome" match every advisory that merely mentions Chrome, which
            # is the noise this box exists to remove.
            needle = q.strip().lower()
            hits = {f for f, c, label in labels if needle in label.lower() or needle in c.lower()}
            stmt = stmt.where(Finding.id.in_(_listed(hits)))

    return stmt, key, days


@router.get("/api/threats")
def threats(
    session: Session = Depends(get_session),
    plane: str | None = Query(None),
    confidence: str | None = Query(None),
    state: str | None = Query(None),
    since: str | None = Query(None, description="one of TIME_RANGES"),
    q: str | None = Query(None, description="product name or CVE id"),
    product: str | None = Query(None, description="exact product label, for one group"),
    exclude: list[str] | None = Query(None, description="muted product labels"),
    kev: bool = Query(False, description="only CVEs on a KEV list (CISA or VulnCheck)"),
    limit: int = Query(200, ge=1, le=5000),
) -> dict:
    stmt, key, days = _filtered(session, plane, confidence, state, since, q, product, exclude, kev)

    def _count(statement) -> int:
        return session.execute(
            select(func.count()).select_from(statement.order_by(None).subquery())
        ).scalar() or 0

    matched = _count(stmt)
    # What muting removed, so the view can always say how much it is hiding.
    excluded = 0
    if exclude:
        base, _, _ = _filtered(session, plane, confidence, state, since, q, product, kev=kev)
        excluded = _count(base) - matched
    findings = list(session.execute(stmt.limit(limit)).scalars())
    total = session.execute(select(func.count()).select_from(Finding)).scalar() or 0

    cve_ids = [f.cve_id for f in findings]
    cves = {
        c.cve_id: c
        for c in session.execute(select(Cve).where(Cve.cve_id.in_(cve_ids))).scalars()
    } if cve_ids else {}
    kev_ids = set(
        session.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(cve_ids))).scalars()
    ) if cve_ids else set()
    history = _epss_history(session, cve_ids)

    rows = [
        _row(f, cves.get(f.cve_id), f.cve_id in kev_ids, history.get(f.cve_id, []))
        for f in findings
    ]
    return {
        "rows": rows,
        "shown": len(rows),
        # How many matched the filters, as opposed to how many fitted in `limit`.
        # Without this the table cannot tell you it is truncating you.
        "matched": matched,
        "truncated": matched > len(rows),
        "total": total,
        "since": key,
        "since_days": days,
        "ranges": list(TIME_RANGES),
        "q": q or "",
        "product": product or "",
        "excluded": excluded,
    }


@router.get("/api/threat-groups")
def threat_groups(
    session: Session = Depends(get_session),
    plane: str | None = Query(None),
    confidence: str | None = Query(None),
    state: str | None = Query(None),
    since: str | None = Query(None),
    q: str | None = Query(None),
) -> dict:
    """One row per product, summarised by its worst finding.

    This exists because the flat table is capped: on the 30-day view 157 of 200
    rows were Google Chrome, so 220 other products were not filtered out, they
    fell off the bottom of the limit with nothing on screen saying so. Groups
    are aggregates over the whole matching set, so every product appears.
    """
    stmt, key, days = _filtered(session, plane, confidence, state, since, q)

    rows = session.execute(
        stmt.order_by(None).with_only_columns(
            Finding.id, Finding.cve_id, Finding.plane, Finding.confidence,
            Finding.asset_count, Finding.score,
            # One field out of the JSON in SQL: parsing every finding's
            # evidence in Python to read a flag costs more than the query.
            func.json_extract(Finding.evidence, "$.count_is_a_floor"),
            func.json_extract(Finding.evidence, "$.rapid7_product"),
            func.json_extract(Finding.evidence, "$.kev_product"),
            func.json_extract(Finding.evidence, "$.product_line"),
        )
    ).all()

    names = _cve_product_names(session)
    epss = _latest_epss(session)
    kev_ids = set(session.execute(select(KevEntry.cve_id)).scalars())

    groups: dict[str, dict] = {}
    for fid, cve_id, fplane, conf, assets, score, floor, rapid7_product, kev_product, line in rows:
        # A handful of CISA advisories carry no vendor or product. Labelling
        # them by CVE id keeps them visible and countable; a blank heading or a
        # catch-all "other" bucket would just be a place for them to get lost.
        # Decided by Rapid7 alone, it carries Rapid7's product, as its row does.
        label = _group_label(cve_id, rapid7_product, kev_product, line, names)
        g = groups.get(label)
        if g is None:
            g = groups[label] = {
                "product": label,
                "count": 0,
                "planes": set(),
                "worst_confidence": Confidence.CONFIRMED_ABSENT.value,
                "max_assets": 0,
                "max_assets_is_floor": False,
                "_per_cve": {},
                "kev": False,
                "max_epss": None,
                "_top_score": None,
                "top_id": fid,
                "top_cve": cve_id,
            }
        g["count"] += 1
        g["planes"].add(fplane)
        if (assets or 0) > g["max_assets"] or ((assets or 0) == g["max_assets"] and floor):
            g["max_assets"] = assets or 0
            g["max_assets_is_floor"] = bool(floor)
        # One CVE's hosts on both planes: the KEV banner's number. PHP2Shell's
        # group said 5 (its largest finding) beside a banner of 7.
        per = g["_per_cve"].setdefault(cve_id, [0, False])
        per[0] += assets or 0
        per[1] = per[1] or bool(floor)
        if cve_id in kev_ids:
            g["kev"] = True
        if CONFIDENCE_SEVERITY.get(conf, 0) > CONFIDENCE_SEVERITY.get(g["worst_confidence"], 0):
            g["worst_confidence"] = conf
        value = epss.get(cve_id)
        if value is not None and (g["max_epss"] is None or value > g["max_epss"]):
            g["max_epss"] = value
        if g["_top_score"] is None or (score or 0) > g["_top_score"]:
            g["_top_score"] = score or 0
            g["top_id"] = fid
            g["top_cve"] = cve_id

    top_cves = {g["top_cve"] for g in groups.values()}
    headlines = {
        c.cve_id: c
        for c in session.execute(select(Cve).where(Cve.cve_id.in_(top_cves))).scalars()
    } if top_cves else {}

    out = []
    for g in groups.values():
        ui = CONFIDENCE_UI[Confidence(g["worst_confidence"])]
        hosts = max(g["_per_cve"].values(), key=lambda p: (p[0], p[1]))
        cve = headlines.get(g["top_cve"])
        headline = g["top_cve"]
        if cve:
            desc = clean_summary(cve.description)
            if desc:
                headline = strip_leading_product(desc[:110], g["product"])
        out.append({
            "product": g["product"],
            "unattributed": g["product"] == g["top_cve"],
            "count": g["count"],
            "planes": sorted(g["planes"]),
            "confidence_label": ui["label"],
            "confidence_short": ui["short"],
            "confidence_color": ui["color"],
            "confidence_cls": ui["cls"],
            "max_assets": g["max_assets"],
            "max_assets_is_floor": g["max_assets_is_floor"],
            "hosts": hosts[0],
            "hosts_is_floor": hosts[1],
            "kev": g["kev"],
            "max_epss": round(g["max_epss"], 3) if g["max_epss"] is not None else None,
            "top_id": g["top_id"],
            "top_cve": g["top_cve"],
            "headline": headline or g["top_cve"],
            "score": g["_top_score"] or 0,
        })

    # Ordered by the worst finding in each group - the same score the flat
    # table sorts by, so switching views does not reshuffle the priorities.
    out.sort(key=lambda g: (-g["score"], -g["count"], g["product"]))

    return {
        "groups": out,
        "group_count": len(out),
        "matched": len(rows),
        "since": key,
        "since_days": days,
        "q": q or "",
    }


@router.get("/api/threats/{finding_id}")
def threat_detail(finding_id: int, session: Session = Depends(get_session)) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="No such finding")

    cve = session.get(Cve, finding.cve_id)
    kev = session.get(KevEntry, finding.cve_id)
    history = _epss_history(session, [finding.cve_id]).get(finding.cve_id, [])

    row = _row(finding, cve, kev is not None, history)

    # Which sources actually told us about this, and the specific items they
    # carried. The provenance is the point, and a source name with no link is
    # not provenance - it is a claim about provenance.
    carried_by = session.execute(
        select(Item.title, Item.url, Item.published_at, Source.name, Source.url)
        .join(Source, Source.id == Item.source_id)
        .where(Item.cve_id == finding.cve_id)
        .order_by(Item.published_at.desc())
        .limit(12)
    ).all()

    sources: list[dict] = []
    seen_feeds: set[str] = set()
    for _title, _url, _pub, feed_name, feed_url in carried_by:
        if feed_name in seen_feeds:
            continue
        seen_feeds.add(feed_name)
        sources.append({"name": feed_name, "url": feed_url})

    row.update(
        {
            "why": finding.why or "",
            "recommended_action": finding.recommended_action or "",
            # Rendered as-is in the drawer - see confidence.py.
            "evidence": [
                {"label": k.replace("_", " ").capitalize(), "value": _fmt(v)}
                for k, v in (finding.evidence or {}).items()
            ],
            "description": (cve.description if cve else None),
            "advisory_url": (cve.advisory_url if cve else None),
            "cvss": (cve.cvss_score if cve else None),
            "cvss_source": (cve.cvss_source if cve else None),
            "fixed_versions": [f for f in (cve.fixed_versions or []) if not _bare_year(f)]
                              if cve else None,
            # Fixes the filing carries, for a product the row no longer names:
            # regreSSHion's were macOS releases.
            "fixed_versions_for": (display_name(cve.vendor, cve.product)
                                   if cve and (finding.evidence or {}).get("kev_product") else None),
            "kev_details": (
                {
                    "date_added": kev.date_added,
                    "due_date": kev.due_date,
                    "known_ransomware": kev.known_ransomware,
                    "source": kev.source,
                }
                if kev
                else None
            ),
            "sources": sources,
            # The feed items that actually carried this CVE to us.
            "carried_by": [
                {
                    "title": title,
                    "url": url,
                    "source": feed_name,
                    "published_at": published_at,
                }
                for title, url, published_at, feed_name, _feed_url in carried_by
                if url
            ],
            # Canonical databases and the vendor advisory.
            "links": links.for_cve(
                finding.cve_id,
                advisory_id=(cve.advisory_id if cve else None),
                advisory_url=(cve.advisory_url if cve else None),
                vendor=(cve.vendor if cve else None),
                # The link goes to CISA's catalogue, so only for CVEs CISA lists.
                on_kev=kev is not None and kev.source == "cisa",
                has_epss=bool(history),
            ),
            "epss_series": [round(s, 5) for _d, s in history],
        }
    )
    return row


# How long a risk acceptance stands before it must be looked at again.
DEFAULT_REVIEW_DAYS = 90


@router.post("/api/threats/{finding_id}/decide")
def decide(
    finding_id: int,
    payload: dict = Body(...),
    session: Session = Depends(get_session),
) -> dict:
    """Record a human decision on a finding: accept the risk, close it, or reopen.

    ADVISORY ONLY. This writes down what a person decided. It does not patch,
    ticket, notify or suppress anything.

    An accepted finding stays on the board with its evidence intact - it is
    filtered, not hidden. Accepting risk that made a finding disappear would
    rebuild the exact failure this project exists to fix, one level up from
    the dropped-items problem.
    """
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="No such finding")

    state = str(payload.get("state", "")).strip().lower()
    valid = {s.value for s in FindingState}
    if state not in valid:
        raise HTTPException(status_code=400, detail=f"state must be one of {sorted(valid)}")

    reason = bounded("reason", payload.get("reason", ""))
    if state != FindingState.OPEN.value and not reason:
        # A decision with no reason is indistinguishable from a mistake later.
        raise HTTPException(
            status_code=400,
            detail="a reason is required when accepting or closing a finding",
        )

    now = _utcnow()
    finding.state = state
    # Deliberately NOT payload["by"]. Identity that the caller supplies is not
    # identity, and the UI never sent it anyway, so every decision on the board
    # was recorded against the constant "analyst". A `by` in the body is
    # ignored rather than rejected - it is not an error, it is just not
    # evidence. See app/core/identity.py.
    finding.state_by = current_user()
    finding.state_at = now

    if state == FindingState.OPEN.value:
        # Reopening clears the decision but keeps the audit trail in the reason.
        finding.state_reason = (
            f"REOPENED. Previous decision: {finding.state_reason}"
            if finding.state_reason else "Reopened"
        )
        finding.review_at = None
    else:
        finding.state_reason = reason
        if state == FindingState.ACCEPTED.value:
            days = payload.get("review_days") or DEFAULT_REVIEW_DAYS
            try:
                days = max(1, min(int(days), 730))
            except (TypeError, ValueError):
                days = DEFAULT_REVIEW_DAYS
            finding.review_at = now + timedelta(days=days)
        else:
            finding.review_at = None

    # The finding holds only the latest decision; the history keeps every one,
    # with who made it.
    session.add(DecisionHistory(
        finding_id=finding.id, cve_id=finding.cve_id, state=state,
        reason=reason or None, by=finding.state_by, at=now, review_at=finding.review_at))
    session.commit()
    return {
        "ok": True,
        "id": finding.id,
        "cve_id": finding.cve_id,
        "state": finding.state,
        "state_reason": finding.state_reason,
        "state_by": finding.state_by,
        "state_at": finding.state_at,
        "review_at": finding.review_at,
    }


@router.get("/api/threats/{finding_id}/history")
def decision_history(finding_id: int, session: Session = Depends(get_session)) -> dict:
    """Every decision recorded on one finding, oldest first."""
    if session.get(Finding, finding_id) is None:
        raise HTTPException(status_code=404, detail="No such finding")
    rows = session.execute(
        select(DecisionHistory).where(DecisionHistory.finding_id == finding_id)
        .order_by(DecisionHistory.at, DecisionHistory.id)
    ).scalars()
    return {"id": finding_id, "history": [
        {"state": h.state, "reason": h.reason, "by": h.by, "at": h.at,
         "review_at": h.review_at} for h in rows]}


@router.get("/api/decisions")
def decisions(session: Session = Depends(get_session)) -> dict:
    """Every finding a human has decided about, and which acceptances are overdue."""
    now = _utcnow()
    rows = list(
        session.execute(
            select(Finding)
            .where(Finding.state != FindingState.OPEN.value)
            .order_by(Finding.state_at.desc())
        ).scalars()
    )
    out = []
    overdue = 0
    for f in rows:
        is_overdue = bool(f.review_at and f.review_at < now)
        overdue += int(is_overdue)
        out.append({
            "id": f.id,
            "cve_id": f.cve_id,
            "plane": f.plane,
            "confidence": f.confidence,
            "state": f.state,
            "reason": f.state_reason,
            "by": f.state_by,
            "at": f.state_at,
            "review_at": f.review_at,
            "overdue": is_overdue,
        })
    return {
        "decisions": out,
        "total": len(out),
        "accepted": sum(1 for r in out if r["state"] == FindingState.ACCEPTED.value),
        "closed": sum(1 for r in out if r["state"] == FindingState.CLOSED.value),
        "overdue_reviews": overdue,
    }


# Built indexes, kept while the inventory is unchanged (without them
# /api/cve/<id>/hosts took 7.5-8s and /api/threats/<id>/assets 4-6s, about 3.8s
# of it per plane spent rebuilding this same index on every request). Keyed on
# the software register's inventory signature; the inventory job replaces the
# rows in one transaction and nothing updates them in place. The age limit is
# for AssetIndex's own clock, which judges a scan stale in hours: ten minutes'
# drift cannot move that.
_PLANE_MEMO: dict = {}
_PLANE_MEMO_S = 600


def _plane_index(session: Session, plane) -> AssetIndex:
    """One plane's software rows, matchable. Built once per plane, so the CVE
    drawer judging both planes and the CVEs beside it reads each plane once."""
    from app.routes.software import _inventory_signature

    sig = tuple(_inventory_signature(session))
    key = (id(session.get_bind()), plane)   # tests run many databases in one process
    hit = _PLANE_MEMO.get(key)
    if hit and hit[0] == sig and time.monotonic() - hit[1] < _PLANE_MEMO_S:
        return hit[2]
    index = _build_plane_index(session, plane)
    _PLANE_MEMO[key] = (sig, time.monotonic(), index)
    return index


def _build_plane_index(session: Session, plane) -> AssetIndex:
    # Columns, not entities: a plane holds ~90k software rows and building an
    # ORM object for each one costs more than the matching does.
    rows = session.execute(
        select(
            Asset.hostname, Asset.site, Asset.plane, Asset.vendor, Asset.product,
            Asset.version, Asset.last_scanned_at, Asset.agent_present,
            Asset.credentialed_scan, Asset.ip_address, Asset.assessed_for_vulns,
            Asset.os_release,
        ).where(Asset.plane == plane)
    ).all()
    return AssetIndex([
        AssetView(
            hostname=r.hostname, site=r.site, plane=r.plane, vendor=r.vendor,
            product=r.product, version=r.version, last_scanned_at=r.last_scanned_at,
            agent_present=r.agent_present, credentialed_scan=r.credentialed_scan,
            ip_address=r.ip_address, assessed_for_vulns=r.assessed_for_vulns,
            os_release=r.os_release,
        )
        for r in rows
    ])


def _host_buckets(session: Session, finding: Finding, cve: Cve, reports, *,
                  index: AssetIndex | None = None) -> tuple[dict, list, CveView]:
    """Every matched host's verdict for one finding, in the drawer's four
    buckets: (buckets, matching package rows, the CVE as the resolver saw it).
    The Analyst drawer and the KEV banner's CVE drawer both list hosts from
    here, so neither can disagree with the other or with the row."""
    line = (finding.evidence or {}).get("product_line")
    index = index if index is not None else _plane_index(session, finding.plane)

    view = CveView(
        cve_id=cve.cve_id, vendor=cve.vendor, product=cve.product,
        fixed_versions=cve.fixed_versions, cvss_score=cve.cvss_score,
        affected_ranges=cve.affected_ranges, redhat=getattr(cve, "redhat_record", None),
        description=getattr(cve, "description", None),
    )

    # for_cve, not by_product: one advisory names several products and the
    # resolver judges all of them. Listing only the filed product's hosts
    # would show fewer machines than the finding above it counted.
    matches = index.for_cve(view)

    # One host, several matching packages: the worst verdict decides, and
    # "unknown" beats "absent". Listing a host as clear because the last package
    # read happened to be a patched one would be the board's worst kind of lie.
    # Keyed by short name, as the resolver counts: 13 Windows machines under
    # two spellings (HOST and HOST.domain) listed 321 against a row of 308.
    worst: dict[str, tuple] = {}
    for asset in matches:
        # A Linux host's own OS entry decides nothing, as in the resolver
        # (confidence.is_linux_os_entry): CVE-2025-38352's list showed 22 hosts
        # "affected" against a row of 6, 16 of them Ubuntu OS entries.
        verdict = None if is_linux_os_entry(asset) else _asset_verdict(asset, view)
        current = worst.get(_short_name(asset.hostname))
        if current is None or _VERDICT_RANK[verdict] > _VERDICT_RANK[current[0]]:
            worst[_short_name(asset.hostname)] = (verdict, asset)

    # A host the version comparison could not decide is affected when Rapid7's
    # own check reports this CVE on it: the same rule the resolver applied, so
    # the list agrees with the row above it (app/core/scanner_reports.py).
    from app.jobs.eol_check import runtime_support
    undecided = any(v is None for v, _ in worst.values())
    # No match at all: Rapid7's reports may still name hosts in this plane, the
    # same rule the row used (confidence._rapid7_only).
    runtimes = runtime_support(session) if undecided else None
    # Hosts Rapid7 reports where the inventory lists no row for the product:
    # the same rule as the row (confidence._rapid7_only, _add_rapid7_unlisted).
    listed = {_short_name(a.hostname) for a in matches}
    rapid7_only = index.hosts_named(reports.hosts_reporting(view) - listed) if (
        reports is not None) else []

    # A host not cleared, on a runtime release upstream stopped fixing: the
    # same rule as the row (confidence._note_unsupported), any of its rows.
    # Undecided it gets its own group; affected it says why.
    ended: dict[str, tuple[str, AssetView]] = {}
    if runtimes is not None:
        for asset in matches:
            if worst[_short_name(asset.hostname)][0] is not False and _asset_verdict(asset, view) is not False:
                release = runtimes.ended(asset.product, asset.version)
                if release:
                    name, when = release
                    text = f"{name}, upstream support ended {when}" if when else name
                    ended.setdefault(_short_name(asset.hostname), (text, asset))

    buckets: dict[str, list[dict]] = {"affected": [], "unsupported": [], "unknown": [], "absent": []}
    for host, (verdict, asset) in worst.items():
        by_rapid7 = verdict is None and reports is not None and reports.reported(asset.hostname, view)
        key = ("affected" if verdict is True or by_rapid7
               else "absent" if verdict is False
               else "unsupported" if host in ended else "unknown")
        if key == "unsupported" or (key == "affected" and host in ended
                                    and verdict is not True):
            # Show the row that makes it so, not whichever package came last.
            asset = ended[host][1]
        buckets[key].append({
            "source": "rapid7" if by_rapid7 else "version",
            "in_inventory": True,
            "hostname": asset.hostname,
            "ip": asset.ip_address,
            "site": asset.site,
            "product": asset.product,
            "version": asset.version,
            "last_scanned_at": asset.last_scanned_at,
            "agent": asset.agent_present,
            "credentialed": asset.credentialed_scan,
            "release_ended": ended[host][0] if host in ended else None,
        })

    for asset in rapid7_only:
        buckets["affected"].append({
            "source": "rapid7", "in_inventory": False,
            "hostname": asset.hostname, "ip": asset.ip_address,
            "site": asset.site,
            "product": f"{reports.label_for(view) or line or display_name(cve.vendor, cve.product)}"
                       " (not in the software inventory)",
            "version": None, "last_scanned_at": asset.last_scanned_at,
            "agent": asset.agent_present, "credentialed": asset.credentialed_scan,
            "release_ended": None,
        })

    # Hosts Rapid7 reports this CVE on in other software, counted nowhere
    # above: the same rule as the row (confidence._add_rapid7_elsewhere). One
    # the comparison cleared or could not decide moves to "affected", saying
    # which software Rapid7 found it in.
    where = reports.elsewhere(view) if reports is not None else {}
    if where:
        counted = {_short_name(r["hostname"]) for r in buckets["affected"]}
        for key in ("unsupported", "unknown", "absent"):
            buckets[key] = [r for r in buckets[key] if _short_name(r["hostname"]) not in where]
        for asset in index.hosts_named(set(where) - counted):
            host = _short_name(asset.hostname)
            labels = sorted({reports.product_label(view, p) for p in where[host]})
            buckets["affected"].append({
                "source": "rapid7_elsewhere", "in_inventory": host in listed,
                "hostname": asset.hostname, "ip": asset.ip_address, "site": asset.site,
                "product": ", ".join(labels), "version": None,
                "last_scanned_at": asset.last_scanned_at, "agent": asset.agent_present,
                "credentialed": asset.credentialed_scan, "release_ended": None,
            })

    # Worst first, and inside a bucket the named hosts before the unnamed.
    for rows_ in buckets.values():
        rows_.sort(key=lambda r: (r["version"] is None, r["hostname"].lower()))
    return buckets, matches, view


@router.get("/api/threats/{finding_id}/assets")
def threat_assets(
    finding_id: int,
    session: Session = Depends(get_session),
    limit: int = Query(500, ge=1, le=5000),
) -> dict:
    """Which specific hosts this finding is about, and why each one.

    Deliberately recomputed through the SAME verdict the resolver used rather
    than a stored list: if this disagreed with the confidence state on the row
    above it, one of the two would be wrong and there would be no way to tell
    which. `_asset_verdict` is that single source of truth.
    """
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="No such finding")

    cve = session.get(Cve, finding.cve_id)
    if cve is None:
        return {
            "finding_id": finding_id, "cve_id": finding.cve_id,
            "product": finding.cve_id, "plane": finding.plane,
            "groups": [], "total": 0, "shown": 0, "truncated": False,
            "note": "No CVE record, so there is nothing to match the estate against.",
        }
    line = (finding.evidence or {}).get("product_line")

    from app.core import scanner_reports

    reports = scanner_reports.load(session)
    buckets, matches, view = _host_buckets(session, finding, cve, reports)

    LABELS = {
        "affected": ("Affected", "Version resolved below the fixed release, or Rapid7's own "
                                 "check reports it where the version could not be compared"),
        "unsupported": ("Unsupported release", "A third-party build (deb.sury.org) of a release "
                                               "upstream no longer fixes; the distribution does "
                                               "not patch it either"),
        "unknown": ("Version unknown", "Product present, version could not be resolved"),
        "absent": ("Not affected", "Version resolved outside the affected set"),
    }
    total = sum(len(v) for v in buckets.values())
    groups = []
    remaining = limit
    for key in ("affected", "unsupported", "unknown", "absent"):
        label, why = LABELS[key]
        shown = buckets[key][:max(remaining, 0)]
        remaining -= len(shown)
        groups.append({
            "key": key, "label": label, "why": why,
            "count": len(buckets[key]), "assets": shown,
        })

    return {
        "finding_id": finding_id,
        "cve_id": finding.cve_id,
        "product": line or display_name(cve.vendor, cve.product),
        "plane": finding.plane,
        "groups": groups,
        "total": total,
        "shown": sum(len(g["assets"]) for g in groups),
        "truncated": total > sum(len(g["assets"]) for g in groups),
        # The row's number counts matching PACKAGE ROWS below the fixed version;
        # this list counts HOSTS. A host running two vulnerable builds of the
        # same product is two rows and one machine, so the two legitimately
        # differ. Both are returned rather than quietly reconciled.
        "finding_asset_count": finding.asset_count,
        "counts": "hosts",
        "package_rows_matched": len(matches),
        "addresses_known": sum(
            1 for g in groups for a in g["assets"] if a["ip"]
        ),
        "rapid7_as_of": reports.as_of_text if reports else None,
        # Rapid7 found this on more hosts than its sweep kept names for, and
        # some hosts here are undecided: they may be among the rest.
        "rapid7_unnamed": _unnamed(reports, view, buckets),
    }


def _unnamed(reports, view, buckets) -> dict | None:
    rapid7_only = any(r["version"] is None and r["source"] == "rapid7"
                      and "(not in the software inventory)" in r["product"]
                      for r in buckets["affected"])
    if reports is None or not (buckets["unknown"] or buckets["unsupported"] or rapid7_only):
        return None
    unnamed = reports.unnamed(view)
    return {"named": unnamed[0], "total": unnamed[1]} if unnamed else None


def _counted(finding: Finding) -> bool:
    """What the KEV banner counts: open, and the resolver called it vulnerable."""
    return (finding.confidence == Confidence.VULNERABLE.value
            and finding.state == FindingState.OPEN.value)


def _utc_iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


@router.get("/api/cve/{cve_id}/hosts")
def cve_hosts(
    cve_id: str,
    session: Session = Depends(get_session),
    compare: str | None = Query(None, description="Other CVE ids, comma-separated: "
                                                  "which are on exactly these hosts"),
) -> dict:
    """The board's answer for one CVE, both planes together: the hosts behind
    the KEV banner's number, where each one's evidence comes from, and what
    each of Rapid7's two feeds says.

    The banner said 7 for PHP2Shell, its link opened the CVE lookup's 2 (the
    console sweep alone, from 08:54) and the Analyst page listed 5, 5, 2, 2
    (two CVEs, two planes): three true numbers, none saying which question it
    answered. This lists the 7 and says how the others relate.
    """
    cve_id = cve_id.strip().upper()
    cve = session.get(Cve, cve_id)
    findings = session.execute(
        select(Finding).where(Finding.cve_id == cve_id).order_by(Finding.plane)).scalars().all()
    if cve is None or not findings:
        raise HTTPException(status_code=404, detail="No finding for this CVE")

    from app.core import scanner_reports
    from app.core.eol import third_party_repository

    reports = scanner_reports.load(session)
    indexes: dict[str, AssetIndex] = {}

    def judged(finding: Finding, record: Cve) -> tuple[dict, CveView]:
        if finding.plane not in indexes:
            indexes[finding.plane] = _plane_index(session, finding.plane)
        buckets, _, view = _host_buckets(session, finding, record, reports,
                                         index=indexes[finding.plane])
        return buckets, view

    planes, hosts, board = [], {}, {}
    view = None
    for f in findings:
        buckets, view = judged(f, cve)
        for key, rows in buckets.items():
            for a in rows:
                board.setdefault(_short_name(a["hostname"]), (key, a["hostname"]))
        planes.append({
            "plane": f.plane, "finding_id": f.id, "counted": _counted(f),
            "confidence": CONFIDENCE_UI[Confidence(f.confidence)]["short"],
            "state": f.state, "state_by": f.state_by,
            "asset_count": f.asset_count or 0,
            "is_floor": bool((f.evidence or {}).get("count_is_a_floor")),
            "buckets": {k: len(v) for k, v in buckets.items()},
        })
        if not _counted(f):
            continue
        # Rapid7's reports under another product's name agree with a version
        # match too: its "cisco-anyconnect" is our Cisco Secure Client.
        where = reports.elsewhere(view) if reports is not None else {}
        for a in buckets["affected"]:
            if a["source"] == "rapid7_elsewhere":
                source = "rapid7_elsewhere"
            elif not a["in_inventory"]:
                source = "rapid7_unlisted"
            elif a["source"] == "rapid7":
                source = "rapid7"
            elif reports is not None and (reports.reported(a["hostname"], view)
                                          or _short_name(a["hostname"]) in where):
                source = "both"
            else:
                source = "version"
            hosts.setdefault(_short_name(a["hostname"]), {
                "hostname": a["hostname"], "plane": f.plane, "ip": a["ip"], "site": a["site"],
                "product": a["product"], "version": a["version"], "source": source,
                "third_party": third_party_repository(a["version"]) if source == "version" else None,
                "release_ended": a["release_ended"], "last_scanned_at": a["last_scanned_at"],
            })

    rapid7 = None
    if reports is not None:
        feeds = reports.by_feed(view)
        named = {h: board[h][1] if h in board else h for _, hs in feeds.values() for h in hs}
        titles = _rapid7_titles(reports, view)
        unnamed = reports.unnamed(view)
        rapid7 = {
            "hosts": len(named),
            "checks": titles,
            "unnamed": {"named": unnamed[0], "total": unnamed[1]} if unnamed else None,
            "feeds": [{
                "feed": feed,
                "at": _utc_iso(at),
                "hosts": sorted(({"hostname": named[h], "board": board.get(h, (None, None))[0]}
                                 for h in hs), key=lambda r: r["hostname"].lower()),
            } for feed, (at, hs) in sorted(feeds.items(), key=lambda kv: kv[0] != "sweep")],
        }

    # The CVEs beside it on the banner that are on exactly these machines:
    # PHP2Shell is two CVEs and one set of 7 hosts, not 14.
    same_as = []
    mine = set(hosts)
    for other in [c.strip().upper() for c in (compare or "").split(",") if c.strip()][:6]:
        record = session.get(Cve, other) if other != cve_id else None
        theirs = set()
        for f in (session.execute(select(Finding).where(Finding.cve_id == other)).scalars()
                  if record else []):
            if _counted(f):
                theirs |= {_short_name(a["hostname"]) for a in judged(f, record)[0]["affected"]}
        if mine and theirs == mine:
            same_as.append(other)

    order = {"both": 0, "version": 1, "rapid7": 2, "rapid7_unlisted": 3, "rapid7_elsewhere": 4}
    listed = sorted(hosts.values(), key=lambda h: (h["plane"], order[h["source"]], h["hostname"].lower()))
    line = next((ln for f in findings if (ln := (f.evidence or {}).get("product_line"))), None)
    return {
        "cve_id": cve_id,
        "product": line or display_name(cve.vendor, cve.product),
        "cvss": cve.cvss_score,
        "summary": (clean_summary(cve.description) or "")[:240],
        "total": len(listed),
        # The banner's number is the stored count, taken at the last resolve;
        # the list is today's. They differ only when Rapid7 changed since.
        "counted_at_resolve": sum(p["asset_count"] for p in planes if p["counted"]),
        "count_is_a_floor": any(p["is_floor"] for p in planes if p["counted"]),
        "by_source": {k: sum(1 for h in listed if h["source"] == k) for k in order},
        "third_party": sorted({h["third_party"] for h in listed if h["third_party"]}),
        "planes": planes,
        "hosts": listed,
        "rapid7": rapid7,
        "same_hosts_as": same_as,
    }


def _rapid7_titles(reports, view) -> list[str]:
    """Rapid7's own check titles for this CVE and product, from the sweep."""
    from app.jobs.reconcile import _same_product

    return sorted({t for p, t in reports.titles.get(str(view.cve_id).upper(), [])
                   if _same_product(view, p)})


@router.get("/api/movers")
def movers(session: Session = Depends(get_session),
           limit: int = Query(5, ge=1, le=100)) -> list[dict]:
    """CVEs whose EPSS moved most, among the ones we actually track.

    TWO PASSES, BECAUSE THE SPARKLINE IS ONLY DRAWN FOR THE WINNERS. The first
    version asked for 30 days of EPSS history for every tracked CVE -- around
    24,000 ids against a 357,665-row table -- built a Python list per CVE, and
    then threw all but five away. It was the slowest endpoint on the board at
    0.97s warm, and all but a few milliseconds of that was history nobody saw.

    Now the ranking is done in SQL over the same index, which returns one row
    per CVE rather than thirty, and only the top `limit` come back for their
    series. Same answer, two small queries instead of one large one.
    """
    cutoff_date = date.today() - timedelta(days=30)

    # First and last score inside the window, per CVE, computed by SQLite.
    # MIN/MAX on as_of_date pick the endpoints; the correlated scalar selects
    # read the score at each. Restricted to CVEs we have a finding for, which is
    # what "among the ones we actually track" means.
    e = EpssScore.__table__
    first_last = (
        select(
            e.c.cve_id,
            func.min(e.c.as_of_date).label("first_day"),
            func.max(e.c.as_of_date).label("last_day"),
            func.count().label("days"),
        )
        .where(e.c.as_of_date >= cutoff_date,
               e.c.cve_id.in_(select(distinct(Finding.cve_id))))
        .group_by(e.c.cve_id)
        .having(func.count() > 1)
    ).subquery()

    first_score = (
        select(e.c.score)
        .where(e.c.cve_id == first_last.c.cve_id,
               e.c.as_of_date == first_last.c.first_day)
        .scalar_subquery()
    )
    last_score = (
        select(e.c.score)
        .where(e.c.cve_id == first_last.c.cve_id,
               e.c.as_of_date == first_last.c.last_day)
        .scalar_subquery()
    )

    ranked = session.execute(
        select(first_last.c.cve_id, first_score, last_score, first_last.c.days)
        .order_by(func.abs(last_score - first_score).desc())
        .limit(limit)
    ).all()

    # Only now fetch the points, and only for the handful being drawn.
    history = _epss_history(session, [r[0] for r in ranked], days=30)

    rows = []
    for cve_id, start, end, days in ranked:
        series = [s for _d, s in history.get(cve_id, [])]
        rows.append(
            {
                "cve_id": cve_id,
                "url": links.epss(cve_id),
                "nvd_url": links.nvd(cve_id),
                "start": round(start, 5),
                "end": round(end, 5),
                "delta": round(end - start, 5),
                "series": [round(s, 5) for s in series],
                "days": days,
            }
        )
    return rows


@router.get("/api/coverage-by-site")
def coverage_by_site(session: Session = Depends(get_session)) -> list[dict]:
    """Coverage per site, by console MEMBERSHIP rather than by placement.

    A host belongs to every site the console puts it in. Reading this off
    `Asset.site` - which holds one site per host so the estate totals stay a
    partition - meant sites whose hosts had been placed elsewhere had no row at
    all: "Demo External - Hosting" holds five assets and did not appear.

    The rows therefore sum to more than the estate. That is the honest answer
    to "how covered is this site", and the previous answer for four of them
    was silence.
    """
    membership = hosts_by_site(session)
    covered = covered_hostnames(session, covered_asset_clause())

    rows = [
        {
            "site": site,
            "known": len(hosts),
            "uncovered": len(hosts - covered),
            "covered": len(hosts & covered),
        }
        for site, hosts in membership.items()
    ]
    # Worst coverage first. Sorting by size put the 1,398-asset agent site
    # at the top every time, which is the least interesting row on the
    # tile: it is where everything is, not where anything is wrong.
    rows.sort(key=lambda r: (-r["uncovered"], -r["known"], r["site"]))
    return rows
