"""/api/vendors - the sub-processor watchlist and its match state.

GUARDRAIL 2. A vendor row shows WATCHLIST STATE only: whether the feed matched
anything naming that vendor. It never says, implies, or renders that a named
company has been breached. A screenshot of this view must not be able to libel
anyone on Acme's sub-processor list.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.core.matching import ACCEPTED_BLIND_SPOTS, GENERIC_SUPPLIER_ALIASES, PRODUCT_NOT_SUPPLIER
from app.models import Item, Vendor, VendorMatch

router = APIRouter()

# The only three states a vendor row may ever be in.
# Every state is about the last WINDOW_DAYS (the counts were
# all-time under a "30d" label, so a supplier named once in 2024 never went
# quiet, and "Feed match · open" never closed).
WINDOW_DAYS = 30
STATES = {
    "quiet": {"label": "Quiet · 30d", "cls": "c-plain"},
    "watching": {"label": "Named · 30d", "cls": "c-unk1"},
    "matched": {"label": "Named often · 30d", "cls": "c-bad"},
    # NOT a quiet vendor. "Quiet" says the feeds mentioned nobody; this says
    # the feeds were never asked, because every alias this supplier has is an
    # ordinary English word that had to be banned to stop it matching prose.
    # Showing it as quiet would turn an accepted blind spot into reassurance,
    # which is the one thing this board must never do.
    "unwatched": {"label": "Not watchable by name", "cls": "c-unk1"},
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _still_names(alias: str):
    """SQL for "this row's item still names the supplier once its product names
    are taken out" (matching.PRODUCT_NOT_SUPPLIER). Rows recorded before that
    rule stay in the table until their item is collected again; this keeps them
    out of the counts meanwhile. A substring test, which is looser than the
    collector's whole-word one: it can only keep a row, never drop a real one."""
    text = func.lower(Item.title + " " + func.coalesce(Item.summary, ""))
    for phrase in PRODUCT_NOT_SUPPLIER[alias]:
        text = func.replace(text, phrase, " ")
    return (func.lower(VendorMatch.matched_on) != alias) | text.like(f"%{alias}%")


def _counts(q):
    """The two read-time rules every count and list here applies."""
    q = q.where(func.lower(VendorMatch.matched_on).not_in(sorted(GENERIC_SUPPLIER_ALIASES)))
    for alias in PRODUCT_NOT_SUPPLIER:
        q = q.where(_still_names(alias))
    return q


def _counted(session: Session, since: datetime | None = None):
    """VendorMatch rows that count, joined to their item: not matched on a
    generic alias (old rows from before it was dropped stay in the table) and,
    with `since`, the item published (else matched) since then."""
    when = func.coalesce(Item.published_at, VendorMatch.created_at)
    q = _counts(select(VendorMatch.vendor_id, func.count(), func.max(when))
                .join(Item, Item.id == VendorMatch.item_id))
    if since is not None:
        q = q.where(when >= since)
    return {vid: (n, last) for vid, n, last in session.execute(q.group_by(VendorMatch.vendor_id)).all()}


@router.get("/api/vendors")
def vendors(session: Session = Depends(get_session), tier: int | None = None) -> dict:
    stmt = select(Vendor).where(Vendor.active.is_(True))
    if tier:
        stmt = stmt.where(Vendor.tier == tier)

    rows = list(session.execute(stmt.order_by(Vendor.tier, Vendor.name)).scalars())

    window = _counted(session, _utcnow() - timedelta(days=WINDOW_DAYS))
    ever = _counted(session)

    out = []
    for v in rows:
        matches = window.get(v.id, (0, None))[0]
        blind = ACCEPTED_BLIND_SPOTS.get(v.name)
        if blind:
            # Checked FIRST: a supplier we cannot match will always have zero
            # matches, and the zero must not be read as silence from the feeds.
            state = "unwatched"
        elif matches >= 3:
            state = "matched"
        elif matches > 0:
            state = "watching"
        else:
            state = "quiet"

        out.append(
            {
                "name": v.name,
                "touches": v.touches,
                "tier": v.tier,
                "owner_team": v.owner_team,
                "category": v.category,
                # Watchlist state only. Never an assertion about the vendor.
                "state": state,
                "state_label": STATES[state]["label"],
                "state_cls": STATES[state]["cls"],
                "matches": matches,
                "matches_all_time": ever.get(v.id, (0, None))[0],
                "last_matched_at": ever.get(v.id, (0, None))[1],
                # The reason, verbatim, so the page never has to paraphrase it.
                "blind_spot": blind,
            }
        )

    tiers = {t: sum(1 for r in out if r["tier"] == t) for t in (1, 2, 3)}
    return {
        "generated_at": _utcnow(),
        "vendors": out,
        "total": len(out),
        "tiers": tiers,
        "window_days": WINDOW_DAYS,
        "matched": sum(1 for r in out if r["state"] in ("watching", "matched")),
        "disclaimer": (
            "Status reflects watchlist state only - whether a collected feed item named "
            "that vendor. No vendor here is depicted as having been breached."
        ),
    }


@router.get("/api/vendors/{name}/matches")
def vendor_matches(name: str, session: Session = Depends(get_session)) -> dict:
    """What actually named this vendor, so a state can be checked against source."""
    vendor = session.execute(select(Vendor).where(Vendor.name == name)).scalar_one_or_none()
    if vendor is None:
        return {"vendor": name, "matches": []}

    when = func.coalesce(Item.published_at, VendorMatch.created_at)
    base = _counts(select(Item, VendorMatch)
                   .join(VendorMatch, VendorMatch.item_id == Item.id)
                   .where(VendorMatch.vendor_id == vendor.id))
    total = session.execute(select(func.count()).select_from(base.subquery())).scalar() or 0
    rows = session.execute(base.order_by(when.desc()).limit(25)).all()

    return {
        "vendor": vendor.name,
        "tier": vendor.tier,
        "owner_team": vendor.owner_team,
        "total": total,
        "matches": [
            {
                "title": item.title,
                "url": item.url,
                "matched_on": match.matched_on,
                "published_at": item.published_at,
            }
            for item, match in rows
        ],
    }


@router.get("/api/coverage")
def coverage(session: Session = Depends(get_session)) -> list[dict]:
    """Advisory feeds vs estate. Rebuilt from the inventory by the enrich job."""
    from app.routes.intake import advisory_coverage

    return advisory_coverage(session)


@router.get("/api/product-coverage")
def product_coverage(
    session: Session = Depends(get_session),
    min_hosts: int = Query(25, ge=0, le=100_000),
    limit: int = Query(40, ge=1, le=500),
) -> dict:
    """Products we run in numbers that have never matched a CVE.

    The advisory-coverage panel answers "is there a feed for this vendor?".
    This answers the harder question one level down: "does anything we collect
    ever actually match this product?"

    A product here is not necessarily safe. It is UNEXAMINED - and a product
    nothing matches looks exactly like a product with no vulnerabilities. This
    panel is what stops that being silent.

    Two causes, and they are not equally likely. Cross-checking our results
    against Rapid7's own matches measured the join at 99.4% accurate, so almost
    every row here means no CVE for that product was published or modified
    inside the collection window - NOT that the name failed to match. The
    `vendor_is_tracked` flag separates the two so nobody goes bug-hunting for a
    naming problem that is really a window problem.
    """
    from app.core.matching import product_key, vendor_key
    from app.models import Asset, Cve

    footprint = session.execute(
        select(Asset.vendor, Asset.product, func.count(func.distinct(Asset.hostname)))
        .group_by(Asset.vendor, Asset.product)
        .having(func.count(func.distinct(Asset.hostname)) >= min_hosts)
        .order_by(func.count(func.distinct(Asset.hostname)).desc())
    ).all()

    known = {
        (vendor_key(v), product_key(p))
        for v, p in session.execute(select(Cve.vendor, Cve.product)).all()
        if v
    }
    known_vendors = {v for v, _ in known}

    unmatched, matched = [], 0
    for vendor, product, hosts in footprint:
        key = (vendor_key(vendor), product_key(product))
        if key in known:
            matched += 1
            continue
        unmatched.append({
            "vendor": vendor,
            "product": product,
            "hosts": hosts,
            # Distinguishing these two matters: the first is a naming problem
            # we can fix, the second may simply be a product with no CVEs.
            "vendor_is_tracked": key[0] in known_vendors,
            # Deliberately NOT called a naming gap. Cross-checking against
            # Rapid7's own matches measured our join at 99.4% accurate, so the
            # overwhelming cause of a product having no CVE is that no CVE for
            # it was published or modified inside the collection window - not
            # that we failed to recognise the name. Calling every row a name
            # mismatch would send someone hunting a bug that is not there.
            "why": (
                "We collect CVEs for this vendor, but none for this product "
                "inside the current collection window"
                if key[0] in known_vendors else
                "No CVE we hold names this vendor at all"
            ),
        })

    return {
        "min_hosts": min_hosts,
        "products_examined": len(footprint),
        "products_matched": matched,
        "products_unmatched": len(unmatched),
        "match_rate_pct": round(matched / max(len(footprint), 1) * 100, 1),
        "rows": unmatched[:limit],
        "note": (
            "These products are UNEXAMINED, not clear. A product nothing matches "
            "looks identical to a product with no vulnerabilities."
        ),
    }
