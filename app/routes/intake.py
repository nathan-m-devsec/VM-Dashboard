"""/api/intake - lanes, counts, and the dropped items with their reasons.

The dropped list with a working Reinstate button is the whole point of this
view. It is how a gate mistake becomes visible instead of becoming silence.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from app.core.lanes import LANES
from app.core.matching import display_name
from app.core.timerange import TIME_RANGES, published_since, resolve
from app.core.identity import current_user
from app.db import get_session
from app.models import AdvisoryCoverage, Disposition, Item, ItemDisposition, Source
from app.routes.wall import lane_counts

router = APIRouter()



def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# How a dropped item is characterised for review. This is a prompt for a human,
# never an automatic reinstatement.
def _verdict(item: Item, reason: str) -> tuple[str, str]:
    text = f"{item.title} {item.summary or ''}".lower()
    if any(
        term in text
        for term in ("breach", "ransomware", "extortion", "compromise", "leaked", "exploited")
    ):
        return "situational", "Worth a second look"
    if "relevance" in reason and "0.0" in reason:
        return "ok", "Correctly dropped"
    return "check", "Review"


# Limit each lane so one source cannot dominate the list. The response
# reports omitted rows through dropped_lane_summary().
PER_LANE_CAP = 12


def dropped_items(session: Session, limit: int = 40, since: str = "all",
                  per_lane: int = PER_LANE_CAP) -> list[dict]:
    """Items every applicable lane dropped. Anything one lane kept is not here.

    "Kept by no lane" is asked of SQLite rather than of Python. Pulling every
    dropped row back to filter forty out of it built 14,038 ORM objects per
    request and made this the slowest endpoint on the board; the correlated
    NOT EXISTS below reads the same rows through ix_disp_item instead.

    Still deduplicated here, not in SQL: two lanes can drop the same item, and
    which of those rows a reader should see is decided by the ORDER BY - the
    highest-scoring drop first. A DISTINCT would pick arbitrarily.

    PER_LANE_CAP then limits how many rows any one lane may contribute, so the
    list cannot become a single lane's output. It shortens the list rather than
    reordering it; see the note on PER_LANE_CAP for why that is the trade.
    """
    # Aliased: the outer query already joins item_disposition, so an unaliased
    # subquery correlates BOTH tables away and compiles to no FROM clause at all.
    other = aliased(ItemDisposition)
    kept = (
        select(other.id)
        .where(
            other.item_id == Item.id,
            other.disposition != Disposition.DROPPED.value,
        )
        .exists()
    )

    stmt = (
        select(Item, ItemDisposition, Source)
        .join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .join(Source, Source.id == Item.source_id)
        .where(ItemDisposition.disposition == Disposition.DROPPED.value, ~kept)
        .order_by(ItemDisposition.score.desc(), Item.collected_at.desc())
    )
    rows = session.execute(published_since(stmt, since)).all()

    out: list[dict] = []
    seen: set[int] = set()
    from_lane: Counter[str] = Counter()
    for item, disp, source in rows:
        if len(out) >= limit:
            break
        # Deduplicate BEFORE the cap, so a lane does not spend its allowance on
        # a row another lane already showed.
        if item.id in seen:
            continue
        seen.add(item.id)
        if per_lane and from_lane[disp.lane] >= per_lane:
            continue
        from_lane[disp.lane] += 1
        verdict, label = _verdict(item, disp.reason)
        out.append(
            {
                "item_id": item.id,
                "title": item.title,
                "url": item.url,
                "source": source.name,
                "lane": LANES[disp.lane].label if disp.lane in LANES else disp.lane,
                "reason": disp.reason,
                "score": disp.score,
                "published_at": item.published_at,
                "reinstated": disp.reinstated_at is not None,
                "verdict": verdict,
                "verdict_label": label,
            }
        )
    return out


def dropped_lane_summary(session: Session, since: str = "all",
                         shown: list[dict] | None = None) -> list[dict]:
    """Per lane: how many it dropped in this range, and how many are on screen.

    `shown` is counted from the rows dropped_items() actually returned rather
    than recomputed from PER_LANE_RESERVE. The two differ whenever the backfill
    pass runs, which is most of the time, and a summary that disagrees with the
    list beside it is worse than no summary.

    A list that elides rows without saying so is the thing this page exists to
    prevent, so the remainder is reported. Same convention as the intel page's
    Block: say what each step removed, and a shortened list never quietly
    claims to be the whole one.
    """
    kept = set(
        session.execute(
            select(ItemDisposition.item_id).where(
                ItemDisposition.disposition != Disposition.DROPPED.value
            )
        ).scalars()
    )
    rows = session.execute(
        published_since(
            select(ItemDisposition.lane, ItemDisposition.item_id)
            .join(Item, Item.id == ItemDisposition.item_id)
            .where(ItemDisposition.disposition == Disposition.DROPPED.value),
            since,
        )
    ).all()

    by_lane: Counter[str] = Counter()
    seen: set[int] = set()
    for lane, item_id in rows:
        if item_id in kept or item_id in seen:
            continue
        seen.add(item_id)
        by_lane[LANES[lane].label if lane in LANES else lane] += 1

    on_screen: Counter[str] = Counter(r["lane"] for r in (shown or []))
    return [
        {
            "lane": label,
            "dropped": n,
            "shown": on_screen.get(label, 0),
            "elided": max(0, n - on_screen.get(label, 0)),
        }
        for label, n in by_lane.most_common()
    ]


def dropped_total(session: Session, since: str = "all") -> int:
    """How many items the range holds that every applicable lane dropped.

    Ranged, because it captions the list below it. "1,988 dropped" over a list
    of 15 is not a summary of that list, it is a contradiction of it.

    `kept` is deliberately NOT ranged: it answers "did any lane keep this
    item", which is a property of the item, not of the window.
    """
    kept = set(
        session.execute(
            select(ItemDisposition.item_id).where(
                ItemDisposition.disposition != Disposition.DROPPED.value
            )
        ).scalars()
    )
    all_dropped = set(
        session.execute(
            published_since(
                select(ItemDisposition.item_id)
                .join(Item, Item.id == ItemDisposition.item_id)
                .where(ItemDisposition.disposition == Disposition.DROPPED.value),
                since,
            )
        ).scalars()
    )
    return len(all_dropped - kept)


def vendor_label(vendor: str | None) -> str:
    """"aws" -> "AWS", "voidtools" -> "Voidtools": the inventory keeps vendors
    lower-cased. A name with its own capitals, or a domain
    ("brackets.io"), is shown as it is."""
    v = (vendor or "").strip()
    if not v or v != v.lower() or re.search(r"\.[a-z]{2,}\b", v):
        return v
    return display_name(v, None) or v


def advisory_coverage(session: Session) -> list[dict]:
    rows = session.execute(
        select(AdvisoryCoverage).order_by(
            AdvisoryCoverage.feed_wired, AdvisoryCoverage.footprint_count.desc()
        )
    ).scalars()
    return [
        {
            "vendor": r.vendor,
            "label": vendor_label(r.vendor),
            "footprint_label": r.footprint_label,
            "footprint_count": r.footprint_count,
            "feed_wired": r.feed_wired,
            "feed_url": r.feed_url,
            "notes": r.notes,
        }
        for r in rows
    ]


@router.get("/api/intake")
def intake(
    session: Session = Depends(get_session),
    since: str | None = Query(None),
) -> dict:
    key = resolve(since, "all")
    lanes, totals = lane_counts(session, key)
    # Built once and passed to the summary, which counts what is on screen
    # rather than predicting it.
    dropped = dropped_items(session, since=key)
    return {
        "generated_at": _utcnow(),
        "since": key,
        "ranges": list(TIME_RANGES),
        "lanes": lanes,
        "totals": totals,
        "dropped": dropped,
        "dropped_total": dropped_total(session, key),
        "dropped_by_lane": dropped_lane_summary(session, key, dropped),
        "coverage": advisory_coverage(session),
        "reinstated_count": session.execute(
            select(func.count()).select_from(ItemDisposition).where(
                ItemDisposition.reinstated_at.is_not(None)
            )
        ).scalar() or 0,
    }


@router.post("/api/intake/{item_id}/reinstate")
def reinstate(item_id: int, session: Session = Depends(get_session)) -> dict:
    """Put a dropped item back on the board.

    Advisory only: this changes what a human sees, and nothing else. The
    original drop reason is kept verbatim so the record of the mistake survives
    the correction.
    """
    rows = list(
        session.execute(
            select(ItemDisposition).where(
                ItemDisposition.item_id == item_id,
                ItemDisposition.disposition == Disposition.DROPPED.value,
            )
        ).scalars()
    )
    if not rows:
        raise HTTPException(status_code=404, detail="No dropped disposition for that item")

    now = _utcnow()
    who = current_user()
    for row in rows:
        row.disposition = Disposition.FILED.value
        row.reinstated_at = now
        row.reinstated_by = who
        row.reason = f"REINSTATED by {who}. Original gate decision: {row.reason}"
    session.commit()

    item = session.get(Item, item_id)
    return {
        "ok": True,
        "item_id": item_id,
        "title": item.title if item else None,
        "reinstated_at": now,
        "lanes": [r.lane for r in rows],
    }
