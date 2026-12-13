"""Score: turn findings and actioned items into a ranked action queue.

ADVISORY ONLY (guardrail 3). This opens rows on a board for a human to read.
It does not raise tickets, notify anyone, or remediate anything.

The queue deliberately carries two kinds of row:
  * findings - a CVE resolved against the estate
  * items    - things with no CVE and no asset match at all, which reached the
               board by name or by inventory. Those are the rows the old
               pipeline could not produce, so they are what the wall is for.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import delete, exists, or_, select
from sqlalchemy.orm import Session

from app.core.matching import clean_summary, display_name, shorten, strip_leading_product
from app.models import (
    Action,
    Confidence,
    Cve,
    Disposition,
    EpssScore,
    Finding,
    Item,
    ItemDisposition,
    KevEntry,
    Vendor,
    VendorMatch,
)

log = logging.getLogger("exposurewall.score")

QUEUE_LIMIT = 12
NO_CVE_SLOTS = 3   # rows with no CVE that the queue always keeps room for


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


UNKNOWN_STATES = (
    Confidence.PRESENT_VERSION_UNKNOWN,
    Confidence.NOT_SCANNED,
    Confidence.OUTSIDE_TOOLSET,
)


def _priority(finding: Finding, on_kev: bool, epss: float | None) -> str:
    """P1 is reserved for confirmed exposure to something known to be exploited.

    An unknown on an exploited CVE is a real question, but it is not the same
    as a host we can prove is affected - and a board where everything is P1
    ranks nothing at all.
    """
    state = Confidence(finding.confidence)

    if state is Confidence.VULNERABLE:
        if on_kev:
            return "P1"
        if (epss or 0) >= 0.3 or finding.asset_count >= 25:
            return "P2"
        return "P3"

    if state in UNKNOWN_STATES and on_kev:
        # "We cannot see, and it is being exploited" - worth a human, below a
        # host we can prove is affected. Only if we hold assets for it at all.
        return "P2" if finding.asset_count else "P3"

    return "P3"


def run(session: Session) -> dict:
    now = _utcnow()
    # cve -> which catalogue lists it. Both count as KEV for priority; the label
    # says which, because "CISA KEV" on a VulnCheck-only CVE is a false claim.
    kev_source = dict(session.execute(select(KevEntry.cve_id, KevEntry.source)).all())
    kev_ids = set(kev_source)
    epss = _latest_epss(session)

    # The queue is rebuilt each run; closed history is not kept here because
    # nothing in this build closes an action. Ticket refs are placeholders.
    session.execute(delete(Action))

    rows: list[Action] = []
    row_scores: list[float] = []

    findings = list(
        session.execute(
            select(Finding).order_by(Finding.score.desc()).limit(QUEUE_LIMIT * 4)
        ).scalars()
    )
    cves = {
        c.cve_id: c
        for c in session.execute(
            select(Cve).where(Cve.cve_id.in_([f.cve_id for f in findings]))
        ).scalars()
    } if findings else {}

    # One row per CVE. The same CVE resolves on both planes and both findings
    # are kept, but two near-identical lines on a ten-foot board is noise - the
    # drawer is where the per-plane detail belongs.
    seen_cves: set[str] = set()
    # And one row per product: four of nine slots were Log4j, one
    # fix. The first, strongest CVE stands for the product; the rest are
    # counted on its row and listed in its drawer.
    by_product: dict[tuple, Action] = {}
    more: dict[int, list[str]] = {}

    for finding in findings:
        if finding.cve_id in seen_cves:
            continue
        seen_cves.add(finding.cve_id)
        cve = cves.get(finding.cve_id)
        product = ((cve.vendor or "").lower(), (cve.product or "").lower()) if cve else None
        if product and product in by_product:
            more.setdefault(id(by_product[product]), []).append(finding.cve_id)
            continue
        on_kev = finding.cve_id in kev_ids
        priority = _priority(finding, on_kev, epss.get(finding.cve_id))
        label = _label(cve, finding)
        rows.append(
            Action(
                finding_id=finding.id,
                priority=priority,
                title=label,
                detail=(
                    f"{'at least ' if (finding.evidence or {}).get('count_is_a_floor') else ''}"
                    f"{finding.asset_count} host(s) · {finding.plane} plane · "
                    f"{Confidence(finding.confidence).value.replace('_', ' ')}"
                    + ((" · CISA KEV" if kev_source.get(finding.cve_id) == "cisa"
                        else " · VulnCheck KEV") if on_kev else "")
                ),
                owner=finding.owner_team or "unassigned",
                ticket_ref=None,
                state="open",
                opened_at=finding.first_seen or now,
            )
        )
        row_scores.append(finding.score or 0.0)
        if product:
            by_product[product] = rows[-1]

    for row in rows:
        extra = more.get(id(row))
        if extra:
            row.detail += f" · +{len(extra)} more CVE{'s' if len(extra) > 1 else ''} in this product"

    # Within a priority, the higher score first. It was the date the board
    # first saw the CVE, oldest first, so September's rows held every slot
    # whatever came after them. Rows with no CVE have no score and
    # keep their own order behind the scored ones of the same priority.
    order = {"P1": 0, "P2": 1, "P3": 2}
    scored = {id(a): s for a, s in zip(rows, row_scores)}

    def rank(a):
        return (order.get(a.priority, 3), -scored.get(id(a), 0.0), a.opened_at)

    rows.sort(key=rank)

    # Reserve slots for rows with no CVE at all. Ranked purely on severity they
    # always lose to a CVE with a CVSS score, and then the board silently goes
    # back to being CVE-only - which is the failure this was built to fix.
    no_cve = _no_cve_actions(session, now)
    no_cve.sort(key=lambda a: (order.get(a.priority, 3), a.opened_at))
    keep_no_cve = no_cve[:NO_CVE_SLOTS]

    queue = rows[: QUEUE_LIMIT - len(keep_no_cve)] + keep_no_cve
    queue.sort(key=rank)
    for row in queue:
        session.add(row)

    session.commit()
    counts = {
        "queue": len(queue),
        "candidates": len(rows) + len(no_cve),
        "no_cve_rows": len(keep_no_cve),
    }
    log.info("queued %d action(s) from %d candidate(s)", counts["queue"], counts["candidates"])
    return counts


def _label(cve: Cve | None, finding: Finding) -> str:
    if cve is None:
        return finding.cve_id
    name = (finding.evidence or {}).get("product_line") or display_name(cve.vendor, cve.product)
    rapid7_product = (finding.evidence or {}).get("rapid7_product")
    if rapid7_product and (finding.evidence or {}).get("inventory_lists_product") == "no":
        name = f"{rapid7_product} (per Rapid7)"
    elif (finding.evidence or {}).get("kev_product"):
        name = f"{finding.evidence['kev_product']} (per KEV)"
    if cve.advisory_id and cve.origin == "redhat":
        return f"{cve.advisory_id} — {name}"
    desc = clean_summary(cve.description)
    # Advisory prose often opens by repeating the product name.
    desc = strip_leading_product(desc, name)
    if not desc:
        return f"{name or finding.cve_id} — {finding.cve_id}"
    return shorten(f"{name}: {desc}" if name else f"{finding.cve_id}: {desc}", 180)


def _no_cve_actions(session: Session, now: datetime) -> list[Action]:
    """Items the CVE-driven half of the queue cannot reach.

    A supplier named in a feed, an AI vector with no CVE, a CISA advisory about
    something actively exploited in a product this estate does not run, a
    malicious package one of our projects pulls. The first three are why the
    watchlist, AI and situational lanes never drop; the fourth reaches here from
    a lane that DOES drop, because the drop rule there is "nothing we pull" and
    anything surviving it is by definition ours.

    "Cannot reach" means either no CVE at all, or a CVE that produced no
    finding - a fix nobody here can apply is still a decision somebody has to
    make about mitigating controls, and they cannot make it from a tile they
    never opened.
    """
    rows = session.execute(
        select(Item, ItemDisposition, Vendor)
        .join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .outerjoin(VendorMatch, VendorMatch.item_id == Item.id)
        .outerjoin(Vendor, Vendor.id == VendorMatch.vendor_id)
        .where(
            ItemDisposition.disposition == Disposition.ACTIONED.value,
            # No CVE at all, OR a CVE that reached no finding. Both are things
            # the CVE-driven half of this queue structurally cannot carry.
            #
            # The second case is not hypothetical: "CISA Adds Two Known
            # Exploited Vulnerabilities to Catalog" carries a CVE id lifted
            # from its own headline, so it failed the old `cve_id IS NULL`
            # test - and it has no finding either, because the product is not
            # in this estate. Actively exploited, raised by the gate, and
            # queued by nothing.
            or_(
                Item.cve_id.is_(None),
                ~exists().where(Finding.cve_id == Item.cve_id),
            ),
        )
        .order_by(ItemDisposition.score.desc())
        .limit(8)
    ).all()

    out: list[Action] = []
    seen: set[int] = set()
    for item, disp, vendor in rows:
        if item.id in seen:
            continue
        seen.add(item.id)
        # Something happening now outranks a relationship. A malicious package
        # we actually pull is in the first group, not the last: the gate only
        # raises it when a project in the dependency inventory ships it, so the
        # code is already here and the compromise is already in the build. It
        # fell through to P3 while the ladder named only two lanes, which put it
        # below a supplier-name match -- the exact inversion of the urgency.
        if disp.lane == "malicious_package":
            priority = "P1"
        elif disp.lane == "situational" and disp.score >= 0.9:
            priority = "P1"
        elif disp.lane == "watchlist":
            priority = "P2"
        else:
            priority = "P3"

        # "no CVE" reads as a gap everywhere else on this queue. For a malicious
        # package it is not one: the package is the attack, so there was never a
        # CVE to be missing, and saying so stops a reader waiting for enrichment
        # that is never going to arrive.
        detail_lane = (
            "malicious package · not a CVE"
            if disp.lane == "malicious_package"
            else f"{disp.lane.replace('_', ' ')} lane · no CVE"
        )

        out.append(
            Action(
                item_id=item.id,
                priority=priority,
                title=item.title[:180],
                detail=(
                    f"{detail_lane} · "
                    + (f"names {vendor.name}" if vendor else disp.reason[:90])
                ),
                owner=(vendor.owner_team if vendor else "Security") or "Security",
                ticket_ref=None,
                state="open",
                opened_at=item.published_at or item.collected_at or now,
            )
        )
    return out


def _latest_epss(session: Session) -> dict[str, float]:
    rows = session.execute(
        select(EpssScore.cve_id, EpssScore.as_of_date, EpssScore.score)
        .order_by(EpssScore.cve_id, EpssScore.as_of_date)
    ).all()
    out: dict[str, float] = {}
    for cve_id, _as_of, score in rows:
        out[cve_id] = score
    return out


if __name__ == "__main__":  # python -m app.jobs.score
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from app.db import init_db, session_scope

    init_db()
    with session_scope() as s:
        for k, v in run(s).items():
            print(f"{k:>12}: {v}")
