"""The Reports page's threat-intel half: what a board or the security working
group asks that the vulnerability-management caches cannot answer.

The page itself (app/templates/vm/reports.html) reads the VM caches for the
exposure, patching and coverage trends, and this endpoint for:

- known-exploited (KEV) CVEs open on our hosts: how many, how many are past
  CISA's remediation date, which carry ransomware, the largest by hosts, and
  a trend from the daily accuracy check;
- end-of-life releases nobody patches any more, and how that count has moved;
- governance: risk decisions recorded and overdue reviews, hosts nothing
  scans, the share of findings the board can actually answer per plane, and
  whether the board agrees with Rapid7 (the accuracy check).

Everything here is read from what the board already computed (findings, the
stored eol-check and accuracy-check runs); a page render calls no third party.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Confidence, Cve, Finding, FindingState, JobRun, KevEntry
from app.routes import wall

router = APIRouter()

TOP_KEV = 10            # the largest open KEV CVEs, by hosts
TREND_POINTS = 120      # daily points kept for the KEV and end-of-life trends


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def kev_exposure(session: Session, *, days: int | None = None,
                 today: date | None = None) -> dict:
    """KEV CVEs open on our hosts, counted the way the KEV banner counts them:
    the resolver called them Vulnerable and nobody has accepted or closed them.

    One CVE is often open on both planes, as two findings; it is one CVE here
    and its hosts are the two planes' hosts added up (as the banner's one row
    per CVE). Hosts are never summed ACROSS CVEs: one machine with five KEV
    CVEs would count five times, so the page names the largest instead.

    "Past CISA's date" uses CISA's own due date. It is a US federal deadline,
    not Acme's, but it is the public yardstick for "how long is too long" on a
    known-exploited flaw. VulnCheck-only CVEs have no such date."""
    today = today or _utcnow().date()
    since = (_utcnow() - timedelta(days=days)) if days else None
    rows = session.execute(
        select(Finding.cve_id, Finding.plane, Finding.asset_count, Finding.first_seen,
               KevEntry.source, KevEntry.known_ransomware, KevEntry.due_date,
               KevEntry.date_added, KevEntry.vendor, KevEntry.product, Cve.product)
        .join(KevEntry, KevEntry.cve_id == Finding.cve_id)
        .outerjoin(Cve, Cve.cve_id == Finding.cve_id)
        .where(Finding.state == FindingState.OPEN.value,
               Finding.confidence == Confidence.VULNERABLE.value)
    ).all()

    by_cve: dict[str, dict] = {}
    for (cve, plane, hosts, first_seen, source, ransomware, due, added, vendor,
         kev_product, cve_product) in rows:
        row = by_cve.setdefault(cve, {
            "cve_id": cve, "hosts": 0, "planes": [], "first_seen": first_seen,
            "list": source or "cisa", "ransomware": bool(ransomware),
            "due_date": due.isoformat() if due else None,
            "added": added.isoformat() if added else None,
            # VulnCheck writes CPE-style names ("sql_server_2016"); read as words.
            "product": (" ".join(x for x in (vendor, kev_product) if x)
                        or cve_product or "").replace("_", " "),
            "past_due": bool(source == "cisa" and due and due < today),
        })
        row["hosts"] += int(hosts or 0)
        row["planes"].append(plane)
        if first_seen and (row["first_seen"] is None or first_seen < row["first_seen"]):
            row["first_seen"] = first_seen

    cves = list(by_cve.values())
    # "First seen this period" means nothing for a period that starts before the
    # board did: a quarter's view would call every CVE "new", because the
    # board's first run is the earliest first-seen there can be.
    tracking_since = session.execute(select(func.min(Finding.first_seen))).scalar()
    measurable = bool(since and tracking_since and since >= tracking_since)
    for r in cves:
        r["days_open"] = (today - r["first_seen"].date()).days if r["first_seen"] else None
    oldest = min((r["first_seen"] for r in cves if r["first_seen"]), default=None)
    top = sorted(cves, key=lambda r: (-r["hosts"], r["cve_id"]))[:TOP_KEV]
    return {
        "cves": len(cves),
        "cisa": sum(1 for r in cves if r["list"] == "cisa"),
        "vulncheck_only": sum(1 for r in cves if r["list"] != "cisa"),
        "ransomware": sum(1 for r in cves if r["ransomware"]),
        "past_due": sum(1 for r in cves if r["past_due"]),
        "new_in_period": (sum(1 for r in cves if r["first_seen"] and r["first_seen"] >= since)
                          if measurable else None),
        "tracking_since": tracking_since.date().isoformat() if tracking_since else None,
        "added_to_kev_in_period": (sum(1 for r in cves if r["added"]
                                       and r["added"] >= since.date().isoformat())
                                   if since else None),
        # The board began tracking on its first run: nothing can be older than
        # that, so the page says "open since at least" rather than an age.
        "oldest_first_seen": oldest.date().isoformat() if oldest else None,
        "top": [{k: r[k] for k in ("cve_id", "product", "hosts", "planes", "list", "ransomware",
                                   "due_date", "past_due", "days_open")} for r in top],
    }


def kev_snapshot(session: Session) -> dict:
    """The few KEV numbers kept with each daily accuracy check, so the trend
    builds up from the day this shipped without a new table."""
    k = kev_exposure(session)
    return {k_: k[k_] for k_ in ("cves", "past_due", "ransomware", "cisa")}


def _daily(session: Session, job: str, pick) -> list[dict]:
    """One point per day from a stored job's summaries, the day's last good run."""
    out: dict[str, dict] = {}
    for started, summary in session.execute(
            select(JobRun.started_at, JobRun.summary)
            .where(JobRun.job == job, JobRun.status == "ok")
            .order_by(JobRun.started_at)):
        value = pick(summary) if isinstance(summary, dict) else None
        if value is not None and started:
            out[started.date().isoformat()] = value
    return [{"date": d, **v} for d, v in sorted(out.items())][-TREND_POINTS:]


def _accuracy(session: Session) -> dict | None:
    rec = session.execute(
        select(JobRun).where(JobRun.job == "accuracy-check", JobRun.status == "ok")
        .order_by(JobRun.started_at.desc()).limit(1)).scalar_one_or_none()
    if rec is None or not isinstance(rec.summary, dict):
        return None
    s = rec.summary
    beyond = s.get("beyond_kev") if isinstance(s.get("beyond_kev"), dict) else {}
    return {"finished_at": rec.finished_at.isoformat() + "Z" if rec.finished_at else None,
            "attention": s.get("attention"),
            "kev_compared": s.get("kev_cves_compared"),
            "kev_agreement_pct": s.get("agreement_pct"),
            "beyond_compared": beyond.get("compared"),
            "beyond_agreement_pct": beyond.get("agreement_pct")}


def _decisions(session: Session) -> dict:
    now = _utcnow()
    rows = session.execute(select(Finding.state, Finding.review_at)
                           .where(Finding.state != FindingState.OPEN.value)).all()
    return {"accepted": sum(1 for s, _ in rows if s == FindingState.ACCEPTED.value),
            "closed": sum(1 for s, _ in rows if s == FindingState.CLOSED.value),
            "overdue_reviews": sum(1 for s, r in rows
                                   if s == FindingState.ACCEPTED.value and r and r < now)}


@router.get("/api/report")
def report(days: int = Query(7, ge=1, le=99999),
           session: Session = Depends(get_session)) -> dict:
    blind_total, blind_sites = wall.blind_spot(session)
    return {
        "generated_at": _utcnow().isoformat(timespec="seconds") + "Z",
        "days": days,
        "kev": kev_exposure(session, days=None if days >= 99999 else days),
        "kev_trend": _daily(session, "accuracy-check",
                            lambda s: s.get("kev_exposure") if isinstance(
                                s.get("kev_exposure"), dict) else None),
        "eol": {"releases": wall.unpatchable(session),
                "hosts": wall.unpatchable_hosts(session),
                "trend": _daily(session, "eol-check",
                                lambda s: ({"hosts": s["hosts_unpatchable"]}
                                           if s.get("hosts_unpatchable") is not None else None))},
        "governance": {
            "decisions": _decisions(session),
            "blind_hosts": blind_total,
            "blind_sites": blind_sites[:6],
            "planes": wall.answerable_by_plane(session),
            "accuracy": _accuracy(session),
        },
    }


# ------------------------------------------------------------ AI summary

@router.get("/api/report/summary")
def summary_cached(days: int = Query(7, ge=1, le=99999)) -> dict:
    """Today's AI summary for this period if one was written (no call is
    made), and whether the AI can be asked at all."""
    from app.core import brief_ai, report_summary

    return {"configured": brief_ai.configured(), "summary": report_summary.cached(days)}


@router.post("/api/report/summary")
def summary(days: int = Query(7, ge=1, le=99999), payload: dict = Body(...),
            session: Session = Depends(get_session)) -> dict:
    """The page's figures for the period (a fixed schema: numbers, dates and
    fixed words only) plus the board's own KEV and governance figures, written
    up by the AI and checked (app/core/report_summary.py)."""
    from app.core import report_summary

    try:
        return report_summary.generate(session, days, payload.get("facts"),
                                       force=bool(payload.get("force")))
    except report_summary.BadFacts as exc:
        raise HTTPException(400, str(exc))
