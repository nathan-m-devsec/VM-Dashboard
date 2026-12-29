"""The triage funnel: every CVE collected, narrowed to what needs a person.

Counted in CVEs, never findings: one CVE open on both planes is one CVE. Each
stage is a subset of the one before it, by construction, and what leaves
between two stages is counted and named, so the picture cannot suggest that a
CVE nobody could answer for was cleared.

And /api/exploited-hosts, the machines behind its third stage, for the host map.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs.score import QUEUE_LIMIT, UNKNOWN_STATES
from app.models import Action, Asset, Confidence, Cve, Finding, FindingState, JobRun, KevEntry
from app.routes.threats import _counted, _host_buckets, _short_name

router = APIRouter()

_UNKNOWN = {s.value for s in UNKNOWN_STATES}


def funnel(session: Session) -> dict:
    tracked = session.execute(select(func.count()).select_from(Cve)).scalar() or 0
    kev = set(session.execute(select(KevEntry.cve_id)).scalars())

    open_states: dict[str, set[str]] = {}
    decided: set[str] = set()
    for cve, confidence, state in session.execute(
            select(Finding.cve_id, Finding.confidence, Finding.state)):
        if state == FindingState.OPEN.value:
            open_states.setdefault(cve, set()).add(confidence)
        else:
            decided.add(cve)

    # The strongest open answer on either plane speaks for the CVE. "Absent" on
    # one plane never outranks "cannot tell" on the other.
    affected, unknown, absent = set(), set(), set()
    for cve, states in open_states.items():
        if Confidence.VULNERABLE.value in states:
            affected.add(cve)
        elif states & _UNKNOWN:
            unknown.add(cve)
        else:
            absent.add(cve)
    decided -= affected | unknown      # still open somewhere: not decided yet
    absent -= decided

    exploited = affected & kev
    p1 = session.execute(
        select(Action.id, Finding.cve_id).outerjoin(Finding, Finding.id == Action.finding_id)
        .where(Action.state == "open", Action.priority == "P1")).all()
    first = {cve for _, cve in p1 if cve in exploited}

    checked = len(affected) + len(unknown) + len(absent) + len(decided)
    last = session.execute(
        select(func.max(JobRun.finished_at))
        .where(JobRun.job == "pipeline", JobRun.status == "ok")).scalar()
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "as_of": last.isoformat(timespec="seconds") + "Z" if last else None,
        # With no inventory nothing can match, and "0 affect us" would be a
        # false all-clear.
        "inventory": bool(session.execute(select(Asset.id).limit(1)).first()),
        "tracked": tracked,
        "affected": len(affected),
        "exploited": len(exploited),
        "first": len(first),
        "unknown": len(unknown),
        "unknown_exploited": len(unknown & kev),
        "absent": len(absent),
        "decided": len(decided),
        "set_aside": max(0, tracked - checked),
        "queue_limit": QUEUE_LIMIT,
        # P1 rows that are not a CVE on our hosts (a malicious package, say).
        "p1_other": sum(1 for _, cve in p1 if cve not in exploited),
    }


# The last answer, kept while the inventory, the findings and Rapid7's reports
# are unchanged: hundreds of CVEs on a large estate take seconds to judge.
_HOSTS_MEMO: dict = {}


def exploited_hosts(session: Session) -> dict:
    """Which machines each open known-exploited CVE is on, from the same verdicts
    as the CVE drawer (threats._host_buckets), so the map, the drawer and the
    funnel cannot disagree. `unsure` is every machine one of them could not be
    decided on; `known` is every machine the inventory can speak for at all."""
    from app.core import scanner_reports
    from app.routes.software import _inventory_signature

    reports = scanner_reports.load(session)
    kev = select(KevEntry.cve_id)
    findings = [f for f in session.execute(
        select(Finding).where(Finding.cve_id.in_(kev)).order_by(Finding.score.desc())).scalars()
        if _counted(f)]
    key = id(session.get_bind())
    sig = (tuple(_inventory_signature(session)), reports.as_of_text if reports else None,
           tuple((f.id, f.cve_id, f.last_seen) for f in findings))
    hit = _HOSTS_MEMO.get(key)
    if hit and hit[0] == sig:
        return hit[1]

    hosts: dict[str, list[str]] = {}
    unsure: set[str] = set()
    for f in findings:
        cve = session.get(Cve, f.cve_id)
        if cve is None:
            continue
        buckets, _, _ = _host_buckets(session, f, cve, reports)
        for row in buckets["affected"]:
            on = hosts.setdefault(_short_name(row["hostname"]), [])
            if f.cve_id not in on:
                on.append(f.cve_id)
        unsure |= {_short_name(r["hostname"]) for k in ("unknown", "unsupported") for r in buckets[k]}
    out = {
        "cves": len({f.cve_id for f in findings}),
        "hosts": hosts,
        "unsure": sorted(unsure - set(hosts)),
        "known": sorted({_short_name(h) for h in
                         session.execute(select(Asset.hostname).distinct()).scalars()}),
    }
    _HOSTS_MEMO[key] = (sig, out)
    return out


@router.get("/api/exploited-hosts")
def exploited_hosts_api(session: Session = Depends(get_session)) -> dict:
    return exploited_hosts(session)


@router.get("/api/funnel")
def funnel_api(session: Session = Depends(get_session)) -> dict:
    return funnel(session)
