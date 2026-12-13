"""Grade every CONFIRMED_ABSENT by what it actually rests on.

The Rapid7 cross-check cannot contradict a wrong CONFIRMED_ABSENT. The console
reports what it FOUND, so absence from its data is not a verdict of "not
vulnerable" - which is why the reconciliation's agree_clear bucket is, and will
stay, zero. Every false negative this project has found was found because
Rapid7 said VULNERABLE: Log4Shell, all of Java, all of ColdFusion, 225 Office
findings, 1,243 Windows hosts, Acrobat. A CONFIRMED_ABSENT that should have
been NOT_SCANNED has no such tripwire.

So this asks the question from the inside instead: was the comparison that
produced "not affected" a meaningful one? It grades rather than judges. The
output is a review queue, not a list of bugs - on the first run the highest
severity candidates were all defensible.

    python -m app.jobs.audit_absent
"""
from __future__ import annotations

import logging
from collections import Counter, defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.confidence import AssetIndex, AssetView, CveView
from app.core.versions import parse
from app.models import Asset, Confidence, Cve, Finding, JobRun

log = logging.getLogger("exposurewall.audit.absent")

JOB_NAME = "audit-absent"

# The zero-match branch of the resolver writes this key and the compared branch
# does not, which is how a stored finding says which road it came down.
ZERO_MATCH_KEY = "affected_builds_found"

# Grades. Only the three in NEEDS_REVIEW are a queue for a human.
CONTRADICTED = "contradicted_by_the_estate"
BELOW_OR_BETWEEN = "below_or_between_published_lines"
NOTHING_PUBLISHED = "nothing_published_to_compare"
HOSTS_GONE = "hosts_gone_since_resolve"
NO_HOSTS_ON_PLANE = "no_hosts_on_this_plane"
AHEAD = "ahead_of_every_published_line"
SHARED_LINE = "compared_on_a_shared_line"

NEEDS_REVIEW = {CONTRADICTED, BELOW_OR_BETWEEN, NOTHING_PUBLISHED}

_BOUNDS = ("version", "start_including", "start_excluding",
           "end_including", "end_excluding")


def _major(value: str | None) -> int | None:
    parsed = parse(value)
    return parsed[0] if parsed else None


def published_majors(fixed_versions, affected_ranges) -> set[int]:
    """Every release line the advisory names, from either kind of evidence."""
    out: set[int] = set()
    for value in (fixed_versions or []):
        major = _major(value)
        if major is not None:
            out.add(major)
    for rng in (affected_ranges or []):
        for key in _BOUNDS:
            major = _major(rng.get(key))
            if major is not None:
                out.add(major)
    return out


def classify(was_zero_match: bool, installed: set[str],
             fixed_versions, affected_ranges) -> str:
    """What does this particular "not affected" rest on?

    `installed` is the set of versions the CVE's product carries on this plane
    NOW - deliberately re-read rather than taken from the stored evidence, so
    an estate that has moved since the resolve shows up instead of hiding.
    """
    if was_zero_match:
        # The resolver said "no host carries this product on this plane". If
        # that is no longer true the verdict is stale, and stale here means a
        # host may be carrying something the board is calling absent.
        return CONTRADICTED if installed else NO_HOSTS_ON_PLANE

    if not installed:
        return HOSTS_GONE

    published = published_majors(fixed_versions, affected_ranges)
    if not published:
        # The resolver should have returned PRESENT_VERSION_UNKNOWN with
        # nothing to compare against. Reaching here means it did not.
        return NOTHING_PUBLISHED

    installed_majors = {_major(v) for v in installed} - {None}
    if not installed_majors:
        return NOTHING_PUBLISHED
    if installed_majors & published:
        return SHARED_LINE
    if min(installed_majors) > max(published):
        # Firefox 155 against an advisory bounded at 148. Being past every line
        # the advisory names is a real clear, not a failure to compare.
        #
        # KNOWN BLIND SPOT. This assumes the product numbers itself linearly,
        # so a higher build carries every earlier fix. That holds for Firefox
        # and Safari. It does NOT hold for a vendor running parallel tracks:
        # Acrobat 25.001 (continuous) and 20.005 (classic) are concurrent, and
        # pre-fix Acrobat landed here rather than in the review queue. The
        # evidence that would have distinguished them - a second range for
        # acrobat_reader_dc - was discarded before storage, so no grading of
        # the stored data can recover it. That class is caught at ingest
        # instead; see the sibling merge in collectors/nvd.py.
        return AHEAD
    # Installed sits below, or interleaved with, the lines the advisory names,
    # and we still called it clear.
    #
    # Not a bug list. A range bounded at 8.19.0 legitimately excludes
    # Elasticsearch 5.6.2, and an advisory naming exactly ffmpeg 7.0 says
    # nothing about 6.1.1. These need a human, which is the point.
    return BELOW_OR_BETWEEN


def _plane_indexes(session: Session) -> dict[str, AssetIndex]:
    by_plane: dict[str, list[AssetView]] = defaultdict(list)
    for a in session.execute(select(Asset)).scalars():
        by_plane[a.plane].append(AssetView(
            hostname=a.hostname, site=a.site, plane=a.plane, vendor=a.vendor,
            product=a.product, version=a.version, last_scanned_at=a.last_scanned_at,
            agent_present=a.agent_present, credentialed_scan=a.credentialed_scan,
            assessed_for_vulns=a.assessed_for_vulns, os_release=a.os_release,
        ))
    return {plane: AssetIndex(views) for plane, views in by_plane.items()}


def run(session: Session, examples: int = 25) -> dict:
    indexes = _plane_indexes(session)
    tally: Counter[str] = Counter()
    by_product: Counter[tuple[str, str]] = Counter()
    review: list[dict] = []

    findings = session.execute(
        select(Finding).where(Finding.confidence == Confidence.CONFIRMED_ABSENT.value)
    ).scalars().all()

    for finding in findings:
        cve = session.get(Cve, finding.cve_id)
        if cve is None:
            tally["cve_row_missing"] += 1
            continue
        index = indexes.get(finding.plane)
        # for_cve so the audit asks the question the resolver answered.
        # by_product would look only under the filed product and report
        # every other SKU's hosts as having vanished.
        view = CveView(
            cve_id=cve.cve_id, vendor=cve.vendor, product=cve.product,
            fixed_versions=cve.fixed_versions,
            affected_ranges=cve.affected_ranges, redhat=getattr(cve, "redhat_record", None),
            description=getattr(cve, "description", None),
        )
        matched = index.for_cve(view) if index else []
        installed = {a.version for a in matched if a.version}

        grade = classify(
            ZERO_MATCH_KEY in (finding.evidence or {}),
            installed, cve.fixed_versions, cve.affected_ranges,
        )
        tally[grade] += 1
        if grade in NEEDS_REVIEW:
            by_product[(cve.vendor or "?", cve.product or "?")] += 1
            review.append({
                "cve_id": finding.cve_id, "plane": finding.plane, "grade": grade,
                "vendor": cve.vendor, "product": cve.product,
                "cvss": cve.cvss_score, "finding_id": finding.id,
                "installed": sorted(installed)[:4],
                "published_majors": sorted(published_majors(
                    cve.fixed_versions, cve.affected_ranges))[:8],
            })

    review.sort(key=lambda r: -(r["cvss"] or 0))
    total = len(findings)
    needing = sum(tally[g] for g in NEEDS_REVIEW)
    return {
        "confirmed_absent_total": total,
        "grades": dict(tally),
        "needs_review": needing,
        "corroborated_pct": round(100.0 * (total - needing) / total, 1) if total else 0.0,
        "review_products": [
            {"vendor": v, "product": p, "count": n}
            for (v, p), n in by_product.most_common(20)
        ],
        "review_examples": review[:examples],
    }


def run_and_store(session: Session, trigger: str = "manual") -> dict:
    from app.jobs.reconcile import _json_safe, _utcnow

    record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(), status="running")
    session.add(record)
    session.commit()
    try:
        report = run(session)
        record.status = "ok"
    except Exception as exc:
        log.exception("absence audit failed")
        record.status = "error"
        record.error = str(exc)[:300]
        report = {"error": str(exc)[:300]}
    finally:
        record.finished_at = _utcnow()
        record.summary = _json_safe(report)
        session.commit()
    return report


if __name__ == "__main__":  # python -m app.jobs.audit_absent
    from app.db import init_db, session_scope

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        out = run_and_store(s)

    print(f"CONFIRMED_ABSENT findings graded: {out['confirmed_absent_total']:,}")
    for grade, n in sorted(out["grades"].items(), key=lambda kv: -kv[1]):
        mark = "  <-- review" if grade in NEEDS_REVIEW else ""
        print(f"  {n:>6}  {grade}{mark}")
    print()
    print(f"corroborated without review: {out['corroborated_pct']}%")
    print(f"needing a human            : {out['needs_review']:,}")
    if out["review_products"]:
        print()
        print("review queue by product:")
        for row in out["review_products"][:12]:
            print(f"  {row['count']:>5}  {row['vendor']}/{row['product']}")
    print()
    print("highest-severity review candidates:")
    for r in out["review_examples"][:6]:
        print(f"  {r['cve_id']} {r['vendor']}/{r['product']} [{r['plane']}] cvss={r['cvss']}")
        print(f"      installed {r['installed']} vs published majors {r['published_majors']}")
