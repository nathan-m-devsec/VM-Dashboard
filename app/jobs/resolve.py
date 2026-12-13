"""Resolve: run the confidence resolver over tracked CVEs, per plane.

Corporate and product are resolved separately and reported side by side. They
are never averaged - a healthy corporate number would otherwise hide a product
plane nobody can see into, which is the reporting failure this replaces.
"""
from __future__ import annotations

import logging
import math
from datetime import date, datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.confidence import (
    AssetIndex,
    AssetView,
    CoverageIndex,
    CveView,
    _short_host,
    recommended_action,
    resolve as resolve_confidence,
    why_text,
)
from app.core.matching import display_name, product_line, products_match, vendor_key
from app.models import (
    Asset,
    Confidence,
    Coverage,
    Cve,
    Disposition,
    EpssScore,
    Finding,
    FindingState,
    Item,
    ItemDisposition,
    KevEntry,
    Plane,
)

log = logging.getLogger("exposurewall.resolve")

# Which team owns a vendor's estate. Findings are routed, not assigned.
OWNER_TEAMS = {
    "Red Hat": "Infrastructure",
    "Microsoft": "Workplace IT",
    "VMware": "Infrastructure",
    "PaperCut": "Workplace IT",
    "Apache": "Platform Ops",
    "Cisco": "Cloud Ops",
    "Oracle": "Business Systems",
    "Pure Storage": "Infrastructure",
    "Kubernetes": "Platform Ops",
    "Jenkins": "Engineering",
    "Atlassian": "IT",
    "Veeam": "Infrastructure",
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------- inputs


def _asset_index(session: Session, plane: str) -> AssetIndex:
    rows = session.execute(select(Asset).where(Asset.plane == plane)).scalars()
    return AssetIndex(
        [
            AssetView(
                hostname=a.hostname, site=a.site, plane=a.plane, vendor=a.vendor,
                product=a.product, version=a.version, last_scanned_at=a.last_scanned_at,
                agent_present=a.agent_present, credentialed_scan=a.credentialed_scan,
                assessed_for_vulns=a.assessed_for_vulns, os_release=a.os_release,
            )
            for a in rows
        ]
    )


def _coverage_index(session: Session) -> CoverageIndex:
    return CoverageIndex(
        [
            (c.vendor, c.product, c.can_fingerprint, c.scanner)
            for c in session.execute(select(Coverage)).scalars()
        ]
    )


def tracked_cves(session: Session, reports=None) -> list[Cve]:
    """CVEs that reached the board: not dropped by every lane, on KEV, or
    reported by Rapid7 on one of our hosts.

    A CVE dropped by every lane that looked at it is still in the database and
    still readable in Intake - it just does not consume a slot on the wall.

    Unless Rapid7 finds it here: a lane judges the advisory, Rapid7 the
    machine. 1,620 CVEs were dropped while Rapid7 reported them on 25,932
    host/CVE pairs - .NET Framework flaws on 525 hosts, Java, Tomcat, the
    distributions' packages - and the board said nothing of them.
    `reports` is scanner_reports.load()'s; None leaves them out.
    """
    kept = set(
        session.execute(
            select(Item.cve_id)
            .join(ItemDisposition, ItemDisposition.item_id == Item.id)
            .where(
                Item.cve_id.is_not(None),
                ItemDisposition.disposition != Disposition.DROPPED.value,
            )
        ).scalars()
    )
    kev = set(session.execute(select(KevEntry.cve_id)).scalars())
    reported = {cid for (_h, cid), ps in reports.pairs.items() if ps} if reports is not None else set()
    wanted = {c for c in (kept | kev | reported) if c}
    if not wanted:
        return []
    # In chunks: with Rapid7's, about 34,000 ids, over SQLite's 32,766 bound
    # parameters in one statement.
    ids = sorted(wanted)
    out: list[Cve] = []
    for i in range(0, len(ids), _IN_CHUNK):
        out.extend(session.execute(select(Cve).where(Cve.cve_id.in_(ids[i:i + _IN_CHUNK]))).scalars())
    return out


_IN_CHUNK = 10_000


def _plane_hints(session: Session) -> dict[str, str]:
    """CVE -> plane suggested by the source that carried it (GitHub -> product)."""
    rows = session.execute(
        select(Item.cve_id, Item.url).where(Item.cve_id.is_not(None))
    ).all()
    hints: dict[str, str] = {}
    for cve_id, url in rows:
        if cve_id and url and "github.com/advisories" in url:
            hints[cve_id] = Plane.PRODUCT.value
    return hints


# ---------------------------------------------------------------- scoring


def _finding_score(
    state: Confidence, asset_count: int, epss: float | None, on_kev: bool, *,
    kev_added: date | None = None, ransomware: bool = False,
    published: datetime | None = None, cvss: float | None = None, today: date | None = None,
) -> float:
    """Ranking only. Never used to decide a confidence state.

    The weights add up to 1.0, so nothing is capped. When the sum could run
    past 1.0 and was cut there, every vulnerable CVE on an exploited list with
    a fair EPSS tied at exactly 1.0, the Wall's queue filled with 2015-2021
    Tomcat, Log4j and Windows 7 CVEs in the order they were first seen, and
    CVE-2026-33824 (a 9.8 Windows IKE flaw added to CISA KEV in August,
    reported on 16 hosts) could not get in. What now separates them: how
    recently a CVE joined an exploited list (an active campaign), ransomware
    use, how new the CVE is, severity (CVSS, which the score never used),
    and host count on a log scale (432 hosts is not four hundred times one).
    """
    today = today or datetime.now(timezone.utc).date()
    score = {
        Confidence.VULNERABLE: 0.45,
        Confidence.PRESENT_VERSION_UNKNOWN: 0.30,
        Confidence.NOT_SCANNED: 0.25,
        Confidence.OUTSIDE_TOOLSET: 0.20,
        Confidence.CONFIRMED_ABSENT: 0.02,
    }[state]
    if on_kev:
        score += 0.20
        if ransomware:
            score += 0.03
        if kev_added:
            score += 0.06 * max(0.0, 1 - (today - kev_added).days / 365)
    score += min(max(epss or 0.0, 0.0), 1.0) * 0.10
    score += min(max(cvss or 0.0, 0.0), 10.0) / 10 * 0.06
    if asset_count:
        score += 0.05 * min(math.log10(asset_count + 1) / math.log10(2001), 1.0)
    if published:
        score += 0.05 * max(0.0, 1 - (today - published.date()).days / 730)
    return round(score, 4)


# ---------------------------------------------------------------- the job


def run(session: Session) -> dict:
    coverage = _coverage_index(session)
    indexes = {
        Plane.CORPORATE.value: _asset_index(session, Plane.CORPORATE.value),
        Plane.PRODUCT.value: _asset_index(session, Plane.PRODUCT.value),
    }
    hints = _plane_hints(session)
    kev = {k.cve_id: k for k in session.execute(select(KevEntry)).scalars()}
    today = _utcnow().date()
    latest_epss = _latest_epss(session)
    # What Rapid7's own checks found: decides only the hosts a version
    # comparison cannot (app/core/scanner_reports.py).
    from app.core import scanner_reports
    reports = scanner_reports.load(session)
    # Which runtime releases upstream has stopped fixing, as the last
    # eol-check run read them (app/jobs/eol_check.py). None before its first run.
    from app.jobs.eol_check import runtime_support
    runtimes = runtime_support(session)

    counts: dict[str, int] = {}
    seen_keys: set[tuple[str, str]] = set()
    now = _utcnow()
    estate_hosts = {p: {_short_host(a.hostname) for a in idx._assets} for p, idx in indexes.items()}

    for cve in tracked_cves(session, reports):
        view = CveView(
            cve_id=cve.cve_id,
            vendor=cve.vendor,
            product=cve.product,
            fixed_versions=cve.fixed_versions or [],
            cvss_score=cve.cvss_score,
            affected_ranges=cve.affected_ranges or [],
            cvss_source=cve.cvss_source,
            redhat=getattr(cve, "redhat_record", None),
            description=cve.description,
        )

        # Every plane holding a host the advisory names, not only the planes
        # with the filed vendor's name. PHP2Shell is filed under vendor "PHP",
        # which no host's packages carry - Ubuntu's php7.4 is "Ubuntu" - so the
        # product plane and its two PHP web servers were never looked at; nor
        # FileZilla's Terrapin CVE on 61 product hosts.
        planes = [
            p for p, idx in indexes.items()
            if idx.by_vendor(cve.vendor) or idx.for_cve(view)
        ]
        # And every plane where Rapid7's own check reports it. A CVE with no
        # product yet - GitHub's copy, NVD "awaiting analysis" - names no host,
        # so it was judged on one guessed plane: GitHub's hint said "product",
        # and twelve SQL Server CVEs showed 109 product hosts and nothing of
        # the 177 corporate hosts Rapid7 reported.
        if reports is not None:
            reported = reports.hosts_reporting(view) | set(reports.elsewhere(view))
            planes += [p for p in indexes if p not in planes and reported & estate_hosts[p]]
        if not planes:
            planes = [hints.get(cve.cve_id, Plane.CORPORATE.value)]
        line = product_line(cve.vendor, cve.product, view.affected_ranges)

        for plane in planes:
            state, evidence = resolve_confidence(
                view, indexes[plane], coverage, stale_hours=settings.stale_scan_hours,
                reports=reports, runtimes=runtimes,
            )
            asset_count = _asset_count(state, evidence)
            entry = kev.get(cve.cve_id)
            score = _finding_score(
                state, asset_count, latest_epss.get(cve.cve_id), entry is not None,
                kev_added=entry.date_added if entry else None,
                ransomware=bool(entry and entry.known_ransomware),
                published=cve.published_at, cvss=cve.cvss_score, today=today,
            )

            label = kev_label(cve.vendor, cve.product, entry)
            if label:
                evidence = {**evidence, "kev_product": label}
            if line:
                # Stored, as KEV's name is, so the row, its group and a search
                # all read the same label without parsing every CVE's ranges.
                evidence = {**evidence, "product_line": line}
            _upsert_finding(
                session, cve, plane, state, evidence, asset_count, score, view, now
            )
            seen_keys.add((cve.cve_id, plane))
            counts[state.value] = counts.get(state.value, 0) + 1
            if evidence.get("decided_by") == "rapid7":
                counts["vulnerable_by_rapid7"] = counts.get("vulnerable_by_rapid7", 0) + 1

    removed, kept = _prune_stale_findings(session, seen_keys)
    session.commit()
    counts["findings"] = len(seen_keys)
    counts["stale_removed"] = removed
    counts["stale_kept_for_their_decision"] = kept
    log.info("resolved %d finding(s); pruned %d stale, kept %d carrying a decision",
             len(seen_keys), removed, kept)
    return counts


def kev_label(vendor: str | None, product: str | None, entry) -> str | None:
    """The KEV catalogue's name for a CVE, where the board's filing contradicts it.

    NVD lists every product a CVE touches, and the filing takes the first one
    the estate runs. Where the flaw's own product is not one the inventory names
    the same way, that is someone else's: regreSSHion (CVE-2024-6387) filed as
    "Apple macOS", Git's CVE-2025-48384 as "Apple Xcode", jQuery's CVE-2020-11023
    as "Oracle APEX", Chrome's Skia CVE-2026-3909 as "Red Hat Enterprise Linux".
    Only when vendor AND product both disagree: KEV's "Microsoft / Win32k" for a
    CVE filed "windows 10 1607" is the same thing named coarser, not a
    contradiction."""
    if entry is None or not (entry.product or entry.vendor):
        return None
    if vendor_key(vendor) and vendor_key(vendor) == vendor_key(entry.vendor):
        return None
    if product and entry.product and products_match(product, entry.product):
        return None
    return display_name(entry.vendor, entry.product) or None


def _prune_stale_findings(session: Session, seen_keys: set[tuple[str, str]]):
    """Remove findings this run did not produce - except decided ones.

    Remove findings whose CVE and plane no longer appear in resolver output.

    A finding carrying a HUMAN DECISION is never deleted. "Accepting risk must
    never make a finding vanish" is the rule the whole accepted state exists to
    honour, and a collection quirk dropping a CVE off the board must not quietly
    undo somebody's recorded decision. Those are counted and reported instead,
    so they are visible rather than silently either kept or destroyed.
    """
    # Four columns, not whole ORM objects: this walks every finding on the
    # board, and hydrating 26,800 mapped instances to read two fields cost more
    # than the resolve it was appended to.
    rows = session.execute(
        select(Finding.id, Finding.cve_id, Finding.plane,
               Finding.state, Finding.state_by)
    ).all()

    doomed: list[int] = []
    kept = 0
    for row in rows:
        if (row.cve_id, row.plane) in seen_keys:
            continue
        if row.state != FindingState.OPEN.value or row.state_by:
            kept += 1
            continue
        doomed.append(row.id)

    if doomed:
        # One statement rather than 212 ORM deletes.
        session.execute(delete(Finding).where(Finding.id.in_(doomed)))
    return len(doomed), kept


def _asset_count(state: Confidence, evidence: dict) -> int:
    # Hosts Rapid7 reports where the inventory lists no row for the product
    # (confidence._add_rapid7_unlisted), and those where it reports the CVE in
    # other software (_add_rapid7_elsewhere): distinct from every count below.
    return (_counted(evidence) + (evidence.get("rapid7_hosts_without_inventory_row") or 0)
            + (evidence.get("rapid7_elsewhere_hosts") or 0))


def _counted(evidence: dict) -> int:
    if isinstance(evidence.get("version_resolved_below_fixed"), int):
        # Version matches plus Rapid7's reports on hosts it could not compare:
        # the two are distinct hosts, and the drawer lists both as affected.
        return evidence["version_resolved_below_fixed"] + (evidence.get("rapid7_reported_hosts") or 0)
    for key in (
        "version_resolved_below_fixed",
        "rapid7_reported_hosts",
        "product_family_matches",
        "hosts_with_coverage",
        "vendor_hosts_in_estate",
    ):
        value = evidence.get(key)
        if isinstance(value, int):
            return value
    return 0


def _upsert_finding(
    session: Session,
    cve: Cve,
    plane: str,
    state: Confidence,
    evidence: dict,
    asset_count: int,
    score: float,
    view: CveView,
    now: datetime,
) -> None:
    finding = session.execute(
        select(Finding).where(Finding.cve_id == cve.cve_id, Finding.plane == plane)
    ).scalar_one_or_none()

    fields = {
        "confidence": state.value,
        "asset_count": asset_count,
        "evidence": evidence,
        "why": why_text(state, view, evidence),
        "recommended_action": recommended_action(state, view, evidence),
        "owner_team": OWNER_TEAMS.get(cve.vendor or "", None),
        "score": score,
        "last_seen": now,
    }

    if finding is None:
        session.add(
            Finding(cve_id=cve.cve_id, plane=plane, first_seen=now, **fields)
        )
    else:
        for key, value in fields.items():
            setattr(finding, key, value)


def _latest_epss(session: Session) -> dict[str, float]:
    rows = session.execute(
        select(EpssScore.cve_id, EpssScore.as_of_date, EpssScore.score)
        .order_by(EpssScore.cve_id, EpssScore.as_of_date)
    ).all()
    out: dict[str, float] = {}
    for cve_id, _as_of, score in rows:
        out[cve_id] = score  # ordered ascending, so the last write is the newest
    return out


if __name__ == "__main__":  # python -m app.jobs.resolve
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from app.db import init_db, session_scope

    init_db()
    with session_scope() as s:
        for k, v in run(s).items():
            print(f"{k:>28}: {v}")
