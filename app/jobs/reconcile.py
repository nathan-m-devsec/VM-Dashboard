"""Compare our verdicts with Rapid7's, host by host and CVE by CVE.

Why this exists: we resolve findings by matching NVD product names and version
ranges against the estate. Every bug found in that matching so far - Oracle
versions leaking onto Tomcat, `windowsapp` matching `windowsprintdialog`, "SP3"
parsed as version 3 - was found by hand. The console has independently
adjudicated the same hosts, so its verdicts are a check that does not depend on
us being right.

Nothing here writes a Finding or changes a confidence state. The output is a
report about the quality of our matching, and a report that quietly corrected
what it measured would measure nothing.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.collectors import rapid7_vulns
from app.core.confidence import (AssetIndex, AssetView, CveView, _asset_verdict,
                                 cve_products)
from app.core.matching import is_chromium_family, product_key, products_match, vendor_key
from app.models import Asset, Confidence, Cve, ExternalVerdict, Finding, JobRun

log = logging.getLogger("exposurewall.reconcile")

SOURCE = rapid7_vulns.SOURCE


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------- collection


def asset_id_map(session: Session) -> dict[int, str]:
    """console asset id -> hostname, from the inventory we already collected."""
    rows = session.execute(
        select(Asset.console_asset_id, Asset.hostname)
        .where(Asset.console_asset_id.is_not(None))
        .distinct()
    ).all()
    return {aid: hostname for aid, hostname in rows}


def collect(session: Session, client=None) -> dict:
    """Sweep the console's verdicts into `external_verdict`."""
    assets = asset_id_map(session)
    if not assets:
        raise RuntimeError(
            "No console asset ids stored. Run the inventory collection first - "
            "the verdict sweep joins on them."
        )

    merged, stats = rapid7_vulns.sweep(assets, client=client)

    # Refuse to replace what we hold with nothing.
    #
    # This deleted first and wrote second, so a sweep that returned nothing
    # emptied the table: every console request failed TLS verification, the
    # per-asset errors were only warnings, and the run ended with 0 verdicts
    # stored and the entire cross-check baseline gone. A sweep that finds
    # no usable results should preserve the existing vulnerability verdicts.
    if not merged:
        raise RuntimeError(
            f"The console verdict sweep returned nothing across {len(assets):,} "
            "asset(s), so the stored verdicts have been left alone. Check the "
            "log for per-asset errors - a TLS failure here is silent per asset "
            "and only shows up as an empty result."
        )

    session.execute(delete(ExternalVerdict).where(ExternalVerdict.source == SOURCE))
    now = _utcnow()
    session.bulk_save_objects([
        ExternalVerdict(
            source=SOURCE, hostname=hostname, cve_id=cve_id,
            status=status, asset_records=count, collected_at=now,
            their_product=",".join(sorted(products))[:80] or None,
        )
        for (hostname, cve_id), (status, count, products) in merged.items()
    ])
    session.commit()

    stats["hosts_with_verdicts"] = len({h for h, _ in merged})
    stats["stored"] = len(merged)
    return stats


# -------------------------------------------------------------- reconciling


# A host can carry several matching packages - a patched Log4j 2.17 and a
# vulnerable 2.8 in different directories. The worst one decides, and "I do not
# know" beats "not affected": overwriting an undecidable verdict with a negative
# one reports a host as clear on the strength of the copy we happened to read
# last. Precedence: vulnerable > unknown > absent.
_RANK = {True: 2, None: 1, False: 0}


def _worst(current, candidate):
    if current is _MISSING:
        return candidate
    return candidate if _RANK[candidate] > _RANK[current] else current


_MISSING = object()


def _host_planes(session: Session) -> dict[str, frozenset[str]]:
    """hostname -> the plane(s) it sits on.

    The console's verdicts are per host and say nothing about planes, so this
    is what lets a per-plane finding be compared only against hosts that are
    actually on that plane.
    """
    out: dict[str, set[str]] = defaultdict(set)
    for hostname, plane in session.execute(
        select(Asset.hostname, Asset.plane).distinct()
    ):
        out[hostname].add(plane)
    return {host: frozenset(planes) for host, planes in out.items()}


def plane_indexes(session: Session) -> dict[str, AssetIndex]:
    """One AssetIndex per plane, built once.

    Building it per finding would reload ~90k rows for every one of the ~2,000
    findings being reconciled. Same index, same matching, built once.
    """
    rows = session.execute(
        select(
            Asset.hostname, Asset.site, Asset.plane, Asset.vendor, Asset.product,
            Asset.version, Asset.last_scanned_at, Asset.agent_present,
            Asset.credentialed_scan, Asset.ip_address, Asset.assessed_for_vulns,
            Asset.os_release,
        )
    ).all()
    by_plane: dict[str, list[AssetView]] = defaultdict(list)
    for r in rows:
        by_plane[r.plane].append(AssetView(
            hostname=r.hostname, site=r.site, plane=r.plane, vendor=r.vendor,
            product=r.product, version=r.version, last_scanned_at=r.last_scanned_at,
            agent_present=r.agent_present, credentialed_scan=r.credentialed_scan,
            ip_address=r.ip_address, assessed_for_vulns=r.assessed_for_vulns,
            os_release=r.os_release,
        ))
    return {plane: AssetIndex(views) for plane, views in by_plane.items()}


def _our_verdicts(index: AssetIndex | None, cve: Cve) -> dict[str, bool | None]:
    """hostname -> True/False/None, using the resolver's own per-asset rule."""
    if index is None:
        return {}
    view = CveView(
        cve_id=cve.cve_id, vendor=cve.vendor, product=cve.product,
        fixed_versions=cve.fixed_versions, cvss_score=cve.cvss_score,
        affected_ranges=cve.affected_ranges, redhat=getattr(cve, "redhat_record", None),
        description=getattr(cve, "description", None),
    )
    out: dict[str, bool | None] = {}
    for asset in index.for_cve(view):
        verdict = _asset_verdict(asset, view)
        out[asset.hostname] = _worst(out.get(asset.hostname, _MISSING), verdict)
    return out


# What a (theirs, ours) pair means. `ours` is True / False / None / "absent"
# where "absent" means we do not consider that host at all for this CVE.
AGREE_VULNERABLE = "agree_vulnerable"
AGREE_CLEAR = "agree_clear"
WE_MISS = "we_miss"          # they say vulnerable, we say not
WE_OVERCALL = "we_overcall"  # we say vulnerable, they say not
WE_UNSURE = "we_unsure"      # they have a verdict, we could not resolve one
NOT_COVERED = "not_covered"  # no verdict from them for this host and CVE
# Their check is for a different product than the one we matched this CVE to.
# Shared Chromium CVEs are the common case: NVD records the CVE against
# google/chrome, Rapid7 flags it on Microsoft Edge, and both are right. Not a
# matching error - a coverage gap, and the interesting one.
OTHER_PRODUCT = "other_product"

VERDICT_LABELS = {
    AGREE_VULNERABLE: "Both say vulnerable",
    AGREE_CLEAR: "Both say not vulnerable",
    WE_MISS: "Rapid7 says vulnerable, we do not",
    WE_OVERCALL: "We say vulnerable, Rapid7 does not",
    WE_UNSURE: "Rapid7 has a verdict, we could not resolve one",
    NOT_COVERED: "No Rapid7 verdict for this host and CVE",
    OTHER_PRODUCT: "Rapid7 flags this CVE on a product we do not track it against",
}

# The two that matter. A miss is worse than an over-call: an over-call wastes an
# analyst's time, a miss is an exposure nobody is looking at.
DISAGREEMENTS = (WE_MISS, WE_OVERCALL)


def classify(theirs: str | None, ours: bool | None, same_product: bool = True) -> str:
    if theirs is None:
        return NOT_COVERED
    if not same_product:
        # Comparing our Chrome verdict with their Edge verdict answers nothing
        # about our matching. It answers something else, so it is counted
        # separately rather than scored as a disagreement.
        return OTHER_PRODUCT
    if theirs == "vulnerable":
        if ours is True:
            return AGREE_VULNERABLE
        if ours is False:
            return WE_MISS
        return WE_UNSURE
    # theirs == "invulnerable"
    if ours is True:
        return WE_OVERCALL
    if ours is False:
        return AGREE_CLEAR
    return WE_UNSURE


# Rapid7 check ids whose prefix names a VENDOR and no product:
# "msft-cve-2019-1234" yields "msft". 13,396 verdicts carry it, and comparing
# a vendor token against a product name always fails, which filed every one of
# them as "a different product" when the id simply never named one.
#
# Explicit rather than inferred, so it stays a known quantity: a rule like
# "looks like a vendor" would quietly swallow real product names.
VENDOR_ONLY_CHECKS = {
    "msft",
    # Java distributions. Eclipse Adoptium and Azul ship the JRE; neither name
    # is a product that can contradict "jre".
    "eclipseadoptium", "azul", "azul-zulu", "oracle",
    # The OS a distro check ran against, not the package it found. Rapid7's
    # "amazon_linux_2023" check means "this host is missing ALAS-xxxx", which
    # is the same claim as our kernel finding, not a different product.
    "redhat_linux", "rocky_linux", "centos_linux", "oracle_linux",
    "amazon_linux_2023", "amazon-linux-ami-2", "suse_linux", "ubuntu_linux",
    "ubuntu", "debian_linux",
}

# The Java distributions above name the JRE they ship, which is the CVE's
# product only where the CVE is Java's. Azul's JavaFX builds carry WebKit and
# libxml2, and Rapid7 raises those libraries' CVEs under "azul-zulu": Safari's
# CVE-2024-44308 (KEV) on one Mac was ruled the same product as Safari, so it
# was neither compared with our Safari verdict nor counted anywhere - 78
# host/CVE pairs. "oracle" also stands for Oracle's own CVEs.
JAVA_DISTRIBUTION_CHECKS = frozenset({"eclipseadoptium", "azul", "azul-zulu", "oracle"})
_JAVA_NAMES = re.compile(r"\b(jre|jdk|java|openjdk|javafx|openjfx|zulu|temurin|graalvm)\b", re.I)


def _names_java(pairs) -> bool:
    """Does the CVE describe a Java runtime (or one of Oracle's products)?"""
    return any(_JAVA_NAMES.search(f"{v or ''} {p or ''}") for v, p in pairs)


# Check ids that name an ADVISORY rather than a product: mfsa2026-13 is a
# Mozilla advisory. Same reasoning as VENDOR_ONLY_CHECKS - a token naming no
# product cannot contradict ours - but there are too many to enumerate, and the
# shape is unambiguous.
ADVISORY_ID_CHECK = re.compile(r"^(mfsa|rhsa|rhba|usn|alas|dsa|dla|ghsa)[-_]?\d", re.I)

# Rapid7 names macOS checks by the subsystem the flaw is in - apple-osx-webkit,
# apple-osx-kernel, apple-osx-smb. The CVE is filed against macos, so the two
# are the same claim about the same machine, not two products.
OS_SUBSYSTEM_PREFIXES = ("apple-osx-",)


def _names_no_product(part: str) -> bool:
    """Does this check id name something other than a product?

    A vendor, a platform, an advisory id or an OS subsystem cannot contradict
    the product our CVE is filed under, so the pair is judged on the CVE alone.

    This is why it matters: 10,511 host/CVE pairs were being filed as "not
    comparable" on these tokens, and on 9,269 of them BOTH SIDES SAID
    VULNERABLE. That is not a coverage gap being recorded, it is agreement
    being thrown away - about 10% of everything the cross-check had to work
    with, discarded on spelling.
    """
    if part in VENDOR_ONLY_CHECKS:
        return True
    if ADVISORY_ID_CHECK.match(part):
        return True
    return part.startswith(OS_SUBSYSTEM_PREFIXES)


# Rapid7 check prefixes whose product NVD calls something else entirely, ->
# the NVD product names they cover. "windows-defender" is how Rapid7 names its
# checks for Defender's Malware Protection Engine CVEs. The names describe
# the same product and should resolve to the same scanner evidence.
RAPID7_PRODUCT_NAMES: dict[str, frozenset[str]] = {
    "windows-defender": frozenset(product_key(n) for n in (
        "malware protection engine", "defender antimalware platform",
        "defender", "windows defender", "microsoft defender")),
}


def _same_product(cve: Cve, their_product: str | None) -> bool:
    """Are we and the console talking about the same product?

    Rapid7's check id names the product it tested. NVD records a shared Chromium
    CVE against google/chrome; Rapid7 raises the same CVE separately for
    Microsoft Edge. Both are correct, and comparing them as though they were the
    same claim manufactured tens of thousands of false disagreements.

    Asked against EVERY product the advisory names, not just the one it was
    filed under. A CVE now carries all the estate products it describes, so a
    console check for "windows server 2022" was being ruled a different product
    from an advisory filed under "windows 10 1607" that explicitly names server
    2022 - 867 pairs, every one of them a `vulnerable` verdict, sorted into a
    bucket that means "not comparable" when it was perfectly comparable.
    """
    if not their_product:
        return True   # nothing to contradict; judge on the CVE alone

    pairs = [(v, p) for v, p in cve_products(cve) if p]
    if not pairs:
        return True

    for part in (p.strip() for p in their_product.split(",")):
        part = part.strip()
        if not part:
            continue
        known = RAPID7_PRODUCT_NAMES.get(part.lower())
        if known and any(product_key(p) in known for _v, p in pairs):
            return True
        if part.lower() in JAVA_DISTRIBUTION_CHECKS:
            if _names_java(pairs) or (part.lower() == "oracle" and any(
                    vendor_key(v) == "oracle" for v, _p in pairs)):
                return True
            continue
        if _names_no_product(part.lower()):
            # Names a vendor, platform, advisory or OS subsystem - not a
            # product - so it cannot contradict anything. Same case as an id
            # carrying no prefix at all, which is already judged on the CVE
            # alone.
            return True
        if is_chromium_family(part) and any(
                is_chromium_family(p) for _v, p in pairs):
            # Both sides are Chromium browsers, which we now deliberately judge
            # against each other: by_product reaches Edge and Brave for a Chrome
            # advisory and chromium_family_verdict compares them on the shared
            # major. This exclusion predates that work and was suppressing
            # 22,577 pairs where BOTH sides hold a real verdict - so the
            # cross-check was silent on the one piece of matching built for
            # exactly this case.
            return True
        part = part.replace("-", " ")
        for vendor, product in pairs:
            ours = f"{vendor or ''} {product}".strip()
            if products_match(product, part) or products_match(part, ours):
                return True
            if product.lower().replace(" ", "") in part.replace(" ", ""):
                return True
    return False


# How much newer the estate may be than the stored console verdicts before the
# comparison stops meaning anything. Both sides must describe the same moment:
# a host that patched Chrome yesterday is "vulnerable" in a verdict collected
# the day before and "clear" in an inventory collected today, and neither side
# is wrong.
STALE_COMPARISON_HOURS = 24


def comparison_freshness(session: Session) -> dict:
    """Whether the two sides of this comparison describe the same estate.

    Reconciling a freshly swept inventory against verdicts from three days ago
    produced 17,537 phantom Chrome misses and dropped apparent agreement from
    99.8% to 83.5% - every one of them a host that had simply been patched in
    between. Nothing in the report said so, and the obvious reading was that
    the matching had collapsed.
    """
    verdicts_at = session.execute(func.max(ExternalVerdict.collected_at).select()).scalar()
    estate_at = session.execute(func.max(Asset.last_scanned_at).select()).scalar()
    gap_hours = None
    if verdicts_at and estate_at:
        gap_hours = round((estate_at - verdicts_at).total_seconds() / 3600, 1)
    return {
        "verdicts_collected_at": verdicts_at,
        "estate_scanned_at": estate_at,
        "estate_newer_by_hours": gap_hours,
        "stale_comparison": bool(gap_hours is not None and gap_hours > STALE_COMPARISON_HOURS),
    }


_IN_CHUNK = 10_000  # well under SQLite's 32,766 bound parameters per statement


def _chunks(values):
    """Distinct values, sorted, in lists small enough for one IN (...)."""
    ids = sorted(set(values))
    for i in range(0, len(ids), _IN_CHUNK):
        yield ids[i:i + _IN_CHUNK]


def run(session: Session, limit_findings: int | None = None) -> dict:
    """Reconcile every finding whose CVE the console also has a verdict on."""
    verdicts: dict[tuple[str, str], tuple[str, str | None]] = {
        (v.hostname, v.cve_id): (v.status, v.their_product)
        for v in session.execute(
            select(ExternalVerdict).where(ExternalVerdict.source == SOURCE)
        ).scalars()
    }
    if not verdicts:
        return {"error": "No external verdicts stored. Run the collection first."}

    their_cves = {cve_id for _host, cve_id in verdicts}

    # In chunks: the findings on Rapid7's CVEs can pass 32,766 (one bound
    # parameter each, duplicates included), and SQLite refuses such a query.
    findings = [
        f for chunk in _chunks(their_cves)
        for f in session.execute(select(Finding).where(Finding.cve_id.in_(chunk))).scalars()
    ]
    findings.sort(key=lambda f: f.score if f.score is not None else float("-inf"), reverse=True)
    if limit_findings:
        findings = findings[:limit_findings]

    cves = {
        c.cve_id: c
        for chunk in _chunks(f.cve_id for f in findings)
        for c in session.execute(select(Cve).where(Cve.cve_id.in_(chunk))).scalars()
    }

    indexes = plane_indexes(session)
    host_planes = _host_planes(session)
    by_cve: dict[str, list[str]] = defaultdict(list)
    for (hostname, cve_id) in verdicts:
        by_cve[cve_id].append(hostname)

    # Bookkeeping for the two reasons a console verdict is not judged at all,
    # kept out of the tally because neither is a statement about matching.
    skipped_other_plane = 0
    skipped_host_unknown = 0

    tally: dict[str, int] = defaultdict(int)
    per_product: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    examples: dict[str, list[dict]] = defaultdict(list)

    for finding in findings:
        cve = cves.get(finding.cve_id)
        if cve is None:
            continue
        ours = _our_verdicts(indexes.get(finding.plane), cve)
        product = (cve.product or finding.cve_id)

        # Every host either side has an opinion about - but only on the plane
        # this finding is about.
        #
        # A finding exists per plane, while the console's verdicts are per host
        # and know nothing about planes. Taking every host the console has a
        # verdict for and judging it against THIS plane's index meant a
        # corporate host was also judged against the product-plane index, where
        # it has no entry by construction - and `ours.get(hostname)` returned
        # None for it, which classify() reads as "we could not resolve one".
        #
        # That single line put 120,671 pairs into we_unsure: 74% of the bucket,
        # and every one of them an artefact of this loop rather than anything
        # the board got wrong. A host belongs to one plane and is judged once.
        their_hosts = [
            h for h in by_cve.get(finding.cve_id, ())
            if finding.plane in host_planes.get(h, frozenset())
        ]
        for h in by_cve.get(finding.cve_id, ()):
            planes = host_planes.get(h)
            if not planes:
                skipped_host_unknown += 1
            elif finding.plane not in planes:
                skipped_other_plane += 1

        hosts = set(ours) | set(their_hosts)
        for hostname in hosts:
            theirs = verdicts.get((hostname, finding.cve_id))
            status, their_product = theirs if theirs else (None, None)
            outcome = classify(
                status, ours.get(hostname),
                same_product=_same_product(cve, their_product),
            )
            tally[outcome] += 1
            per_product[product][outcome] += 1
            if outcome in DISAGREEMENTS and len(examples[outcome]) < 60:
                examples[outcome].append({
                    "cve_id": finding.cve_id,
                    "product": product,
                    "vendor": cve.vendor,
                    "hostname": hostname,
                    "plane": finding.plane,
                    "our_confidence": finding.confidence,
                    "finding_id": finding.id,
                })

    freshness = comparison_freshness(session)
    if freshness["stale_comparison"]:
        log.warning(
            "STALE COMPARISON: the estate is %.1fh newer than the stored console "
            "verdicts. Hosts patched in between read as disagreements. Re-run "
            "with collect_first=True before trusting these numbers.",
            freshness["estate_newer_by_hours"],
        )

    compared = sum(tally[k] for k in
                   (AGREE_VULNERABLE, AGREE_CLEAR, WE_MISS, WE_OVERCALL))
    tally.setdefault(OTHER_PRODUCT, 0)
    agreed = tally[AGREE_VULNERABLE] + tally[AGREE_CLEAR]

    return {
        "generated_at": _utcnow(),
        "findings_reconciled": len(findings),
        "cves_in_common": len(their_cves & set(cves)),
        "host_cve_pairs_compared": compared,
        "agreement_pct": round(agreed / compared * 100, 1) if compared else None,
        # Not verdicts, and deliberately not in the tally: a console verdict for
        # a host on another plane is not a disagreement, and one for a host the
        # estate does not hold cannot be judged at all. Reported so neither can
        # go missing quietly - host_unknown should stay at zero.
        **freshness,
        "verdicts_skipped_other_plane": skipped_other_plane,
        "verdicts_skipped_host_unknown": skipped_host_unknown,
        "tally": dict(tally),
        "labels": VERDICT_LABELS,
        "examples": {k: v for k, v in examples.items()},
        # Products where we and the console disagree most - a matching bug shows
        # up as one product going wrong on many hosts at once.
        "worst_products": sorted(
            (
                {
                    "product": product,
                    "misses": counts.get(WE_MISS, 0),
                    "overcalls": counts.get(WE_OVERCALL, 0),
                    "agreements": counts.get(AGREE_VULNERABLE, 0) + counts.get(AGREE_CLEAR, 0),
                }
                for product, counts in per_product.items()
                if counts.get(WE_MISS) or counts.get(WE_OVERCALL)
            ),
            key=lambda p: -(p["misses"] * 2 + p["overcalls"]),
        )[:25],
    }


# ------------------------------------------------------------------ storage

JOB_NAME = "reconcile"


def _json_safe(value):
    """JobRun.summary is a JSON column, so datetimes have to become strings.

    Without this the whole report is lost at the last step, after the sweep has
    already spent twelve minutes talking to the console.
    """
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def run_and_store(session: Session, collect_first: bool = True,
                  trigger: str = "manual") -> dict:
    """Sweep, reconcile, and keep the report so the page does not recompute it."""
    record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(), status="running")
    session.add(record)
    session.commit()

    report: dict = {}
    try:
        if collect_first:
            report["collection"] = collect(session)
        report.update(run(session))
        record.status = "error" if report.get("error") else "ok"
        record.error = report.get("error")
    except Exception as exc:
        log.exception("reconciliation failed")
        record.status = "error"
        record.error = str(exc)[:300]
        report = {"error": str(exc)[:300]}
    finally:
        record.finished_at = _utcnow()
        record.summary = _json_safe(report)
        session.commit()
    return report


def latest_report(session: Session) -> dict | None:
    """The most recent successful reconciliation, or None if never run."""
    row = session.execute(
        select(JobRun)
        .where(JobRun.job == JOB_NAME, JobRun.status == "ok")
        .order_by(JobRun.finished_at.desc())
        .limit(1)
    ).scalar()
    if row is None:
        return None
    report = dict(row.summary or {})
    report["ran_at"] = row.finished_at
    return report


if __name__ == "__main__":  # python -m app.jobs.reconcile
    import argparse

    parser = argparse.ArgumentParser(
        description="Cross-check our findings against Rapid7's own verdicts")
    parser.add_argument("--no-collect", action="store_true",
                        help="reconcile against verdicts already stored")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    from app.core.heavyjob import heavy_job, holder
    from app.db import init_db, session_scope

    init_db()
    with heavy_job("reconcile") as got:
        if not got:
            print(f"not started: {holder() or 'another heavy job'} is running "
                  f"(they contend for this machine, not for the console)")
            raise SystemExit(1)
        with session_scope() as session:
            outcome = run_and_store(session, collect_first=not args.no_collect)

    if outcome.get("error"):
        print("FAILED:", outcome["error"])
        raise SystemExit(1)

    print(f"\nreconciled {outcome['findings_reconciled']:,} finding(s) "
          f"over {outcome['host_cve_pairs_compared']:,} host/CVE pairs")
    print(f"agreement: {outcome['agreement_pct']}%\n")
    for key, count in sorted(outcome["tally"].items(), key=lambda kv: -kv[1]):
        print(f"  {count:8,}  {outcome['labels'].get(key, key)}")
    if outcome["worst_products"]:
        print("\nproducts we disagree on most:")
        for p in outcome["worst_products"][:10]:
            print(f"  miss={p['misses']:5} overcall={p['overcalls']:5} "
                  f"agree={p['agreements']:6}  {p['product']}")
