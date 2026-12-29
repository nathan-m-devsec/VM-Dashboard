"""Collect: run every source, persist items, apply the lane gate.

Collection is INVENTORY-DRIVEN. The vendor-advisory lane starts from the
distinct vendors in the `asset` table and pulls their feeds; it does not wait
for a news article to mention them. That is the RHEL fix.

Nothing is ever deleted. Every item gets a disposition row, and every DROPPED
disposition carries a reason that the Intake view renders with a Reinstate
button.
"""
from __future__ import annotations

import html
import logging
import re
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import distinct, func, or_, select
from sqlalchemy.orm import Session

from app.collectors.amazon_linux import AmazonLinuxCollector
from app.collectors.base import Collector, CollectorError, RawItem, for_people
from app.collectors.epss import EpssCollector
from app.collectors.github_advisory import GithubAdvisoryCollector
from app.core import package_match

# Our dependency inventory, keyed for matching, built at most once per process.
# Read from the vuln-management half's cache -- the same deliberate exception to
# the seam that app/routes/software.py documents, and for the same reason: it is
# one 26 MB file and this needs one field from it.
_PKG_INDEX: dict | None = None


def _package_index() -> dict:
    """Package-name index, or an empty one if Checkmarx has never been pulled.

    An empty index means every malicious package is reported as "we do not pull
    it", which would be a confident lie. The collector logs a warning so that
    shows up as a missing input rather than as good news.
    """
    global _PKG_INDEX
    if _PKG_INDEX is not None:
        return _PKG_INDEX
    import json
    from pathlib import Path

    from app.config import settings

    cache = settings.vm_cache_path / "checkmarx_packages.json"
    names: set[str] = set()
    if cache.exists():
        try:
            data = json.loads(cache.read_text(encoding="utf-8")).get("data") or {}
            names = {p["packageName"] for p in (data.get("packages") or [])
                     if p.get("packageName")}
        except (OSError, json.JSONDecodeError):
            names = set()
    if not names:
        log.warning(
            "no Checkmarx package inventory cached - every malicious package "
            "will be reported as one we do not pull, which is unproven. "
            "Run the Checkmarx refresh.")
    _PKG_INDEX = package_match.index(names)
    return _PKG_INDEX
from app.collectors.kev import KevCollector
from app.collectors.msrc import MsrcCollector
from app.collectors.nvd import EstateIndex, NvdCollector
from app.collectors.psirt_rss import KubernetesCveCollector, rss_collectors
from app.collectors.ransomwarelive import RansomwareLiveCollector
from app.collectors.crowdstrike_reports import CrowdStrikeReportsCollector
from app.collectors.redhat import RedHatCollector, RedHatCveRecords
from app.collectors.ubuntu import UbuntuCollector
from app.collectors.vulncheck import VulnCheckKevCollector
from app.core.confidence import AssetIndex, AssetView
from app.core.lanes import (
    GateContext,
    applicable_lanes,
    apply_gate,
    effective_disposition,
    extract_cve,
)
from app.core.matching import (TARGET_SW_OS, alias_hits, mobile_only, product_key,
                               supplier_aliases,
                               scoped_and_versionless,
                               products_match, is_java_package, vendor_key)
from app.models import (
    Asset,
    Cve,
    Disposition,
    EpssScore,
    Item,
    ItemCve,
    ItemDisposition,
    KevEntry,
    Source,
    SourceRun,
    Vendor,
    VendorMatch,
)

log = logging.getLogger("exposurewall.collect")

EPSS_MOVE_THRESHOLD = 0.02  # absolute EPSS jump that counts as a crossing


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------- collector set


def build_collectors(session: Session) -> list[Collector]:
    """The collector set, with the NVD query list built from the live estate."""
    # The NVD target set follows the inventory: what we run decides what we
    # ask about, rather than a hand-written list going stale behind the estate.
    estate = EstateIndex.from_pairs(
        session.execute(select(Asset.vendor, Asset.product).distinct()).all()
    )
    collectors: list[Collector] = [
        RedHatCollector(),                      # the RHEL gap, wired first
        AmazonLinuxCollector(),                 # amzn2 / amzn2023
        UbuntuCollector(),                      # 22 Ubuntu hosts
        NvdCollector(estate=estate),            # inventory-driven
        # Microsoft is the largest vendor here and NVD lags Patch Tuesday. This
        # is also the only feed that carries the vendor's own exploitation
        # verdict - see the Exploitability Index note in msrc.py.
        MsrcCollector(estate=estate),
        KevCollector(),
        # Wider than CISA's catalogue and usually earlier. Disables itself when
        # no key is configured rather than failing the run.
        VulnCheckKevCollector(),
        KubernetesCveCollector(),
        GithubAdvisoryCollector(),
        GithubAdvisoryCollector(ai_only=True),
        GithubAdvisoryCollector(malware_only=True),
        RansomwareLiveCollector(),
        # Titles and links of CrowdStrike's intel reports, from what the
        # CrowdStrike refresh step stored. Off until that step has run once.
        CrowdStrikeReportsCollector(),
    ]
    collectors.extend(rss_collectors())
    kev_ids = _kev_records_to_refresh(session)
    if kev_ids:
        from app.collectors.nvd import NvdKevRecords

        collectors.append(NvdKevRecords(estate=estate, cve_ids=kev_ids))
    recheck = [c for c in _records_rapid7_contradicts(session) if c not in set(kev_ids)]
    if recheck:
        from app.collectors.nvd import NvdRecheckRecords

        collectors.append(NvdRecheckRecords(estate=estate, cve_ids=recheck))
    unrecorded = [c for c in _rapid7_cves_without_a_record(session) if c not in set(kev_ids)]
    if unrecorded:
        from app.collectors.nvd import NvdRapid7Records

        collectors.append(NvdRapid7Records(estate=estate, cve_ids=unrecorded))
    # Red Hat's own record of each CVE that reaches RHEL hosts: which packages
    # it lives in (confidence.redhat_clears). The queue is read when the
    # collector runs, after the RHSA feed above, so today's advisories are in it.
    from app.collectors.redhat import RedHatCveRecords

    collectors.append(RedHatCveRecords(pick=lambda: _rhel_cves_to_record(session)))
    history = _histories_due(session, estate)
    if history:
        from app.collectors.nvd import NvdProductHistory

        collectors.append(NvdProductHistory(estate=estate, match_strings=history))
    return collectors


# Products whose installers the estate index learned to read after their CVEs
# were published (nvd.NvdProductHistory): vendor key -> NVD CPE prefix. The
# next product taught to match belongs here too.
PRODUCT_HISTORY = {
    "python": "cpe:2.3:a:python:python",                  # matching.python_msi_version
    "libreoffice": "cpe:2.3:a:libreoffice:libreoffice",   # "The Document Foundation"
}


def _histories_due(session: Session, estate: EstateIndex) -> list[str]:
    """PRODUCT_HISTORY entries the estate runs and the board holds no CVE for."""
    due = []
    for vk, match_string in PRODUCT_HISTORY.items():
        if vk not in estate.vendors:
            continue
        cpe_vendor = match_string.split(":")[3]
        if session.execute(select(Cve.cve_id).where(
                func.lower(Cve.vendor) == cpe_vendor).limit(1)).first() is None:
            due.append(match_string)
    return due


def _rotating(groups: list[list[str]], batch: int, now: float | None = None) -> list[str]:
    """Up to `batch` ids, the groups in order, each rotating by the hour so a
    long group is walked over successive runs."""
    import time

    out: list[str] = []
    hour = int((now or time.time()) // 3600)
    for group in groups:
        room = batch - len(out)
        if room <= 0 or not group:
            continue
        if len(group) <= room:
            out.extend(group)
            continue
        start = (hour * room) % len(group)
        out.extend((group + group)[start:start + room])
    return out


def _records_rapid7_contradicts(session: Session, now: float | None = None) -> list[str]:
    """CVEs Rapid7 reports where our record names nothing the inventory runs
    (nvd.NvdRecheckRecords). MSRC's records are Microsoft's own and stay."""
    from app.collectors.nvd import NvdRecheckRecords
    from app.models import Finding

    ids = sorted(set(session.execute(
        select(Finding.cve_id)
        .join(Cve, Cve.cve_id == Finding.cve_id)
        .where(or_(Cve.origin.is_(None), Cve.origin != "msrc"))
        .where(func.json_extract(Finding.evidence, "$.decided_by") == "rapid7")
        .where(func.json_extract(Finding.evidence, "$.inventory_lists_product") == "no")
    ).scalars()))
    return _rotating([ids], NvdRecheckRecords.BATCH, now)


def _rapid7_cves_without_a_record(session: Session, now: float | None = None) -> list[str]:
    """CVEs Rapid7 reports on our hosts that the board holds no record of
    (nvd.NvdRapid7Records): those on ten hosts or more first, then the rest,
    each group rotating."""
    from app.collectors.nvd import NvdRapid7Records
    from app.core import scanner_reports

    reports = scanner_reports.load(session)
    if reports is None:
        return []
    hosts: dict[str, set] = {}
    for (host, cid), ps in reports.pairs.items():
        if ps:
            hosts.setdefault(cid, set()).add(host)
    recorded = set(session.execute(select(Cve.cve_id)).scalars())
    missing = sorted((c for c in hosts if c not in recorded), key=lambda c: (-len(hosts[c]), c))
    return _rotating([[c for c in missing if len(hosts[c]) >= 10],
                      [c for c in missing if len(hosts[c]) < 10]], NvdRapid7Records.BATCH, now)


# How long a Red Hat record stands before it is asked again. A record with a
# package Red Hat has not fixed yet ("Affected", "Fix deferred") changes when
# the fix ships, so sooner; a settled one rarely changes at all.
REDHAT_RECHECK_OPEN = timedelta(days=7)
REDHAT_RECHECK_SETTLED = timedelta(days=30)
_REDHAT_VENDORS = ("red hat", "redhat")
_SETTLED = ("Fixed", "Not affected")


def _redhat_record_due(record: dict | None, now: datetime) -> int | None:
    """0 = never asked, 1 = asked but known to be out of date, 2 = due a
    recheck by age; None = not due."""
    if not record:
        return 0
    if record.get("stale") or record.get("incomplete"):
        return 1
    try:
        checked = datetime.fromisoformat(str(record.get("checked")))
    except ValueError:
        return 1
    settled = record.get("found") and all(
        st.get("state") in _SETTLED for st in record.get("states") or [])
    return 2 if now - checked >= (REDHAT_RECHECK_SETTLED if settled else REDHAT_RECHECK_OPEN) else None


def _rhel_cves_to_record(session: Session, now: datetime | None = None,
                         clock: float | None = None) -> list[str]:
    """The CVEs to ask Red Hat about (redhat.RedHatCveRecords), in order:

      1. never asked, where a board row rests on a RHEL host's operating-system
         entry alone ("Only the operating system's own entry matches") - the
         rows this exists to settle, most hosts first;
      2. never asked, filed under Red Hat, on the board;
      3. never asked, filed under Red Hat, published in the last 30 days (an
         RHSA from this morning has no board row until resolve runs);
      4. asked, but out of date: a newer RHSA names it, or an advisory was
         missing from the index's answer;
      5. due a recheck by age.
    """
    from app.collectors.redhat import RedHatCveRecords
    from app.models import Finding

    now = now or _utcnow()
    hosts: dict[str, int] = {}
    noisy: set[str] = set()
    records: dict[str, dict | None] = {}
    rows = session.execute(
        select(Cve.cve_id, Cve.redhat_record, Finding.asset_count,
               func.json_extract(Finding.evidence, "$.os_entry_only").is_not(None))
        .join(Finding, Finding.cve_id == Cve.cve_id)
        .where(or_(func.json_extract(Finding.evidence, "$.os_entry_only").is_not(None),
                   func.lower(Cve.vendor).in_(_REDHAT_VENDORS),
                   Cve.redhat_record.is_not(None)))).all()
    for cve_id, record, count, os_only in rows:
        records[cve_id] = record
        hosts[cve_id] = max(hosts.get(cve_id, 0), count or 0)
        if os_only:
            noisy.add(cve_id)
    recent = session.execute(
        select(Cve.cve_id).where(func.lower(Cve.vendor).in_(_REDHAT_VENDORS),
                                 Cve.redhat_record.is_(None),
                                 Cve.published_at >= now - timedelta(days=30))).scalars()
    fresh = sorted(c for c in recent if c not in records)

    groups: list[list[str]] = [[], [], [], []]
    for cve_id, record in records.items():
        due = _redhat_record_due(record, now)
        if due == 0:
            groups[0 if cve_id in noisy else 1].append(cve_id)
        elif due is not None:
            groups[due + 1].append(cve_id)
    by_hosts = lambda ids: sorted(ids, key=lambda c: (-hosts.get(c, 0), c))  # noqa: E731
    ordered = [by_hosts(groups[0]), by_hosts(groups[1]), fresh, sorted(groups[2]), sorted(groups[3])]
    return _rotating(ordered, RedHatCveRecords.BATCH, clock)


def _redhat_record_outdated(row: Cve | None, fields: dict) -> None:
    """An RHSA the stored Red Hat record does not list: ask Red Hat again,
    or a host that installed the package since would be cleared on a
    record that predates its fix."""
    advisory = str(fields.get("advisory_id") or "")
    record = row.redhat_record if row is not None else None
    if (record and advisory.startswith("RHSA-") and not record.get("stale")
            and advisory not in (record.get("advisories") or [])):
        row.redhat_record = {**record, "stale": True}


def _store_redhat_records(session: Session, records: dict, estate_products: set[str]) -> int:
    """Store each Red Hat record on its CVE row. Returns how many were stored.

    The fixes' package builds are merged into the CVE's ranges exactly as an
    RHSA's are, so a host running one of those packages is judged by version
    (an NVD record names RHEL as an operating system, never its packages).
    Red Hat's description of the flaw replaces a distribution's package stub
    ("Red Hat published RHSA-... covering 2 CVE(s)..."); NVD's, run after
    this in prefer_nvd_text, still wins wherever NVD has one."""
    from app.collectors import rpm

    stored = 0
    for cve_id, (record, packages) in records.items():
        row = session.get(Cve, cve_id)
        if row is None:
            continue
        row.redhat_record = record
        if packages:
            row.affected_ranges = _merged_ranges(row.affected_ranges,
                                                 rpm.ranges("Red Hat", packages), estate_products)
        details = record.get("details")
        if details and (not row.description or _ADVISORY_STUB.match(row.description)):
            row.description = details
        stored += 1
    session.flush()
    return stored


def _kev_records_to_refresh(session: Session, now: float | None = None) -> list[str]:
    """KEV CVEs on the board whose record NVD never wrote, a rotating batch
    (nvd.NvdKevRecords). MSRC's are Microsoft's own and stay.

    First, KEV CVEs with no record at all that Rapid7 reports on our hosts.
    The KEV feeds give an id and a date, never a product, so such a CVE was
    never judged and never on the board: CVE-2019-0232 (Tomcat) on 84 hosts,
    for one, among thousands of KEV entries with no record (most name nothing
    the estate runs)."""
    from app.collectors.nvd import NvdKevRecords
    from app.core import scanner_reports
    from app.models import Finding

    reports = scanner_reports.load(session)
    reported = {cid for (_h, cid), ps in reports.pairs.items() if ps} if reports else set()
    unrecorded = sorted(reported & set(session.execute(
        select(KevEntry.cve_id).where(KevEntry.cve_id.not_in(select(Cve.cve_id)))).scalars()))

    ids = sorted(session.execute(
        select(Cve.cve_id)
        .join(KevEntry, KevEntry.cve_id == Cve.cve_id)
        .where(or_(Cve.origin.is_(None), Cve.origin.not_in(("nvd", "msrc"))))
        .where(Cve.cve_id.in_(select(Finding.cve_id)))).scalars())
    # The ones the board calls vulnerable first: Chrome's CVE-2026-3909 sat
    # behind a batch of CVEs NVD links to nothing we run.
    hot = set(session.execute(select(Finding.cve_id).where(
        Finding.cve_id.in_(ids), Finding.confidence == "vulnerable")).scalars())
    return _rotating([unrecorded, [c for c in ids if c in hot], [c for c in ids if c not in hot]],
                     NvdKevRecords.BATCH, now)


def _source_row(session: Session, c: Collector) -> Source:
    src = session.execute(select(Source).where(Source.name == c.name)).scalar_one_or_none()
    if src is None:
        src = Source(
            name=c.name, lane=c.lane, kind=c.kind, url=c.url,
            auth_kind=c.auth_kind, enabled=c.enabled, last_status="never",
        )
        session.add(src)
        session.flush()
    else:
        src.lane, src.kind, src.url, src.auth_kind = c.lane, c.kind, c.url, c.auth_kind
    return src


def _note_run(session: Session, src: Source) -> None:
    """Keep this run beside the ones before it; `src` holds only the latest."""
    session.add(SourceRun(source=src.name, ran_at=src.last_run_at, status=src.last_status,
                          item_count=0 if src.last_status == "error" else src.last_item_count or 0))


# ---------------------------------------------------------------- gate inputs


def _gate_inputs(session: Session):
    vendors = list(session.execute(select(Vendor).where(Vendor.active.is_(True))).scalars())
    watchlist = {v.name: supplier_aliases(v.name, v.aliases)[1:] for v in vendors}
    watchlist_tiers = {v.name: v.tier for v in vendors}
    kev_ids = set(session.execute(select(KevEntry.cve_id)).scalars())

    assets = AssetIndex(
        [
            AssetView(
                hostname=a.hostname, site=a.site, plane=a.plane, vendor=a.vendor,
                product=a.product, version=a.version, last_scanned_at=a.last_scanned_at,
                agent_present=a.agent_present, credentialed_scan=a.credentialed_scan,
                assessed_for_vulns=a.assessed_for_vulns, os_release=a.os_release,
            )
            for a in session.execute(select(Asset)).scalars()
        ]
    )
    return watchlist, watchlist_tiers, kev_ids, _epss_crossings(session), assets


def _epss_crossings(session: Session) -> set[str]:
    """CVEs whose EPSS moved by more than the threshold inside the history we hold."""
    cutoff = date.today() - timedelta(days=14)
    rows = session.execute(
        select(EpssScore.cve_id, EpssScore.as_of_date, EpssScore.score)
        .where(EpssScore.as_of_date >= cutoff)
        .order_by(EpssScore.cve_id, EpssScore.as_of_date)
    ).all()
    seen: dict[str, list[float]] = {}
    for cve_id, _d, score in rows:
        seen.setdefault(cve_id, []).append(score)
    return {
        cve for cve, scores in seen.items()
        if len(scores) > 1 and (max(scores) - min(scores)) >= EPSS_MOVE_THRESHOLD
    }


# ---------------------------------------------------------------- persistence


def _readable(text: str | None) -> str:
    """Undo HTML escaping a feed applied to text we render as text.

    Feeds escape for HTML and we render with textContent, so an item titled
    `Agentimus - AI SEO &amp; llms.txt` reached the board with the "&amp;"
    showing. Sixteen items carried one; it is small, and it is the kind of
    small that makes a board look untended.

    Unescaped ONCE, deliberately. Repeating it would turn a literal "&amp;lt;"
    - which is how a feed correctly escapes the text "&lt;" - into "<", and
    inventing markup in a title is worse than leaving an entity in it.
    """
    return html.unescape(text) if text else (text or "")


def _web_link(url: str | None) -> str | None:
    """A feed's link, kept only if it is an http(s) address.

    It becomes the href of the item's title on the board. A feed that sent
    `javascript:...` would otherwise put script one click away; the page's
    Content-Security-Policy blocks that today, but only while it is enforced
    (EW_CSP), so the link is checked where it comes in as well. An item without one simply shows its title unlinked."""
    url = (url or "").strip()
    return url if url.lower().startswith(("https://", "http://")) else None


def _upsert_item(session: Session, src: Source, raw: RawItem) -> tuple[Item, bool]:
    existing = session.execute(
        select(Item).where(Item.source_id == src.id, Item.external_id == raw.external_id)
    ).scalar_one_or_none()

    if existing is None:
        item = Item(
            source_id=src.id,
            external_id=raw.external_id,
            title=_readable(raw.title)[:1000],
            summary=_readable(raw.summary)[:4000],
            url=_web_link(raw.url),
            published_at=raw.published_at,
            collected_at=_utcnow(),
            content_hash=raw.content_hash,
            cve_id=raw.cve_id or extract_cve(f"{raw.title} {raw.summary}"),
            label=_readable(raw.label)[:200] or None if raw.label else None,
        )
        session.add(item)
        session.flush()
        return item, True

    if existing.content_hash != raw.content_hash:
        existing.title = _readable(raw.title)[:1000]
        existing.summary = _readable(raw.summary)[:4000]
        existing.content_hash = raw.content_hash
        existing.collected_at = _utcnow()
        # The label moves with the title it was prepended to. NVD retitles a
        # CVE when the estate shifts, and a label left pointing at the previous
        # title would strip the wrong words off the front of this one.
        existing.label = _readable(raw.label)[:200] or None if raw.label else None
    # The link can be corrected without the content changing: Chrome items
    # stored the comments feed until the Atom parser took the alternate link.
    link = _web_link(raw.url)
    if link and link != existing.url:
        existing.url = link
    return existing, False


# Lanes whose collectors are allowed to define what a CVE actually affects.
# A news article mentioning a CVE is evidence that people are talking about it,
# not evidence of which product is vulnerable or where the advisory lives -
# letting one overwrite the vendor, product or advisory URL is how a Hacker
# News link ends up presented to an analyst as the vendor advisory.
AUTHORITATIVE_LANES = {"vendor_advisory", "kev_epss"}

# Distro feeds that publish PACKAGE BUILDS per advisory. They share one branch
# of the CVE upsert because they share a shape, not because they are the same
# vendor - see the vendor lookup there. Ubuntu is Debian-style rather than RPM,
# but the shape at this level is identical.
PACKAGE_ADVISORY_ORIGINS = {"redhat", "amazon", "ubuntu"}

# What an Amazon or Ubuntu OpenJDK advisory is filed under. The first feed to
# name Java4Shell (CVE-2026-114938) was ALAS's Corretto 27 update, and the
# board said "Amazon Java 27 Amazon Corretto" - a product nobody here runs -
# over about 144 hosts on Temurin and Oracle Java; Ubuntu's
# advisories read "openjdk-25-crac". The label is all it is: the advisory's
# ranges still reach that distribution's own packages, an NVD record replaces
# it, and no inventory row carries the vendor "Java", so it matches nothing.
# Red Hat's stay Red Hat's: its own CVE record is fetched by that vendor.
JAVA_PACKAGE_LABEL = ("Java", "OpenJDK")
_JAVA_RELABEL_ORIGINS = ("amazon", "ubuntu")

# Only a vendor advisory lane may set advisory_url, and KEV never does: the
# catalogue links to itself, which is a database, not an advisory.
ADVISORY_URL_LANES = {"vendor_advisory"}


# The fields that identify one affected range. Two entries describing the same
# product, stream and bound are the same fact arriving twice.
_RANGE_KEYS = ("vendor", "product", "platform", "version", "base_version",
               "update_level", "start_including", "start_excluding",
               "end_including", "end_excluding")

# Same bound as the NVD collector's, for the same reason: a CVE naming a dozen
# Windows SKUs plus a distro's package builds is legitimate, a CVE carrying
# thousands of rows is a parsing accident.
MAX_STORED_RANGES = 240


def estate_product_keys(session: Session) -> set[str]:
    """Every product key the estate actually carries."""
    return {product_key(p) for (p,) in
            session.execute(select(Asset.product).distinct()).all()}


def _merged_ranges(existing, incoming, estate_products: set[str] | None = None) -> list[dict]:
    """Union of what we already hold and what this feed just said.

    Distro ranges are filtered to packages the estate RUNS. An RHSA ships every
    build it produced - kernel-debuginfo, kernel-debug-devel, perf-debuginfo -
    and 932,010 of 1,002,561 stored distro ranges were for packages no host
    here has. That is not merely wasteful: the cap below is a truncation, so
    the debug variants were crowding out the range for the package a host
    actually runs, on 23% of CVEs.

    Only PLATFORM-tagged ranges are filtered. NVD's are already estate-filtered
    at ingest by _affected(), and re-filtering them here would drop the
    vendor-relevance fallback that PRESENT_VERSION_UNKNOWN depends on.
    """
    out: list[dict] = list(existing or [])
    seen = {tuple(r.get(k) for k in _RANGE_KEYS) for r in out}
    for rng in (incoming or []):
        if (estate_products is not None and rng.get("platform")
                and product_key(rng.get("product")) not in estate_products):
            continue
        key = tuple(rng.get(k) for k in _RANGE_KEYS)
        if key in seen:
            continue
        seen.add(key)
        out.append(rng)
    return out[:MAX_STORED_RANGES]


# Which hosts a distribution's advisory can reach, by their OS.
_DISTRO_HOSTS = {"redhat": ("red hat", "rocky", "centos", "alma"),
                 "amazon": ("amazon",), "ubuntu": ("ubuntu",)}


def _asset_matches(assets, raw: RawItem) -> int:
    """How many hosts run what this item is about (the lane gates' "does
    anyone here run this?"). Hosts, not inventory rows: a host lists each
    install, and Chrome's advisory read "1,921 of our hosts" from an inventory
    of 1,325.

    A distribution's advisory names PACKAGES, and the scanner files a package
    under whatever vendor it reads from it: RHEL's kernel is "Linux / Kernel"
    in the inventory, so "Red Hat / Kernel" matched nothing and
    RHSA-2026:85773 was dropped as "no host in the inventory runs this product"
    from a board with 51 RHEL hosts on that kernel. So a package
    advisory counts its packages under any vendor, on hosts of its own
    distribution."""
    extra = raw.extra or {}
    vendor, product = extra.get("vendor"), extra.get("product")
    from app.core.hostnames import short_host

    n = len({short_host(a.hostname) for a in assets.by_product(vendor, product)})
    hosts_os = _DISTRO_HOSTS.get(extra.get("origin"))
    if n or not hosts_os:
        return n
    rows = [a for p in (extra.get("products") or [product]) if p
            for a in assets.by_product_any_vendor(p)]
    return len({short_host(a.hostname) for a in rows
                if any(t in (a.os_release or "").lower() for t in hosts_os)})


def _named_product_matches(assets, raw: RawItem) -> tuple[int, str | None]:
    """Hosts running the product an advisory names only in its text (a
    GitHub advisory with no package; see github_advisory.named_product).
    An exact product-name hit only, as by_product_any_vendor promises.
    The CVE record is left alone: without version ranges a text match would
    only give every host a "version unknown" verdict."""
    name = (raw.extra or {}).get("named_product")
    if not name or (raw.extra or {}).get("product"):
        return 0, None
    from app.core.hostnames import short_host

    n = len({short_host(a.hostname) for a in assets.by_product_any_vendor(name)})
    return (n, name) if n else (0, None)


def _link_cves(session: Session, item: Item, raw: RawItem) -> None:
    """Record every CVE the item covers (app/models.py, ItemCve). Idempotent:
    an item seen again on the next run adds only what is new."""
    wanted = {c.strip().upper() for c in [raw.cve_id, *((raw.extra or {}).get("cves") or [])]
              if c and str(c).strip().upper().startswith("CVE-")}
    if not wanted:
        return
    have = set(session.execute(select(ItemCve.cve_id).where(ItemCve.item_id == item.id)).scalars())
    for cve_id in sorted(wanted - have):
        session.add(ItemCve(item_id=item.id, cve_id=cve_id[:32]))


def _upsert_cve_from_extra(session: Session, raw: RawItem, lane: str,
                           estate_products: set[str] | None = None) -> None:
    """Store what a feed said about a CVE. Never blank a field we already hold."""
    extra = raw.extra or {}
    targets: list[tuple[str, dict]] = []

    if extra.get("origin") in PACKAGE_ADVISORY_ORIGINS:
        # One advisory, several CVEs, each getting the advisory's fixed builds.
        # Shared by every RPM distribution - Red Hat and Amazon Linux publish
        # the same shape, and Rocky is served by Red Hat's own ranges.
        fixed_by_product = extra.get("fixed_by_product") or {}
        product = extra.get("product") or "Enterprise Linux"
        fixed = fixed_by_product.get(product) or [
            v for vs in fixed_by_product.values() for v in vs
        ]
        vendor = extra.get("vendor") or "Red Hat"
        if extra.get("origin") in _JAVA_RELABEL_ORIGINS and is_java_package(product):
            vendor, product = JAVA_PACKAGE_LABEL
        for cve_id in extra.get("cves") or []:
            targets.append(
                (cve_id, {
                    # NOT hardcoded: this branch used to stamp "Red Hat" on
                    # everything that came through it, which would have filed
                    # every Amazon Linux advisory under the wrong vendor.
                    "vendor": vendor, "product": product,
                    "fixed_versions": fixed[:8],
                    # Every package the advisory shipped, each with its own
                    # fixed build and RHEL stream. The filed product is a
                    # display label; these are what match a host.
                    "affected_ranges": extra.get("affected_ranges"),
                    "advisory_id": extra.get("advisory_id"),
                    "advisory_url": _web_link(raw.url), "origin": "redhat",
                })
            )
    elif raw.cve_id:
        targets.append(
            (raw.cve_id, {
                "vendor": extra.get("vendor"), "product": extra.get("product"),
                "fixed_versions": extra.get("fixed_versions"),
                "affected_ranges": extra.get("affected_ranges"),
                "cvss_score": extra.get("cvss_score"),
                "cvss_vector": extra.get("cvss_vector"),
                "advisory_id": extra.get("ghsa_id"),
                "advisory_url": _web_link(raw.url),
                "origin": extra.get("origin"),
            })
        )
        # An advisory covering several CVEs (Cisco's CSAF bundles: one had six).
        # Each is linked back to the advisory, so the Intel page can tell when
        # ANY of them is exploited -- not only the one the item is keyed by.
        scores = extra.get("cve_scores") or {}
        ranges_by_cve = extra.get("ranges_by_cve") or {}
        for other in extra.get("cves") or []:
            if other and other.upper() != raw.cve_id.upper():
                targets.append((other, {
                    "vendor": extra.get("vendor"), "product": extra.get("product"),
                    "cvss_score": scores.get(other), "advisory_url": _web_link(raw.url),
                    "origin": extra.get("origin"),
                    # Each CVE its own affected releases (Cisco CSAF): one
                    # advisory's CVEs need not affect the same builds.
                    "affected_ranges": ranges_by_cve.get(other),
                }))

    for cve_id, fields in targets:
        if not cve_id or not cve_id.upper().startswith("CVE-"):
            continue
        row = session.get(Cve, cve_id.upper())
        _redhat_record_outdated(row, fields)
        if row is None:
            row = Cve(cve_id=cve_id.upper(), published_at=raw.published_at,
                      description=(raw.summary or raw.title)[:2000])
            session.add(row)
            # Flush so the row enters the identity map and the NEXT get() finds
            # it. The session runs with autoflush=False, so without this a CVE
            # named twice in one batch is added twice and the whole collect
            # stage dies on a UNIQUE violation - which is not hypothetical:
            # Red Hat ships one CVE across several RHSAs, and CVE-2026-56860
            # arriving in both RHSA-2026:63163 and RHSA-2026:63127 took the
            # nightly feed refresh down. _upsert_item flushes for the same
            # reason a few lines up.
            session.flush()

        if lane not in AUTHORITATIVE_LANES:
            # The stub exists so the CVE is tracked and the item links to it.
            # Nothing else this feed said about the vulnerability is trusted.
            if not row.description:
                row.description = (raw.summary or raw.title)[:2000]
            continue

        if lane not in ADVISORY_URL_LANES:
            fields.pop("advisory_url", None)

        # VENDOR, PRODUCT, FIXED VERSIONS AND ORIGIN ARE ONE FACT, and they
        # move together or not at all.
        #
        # The guard below used to cover vendor and product alone. That was
        # sufficient while NVD was the only feed describing Microsoft; adding
        # MSRC put a second authoritative writer on the same rows and split
        # them down the middle. CVE-2026-66799 ended up holding NVD's product
        # ("windows 10 1607") against MSRC's fixed build for Server 2019
        # (10.0.17763.9121) - two true statements about two different Windows
        # releases, stored as one, with `origin` claiming MSRC for a product
        # MSRC never named. A fixed version compared against the wrong product
        # is how a host is called patched when it is not.
        identity = ("vendor", "product", "fixed_versions", "origin")
        keep_existing_identity = bool(row.product) and (
            (row.origin == "nvd" and fields.get("origin") != "nvd")
            # Red Hat's filing of an OpenJDK CVE names the package and fetches
            # Red Hat's record; the Java label must not take it back and forth.
            or ((fields.get("vendor"), fields.get("product")) == JAVA_PACKAGE_LABEL
                and vendor_key(row.vendor) == "redhat")
            # A record that names no product cannot re-file one that does.
            # GitHub's copy of a CVE outside every package ecosystem is vendor
            # "GitHub Advisory" and nothing else, and written after KEV's it
            # renamed Weaver's E-cology "GitHub Advisory E-cology".
            or not fields.get("product")
        )

        # A new product with no fix of its own still moves the fix: the loop
        # below skips empty values, which left the PREVIOUS writer's build
        # beside the new product. MSRC filed CVE-2026-96951 under Windows
        # Server 2016 at 10.0.14393.9612, NVD re-filed it under "outlook web"
        # with no fix, and the row compared Outlook builds against a Windows
        # one. The same product re-described keeps its fix.
        if (not keep_existing_identity and fields.get("product")
                and not fields.get("fixed_versions") and row.fixed_versions
                and product_key(fields["product"]) != product_key(row.product)):
            row.fixed_versions = []

        for key, value in fields.items():
            if value in (None, [], {}, ""):
                continue
            # NVD is authoritative for vendor/product; do not let a later feed
            # overwrite a richer record with a thinner one - nor contribute the
            # half of its own record that the rest of the row cannot support.
            if keep_existing_identity and key in identity:
                continue
            # First vendor advisory wins. A later one is not more authoritative,
            # and churning this link makes the drawer unstable between runs.
            #
            # id and url are one fact, so they move together. The guard used to
            # cover the url alone, which let a second RHSA naming the same CVE
            # relabel the row while the link still pointed at the first - a
            # drawer showing RHSA-2026:63127 above a link to RHSA-2026:63163.
            if key in ("advisory_url", "advisory_id") and getattr(row, key):
                continue
            if key == "affected_ranges":
                # MERGE, never replace. NVD describes a CVE by CPE product and
                # a distro advisory describes the same CVE by package build;
                # both are true and they reach different hosts. Overwriting
                # would mean the first RHSA naming a CVE silently deleted every
                # Windows SKU or Chromium range NVD had published for it.
                setattr(row, key, _merged_ranges(getattr(row, key), value, estate_products))
                continue
            if key == "cvss_score":
                # The record's own score replaces the vendor's stand-in
                # (enrich._vendor_cvss), and says so by clearing who gave it.
                row.cvss_source = None
            setattr(row, key, value)
        if not row.description:
            row.description = (raw.summary or raw.title)[:2000]


def _disposition(session: Session, item: Item, lane: str, result) -> None:
    existing = session.execute(
        select(ItemDisposition).where(
            ItemDisposition.item_id == item.id, ItemDisposition.lane == lane
        )
    ).scalar_one_or_none()

    if existing is None:
        session.add(
            ItemDisposition(
                item_id=item.id, lane=lane, disposition=result.disposition.value,
                reason=result.reason, score=result.score, decided_at=_utcnow(),
            )
        )
        return

    # A human reinstatement outranks the gate. Never re-drop a reinstated item.
    if existing.reinstated_at is not None:
        return
    existing.disposition = result.disposition.value
    existing.reason = result.reason
    existing.score = result.score
    existing.decided_at = _utcnow()


def _vendor_matches(session: Session, item: Item, watchlist_rows: list[Vendor]) -> list[str]:
    """Record every sub-processor this item names. Returns the names matched.

    RECONCILES rather than appends. `_upsert_item` above rewrites title and
    summary whenever the content hash moves, so an item's text is not fixed -
    and this table used to only ever insert. 779 rows, 8.6% of the table,
    survived against text that no longer contained them; every single one
    belonged to an item re-collected after its match was written, against 2.8%
    of the healthy rows.

    NVD supplies almost all of it, structurally: a CVE names a dozen products
    and `_affected` picks the one that best matches the estate, so the title
    reads "Oracle ...: Spring Framework version 5.0.5" until the inventory
    shifts and the same CVE is retitled "Pivotal Software Spring Security: ...".
    Same description, different supplier, and the old match left behind.

    Deletion is scoped to the vendors actually evaluated. `watchlist_rows`
    holds only ACTIVE vendors, so an unscoped delete would quietly erase the
    history of every supplier somebody had just deactivated.
    """
    text = f"{item.title} {item.summary or ''}"
    # The same split the gate makes: what the source published, minus the label
    # this codebase prepended. Recorded per row so the vendor page and any
    # later audit can tell a named supplier from an attributed one.
    body = item.title
    if item.label and body.startswith(item.label):
        body = body[len(item.label):].lstrip(": -")
    published = f"{body} {item.summary or ''}"
    evaluated = [v.id for v in watchlist_rows]
    existing = {
        vm.vendor_id: vm
        for vm in session.execute(
            select(VendorMatch).where(
                VendorMatch.item_id == item.id,
                VendorMatch.vendor_id.in_(evaluated),
            )
        ).scalars()
    }

    matched: list[str] = []
    for vendor in watchlist_rows:
        names = supplier_aliases(vendor.name, vendor.aliases)
        hit = alias_hits(text, names)
        if not hit:
            continue
        in_published = alias_hits(published, names) is not None
        row = existing.pop(vendor.id, None)
        if row is None:
            session.add(
                VendorMatch(item_id=item.id, vendor_id=vendor.id, matched_on=hit[:150],
                            in_published_text=in_published, created_at=_utcnow())
            )
        else:
            # The alias that matched, and where it matched, can both change
            # without the vendor changing. Leaving either stale would cite
            # evidence the text no longer holds.
            row.matched_on = hit[:150]
            row.in_published_text = in_published
        matched.append(vendor.name)

    # Whatever is left named this item once and does not now. `created_at` on
    # the survivors is untouched: it is when the supplier was FIRST seen here,
    # and the vendor page reads it as exactly that.
    for row in existing.values():
        session.delete(row)

    # The session never autoflushes, so without this a match added here is
    # invisible to the SELECT above the next time this item comes round in
    # the same run - and is added twice, which fails the whole collect
    # ("UNIQUE constraint failed: vendor_match").
    session.flush()
    return matched


# ---------------------------------------------------------------- the job


def process_raws(session: Session, src: Source, lane: str, raws, gate_inputs: dict,
                 summary: dict) -> dict:
    """Persist raw items and put every applicable lane gate over them.

    Extracted so the historical backfill runs items through exactly this path.
    A backfilled CVE gated differently from a live one would make the two
    incomparable, and the whole point of the backfill is that they are the
    same board.
    """
    # Computed once per source rather than per item: it is one query, and the
    # merge below consults it for every distro range on every advisory.
    estate_products = estate_product_keys(session)

    watchlist = gate_inputs["watchlist"]
    watchlist_tiers = gate_inputs["watchlist_tiers"]
    kev_ids = gate_inputs["kev_ids"]
    cisa_kev_ids = gate_inputs.get("cisa_kev_ids")
    epss_crossings = gate_inputs["epss_crossings"]
    assets = gate_inputs["assets"]
    watchlist_rows = gate_inputs["watchlist_rows"]
    estate_vendors = gate_inputs["estate_vendors"]

    seen: set[str] = set()
    for raw in raws:
        # A feed paged by offset returns an item twice when a new one lands
        # mid-fetch and shifts every page down; the second copy says nothing new.
        if raw.external_id in seen:
            summary["duplicates_skipped"] = summary.get("duplicates_skipped", 0) + 1
            continue
        seen.add(raw.external_id)
        item, is_new = _upsert_item(session, src, raw)
        summary["items_new"] += int(is_new)
        summary["items_seen"] += 1

        _link_cves(session, item, raw)
        _upsert_cve_from_extra(session, raw, lane, estate_products)
        matched_vendors = _vendor_matches(session, item, watchlist_rows)
        matches, named = _asset_matches(assets, raw), None
        if not matches:
            matches, named = _named_product_matches(assets, raw)

        ctx = GateContext(
            title=item.title,
            summary=item.summary or "",
            cve_id=item.cve_id,
            estate_vendors=estate_vendors,
            watchlist=watchlist,
            watchlist_tiers=watchlist_tiers,
            kev_ids=kev_ids,
            cisa_kev_ids=cisa_kev_ids,
            epss_crossings=epss_crossings,
            asset_match_count=matches,
            named_product=named,
            severity=raw.extra.get("severity"),
            cvss_score=raw.extra.get("cvss_score"),
            label=item.label,
            # Only the malicious-package lane reads this. The gate contract
            # forbids a gate from reaching a cache, so the lookup happens here,
            # where it is allowed, and the index is built once per run.
            packages_pulled=(
                tuple(package_match.find(item.label, _package_index()))
                if lane == "malicious_package" else ()
            ),
            declared=_declared_label(raw, item),
        )

        # Every lane that applies gets a look, not just the source lane.
        verdicts = []
        for gate_lane in applicable_lanes(lane, ctx, bool(matched_vendors)):
            result = apply_gate(gate_lane, ctx)
            _disposition(session, item, gate_lane, result)
            verdicts.append(result.disposition.value)

        overall = effective_disposition(verdicts)
        summary[overall] = summary.get(overall, 0) + 1
    return summary


def _rule_changes() -> list[tuple[datetime, tuple[str, ...]]]:
    """(cutoff, words): a gate rule that came into force after items were
    judged, and the words an item must carry for that rule to bear on it. The
    cutoff is the day AFTER the dated change, so items judged on the day itself
    are included."""
    from app.core import declared_estate
    from app.core.lanes import HIGH_SIGNAL_ADDED

    out = []
    dated = [(e.get("added"), tuple(e["match"])) for e in declared_estate.entries()]
    dated.append(HIGH_SIGNAL_ADDED)
    for when, words in dated:
        try:
            out.append((datetime.fromisoformat(str(when)) + timedelta(days=1), words))
        except ValueError:
            continue
    return out


def regate_dropped(session: Session, gate_inputs: dict) -> int:
    """Put the gates back over items every lane dropped before a rule that
    bears on them existed. Returns how many now stand.

    A disposition is only re-decided when a feed returns the item, and feeds
    return an item for days, not weeks. When WordPress core was declared,
    "WordPress Comment2Shell Flaw..." (The Hacker News) and the GHSA core
    advisory collected that morning would both have kept "no host runs this"
    for good. So would the Cisco NX-OS advisories that prompted the Cisco
    declaration, and news written as "Hackers Exploited ..."
    from before the news lane knew that wording (lanes.HIGH_SIGNAL_ADDED).

    The rules are the declared-estate entries ("added") and the dated
    exploitation wording; an item is looked at when it was dropped before the
    rule and carries its words. A re-decided row is stamped now, so each item
    is re-checked once per change.

    The item is gated from what was stored: its text, label and CVE, the CVE's
    score and today's gate inputs. A collector's own severity was not stored,
    so an advisory without a CVSS score files rather than actions. No asset
    count: a vendor advisory dropped as "no host runs this" had none, and news
    never carries one. A reinstated row is never touched (_disposition)."""
    from app.core import declared_estate
    from app.core.lanes import HIGH_SIGNAL_ADDED

    text = func.lower(Item.title + " " + func.coalesce(Item.summary, ""))
    ids: set[int] = set()
    for cutoff, words in _rule_changes():
        ids.update(session.execute(
            select(distinct(ItemDisposition.item_id))
            .join(Item, Item.id == ItemDisposition.item_id)
            .where(ItemDisposition.disposition == Disposition.DROPPED.value,
                   ItemDisposition.reinstated_at.is_(None),
                   ItemDisposition.decided_at < cutoff,
                   or_(*(text.like(f"%{w}%") for w in words)))).scalars())
    # Only items off the board: one another lane already shows is left as it
    # stands, and an item re-gated onto the board is not looked at again.
    ids -= set(session.execute(
        select(distinct(ItemDisposition.item_id))
        .where(ItemDisposition.disposition != Disposition.DROPPED.value)).scalars())

    changed = 0
    ordered = sorted(ids)
    for i in range(0, len(ordered), 900):
        for item in session.execute(select(Item).where(Item.id.in_(ordered[i:i + 900]))).scalars():
            body = f"{item.title}\n{item.summary or ''}"
            found = declared_estate.match_text(body)
            # The SQL above matched words; a declared entry also has words that
            # veto it ("plugin for wordpress"). No rule bears on a vetoed item.
            if not found and not any(t in body.lower() for t in HIGH_SIGNAL_ADDED[1]):
                continue
            cve = session.get(Cve, item.cve_id) if item.cve_id else None
            lane = item.source.lane
            ctx = GateContext(
                title=item.title, summary=item.summary or "", cve_id=item.cve_id,
                estate_vendors=gate_inputs["estate_vendors"],
                watchlist=gate_inputs["watchlist"],
                watchlist_tiers=gate_inputs["watchlist_tiers"],
                kev_ids=gate_inputs["kev_ids"],
                cisa_kev_ids=gate_inputs.get("cisa_kev_ids"),
                epss_crossings=gate_inputs["epss_crossings"],
                asset_match_count=0,
                cvss_score=cve.cvss_score if cve else None,
                label=item.label,
                packages_pulled=(
                    tuple(package_match.find(item.label, _package_index()))
                    if lane == "malicious_package" else ()
                ),
                declared=declared_estate.label(found) if found else None,
            )
            has_vendor = session.execute(
                select(VendorMatch.id).where(VendorMatch.item_id == item.id).limit(1)
            ).first() is not None
            verdicts = []
            for gate_lane in applicable_lanes(lane, ctx, has_vendor):
                result = apply_gate(gate_lane, ctx)
                _disposition(session, item, gate_lane, result)
                verdicts.append(result.disposition.value)
            overall = effective_disposition(verdicts)
            if overall != Disposition.DROPPED.value:
                changed += 1
                log.info("re-gated item %s: %s", item.id, overall)
    session.commit()
    return changed


def _declared_label(raw, item) -> str | None:
    """The declared-estate product this item is about (config/declared_estate.json):
    by the product its collector attached, else named in its title or summary."""
    from app.core import declared_estate

    entry = (declared_estate.for_product(raw.extra.get("vendor"), raw.extra.get("product"))
             or declared_estate.match_text(f"{item.title}\n{item.summary or ''}"))
    return declared_estate.label(entry) if entry else None


def collect_gate_inputs(session: Session) -> dict:
    """Everything the lane gates need, gathered once."""
    watchlist, watchlist_tiers, kev_ids, epss_crossings, assets = _gate_inputs(session)
    return {
        "watchlist": watchlist,
        "watchlist_tiers": watchlist_tiers,
        "kev_ids": kev_ids,
        # Which of those CISA lists - the rest are VulnCheck's. See GateContext.
        "cisa_kev_ids": set(session.execute(
            select(KevEntry.cve_id).where(KevEntry.source == "cisa")).scalars()),
        "epss_crossings": epss_crossings,
        "assets": assets,
        "watchlist_rows": list(
            session.execute(select(Vendor).where(Vendor.active.is_(True))).scalars()
        ),
        "estate_vendors": {a.vendor for a in session.execute(select(Asset)).scalars()},
    }


def run(session: Session) -> dict:
    gate_inputs = collect_gate_inputs(session)

    summary = {"sources": 0, "ok": 0, "errors": 0, "items_new": 0, "items_seen": 0,
               "dropped": 0, "actioned": 0, "filed": 0}

    for collector in build_collectors(session):
        src = _source_row(session, collector)
        summary["sources"] += 1

        # A feed nobody configured is not a feed that returned nothing. Marked
        # "disabled" so the health view can say "needs a key" instead of
        # showing a green source with a zero beside it - which is how a real
        # breakage gets ignored.
        if not collector.enabled:
            src.enabled = False
            src.last_status = "disabled"
            src.last_error = f"not configured - {collector.auth_kind} required"
            src.last_item_count = 0
            summary["disabled"] = summary.get("disabled", 0) + 1
            session.commit()
            log.info("%s: disabled (not configured)", collector.name)
            continue
        src.enabled = True

        try:
            raws = collector.fetch()
        except (CollectorError, Exception) as exc:  # a bad feed must not stop the run
            src.last_run_at = _utcnow()
            src.last_status = "error"
            src.last_error = for_people(exc)
            summary["errors"] += 1
            log.error("%s failed: %s", collector.name, exc)
            _note_run(session, src)
            session.commit()
            continue

        try:
            # Collectors that carry side data rather than intake items.
            if isinstance(collector, KevCollector):
                _store_kev(session, collector.entries, source="cisa")
            elif isinstance(collector, VulnCheckKevCollector):
                _store_kev(session, collector.entries, source="vulncheck")
            elif isinstance(collector, RedHatCveRecords):
                summary["redhat_records"] = _store_redhat_records(
                    session, collector.records, estate_product_keys(session))

            process_raws(session, src, collector.lane, raws, gate_inputs, summary)

            # Some of the feed read, the rest not (nvd.NvdCollector.partial):
            # what was read is stored, and the health view says why it is short.
            partial = getattr(collector, "partial", None)
            src.last_run_at = _utcnow()
            src.last_status = "partial" if partial else "ok"
            src.last_error = partial
            src.last_item_count = len(raws)
            _note_run(session, src)
            session.commit()
        except Exception as exc:  # noqa: BLE001 - storing one feed must not stop the run either
            # Fetching was already guarded; storing was not, and one feed's
            # failed write rolled back the whole stage and every feed after it.
            # This feed's items are lost for the run; the rest go on.
            session.rollback()
            log.exception("%s: storing failed", collector.name)
            src = _source_row(session, collector)
            src.last_run_at = _utcnow()
            src.last_status = "error"
            src.last_error = for_people(exc)
            summary["errors"] += 1
            _note_run(session, src)
            session.commit()
            continue
        summary["ok"] += 1
        if partial:
            summary["partial"] = summary.get("partial", 0) + 1
        log.info("%s: %d item(s)", collector.name, len(raws))

    summary["regated"] = regate_dropped(session, gate_inputs)
    summary["cve_text_from_nvd"] = prefer_nvd_text(session)
    summary["cve_text_from_kev"] = prefer_kev_text(session)
    summary["cve_refiled_off_scoped"] = refile_scoped_only(session)
    summary["cve_names_unescaped"] = unescape_stored_names(session)
    summary["cve_kev_filings_restored"] = restore_kev_filings(session)
    summary["cve_bundled_copies_merged"] = merge_bundled_copies(session)
    summary["cve_openshift_ranges_dropped"] = drop_layered_product_ranges(session)
    summary["cve_java_packages_relabelled"] = relabel_java_packages(session)
    _collect_epss(session)
    session.commit()
    return summary


NVD_API_HOST = "services.nvd.nist.gov"


def prefer_nvd_text(session: Session) -> int:
    """A CVE's description and published date are NVD's, wherever the board
    holds NVD's record of it. Returns how many CVE rows were corrected.

    A distribution's advisory is often the first to name a CVE, and the stub it
    created took the ADVISORY's summary and date: CVE-2026-52935 read "Ubuntu
    published USN-8728-1 covering 1417 CVE(s)...", dated 2026-09-07, when NVD
    describes an xfrm fix in the Linux kernel published on 2026-06-24. NVD's
    record arriving later only filled what was empty, so the advisory's text
    stayed for good, on the Analyst drawer and in what the AI quoted. This runs
    on every collection, so it also mends every row written that way before.
    """
    rows = session.execute(
        select(Cve, Item.summary, Item.title, Item.published_at)
        .join(Item, Item.cve_id == Cve.cve_id)
        .join(Source, Source.id == Item.source_id)
        .where(Source.url.like(f"%{NVD_API_HOST}%"))).all()
    fixed = 0
    for cve, summary, title, published in rows:
        text = (summary or title or "")[:2000]
        changed = False
        if text and cve.description != text:
            cve.description, changed = text, True
        if published and cve.published_at != published:
            cve.published_at, changed = published, True
        fixed += changed
    if fixed:
        log.info("CVE text: %d record(s) now carry NVD's description and date", fixed)
    return fixed


# The stub a distribution collector writes when its advisory is the first to
# name a CVE: "Red Hat published RHSA-2026:87414 (Important) covering 2 CVE(s)
# across 84 package build(s)...". It says who shipped packages, not what the flaw is.
_ADVISORY_STUB = re.compile(r"^(Red Hat|Ubuntu|Amazon) published \S+ .*covering \d+ CVE\(s\)")


def prefer_kev_text(session: Session) -> int:
    """Where a CVE has no NVD record yet, its description is the KEV
    catalogue's account of the flaw rather than a distribution's package stub.
    Returns how many rows changed.

    PHP2Shell (CVE-2026-109618/109619) - critical, exploited, on the news -
    read on the Analyst page and the KEV banner as "Red Hat published
    RHSA-2026:87414 ... covering 2 CVE(s) across 84 package build(s)", which
    reads like routine patching. Only stub text is replaced, so
    NVD's description (prefer_nvd_text, run first) always wins once it lands.
    """
    rows = session.execute(select(Cve, KevEntry.name)
                           .join(KevEntry, KevEntry.cve_id == Cve.cve_id)).all()
    fixed = 0
    for cve, name in rows:
        text = (name or "").strip()[:2000]
        if text and cve.description != text and _ADVISORY_STUB.match(cve.description or ""):
            cve.description = text
            fixed += 1
    if fixed:
        log.info("CVE text: %d KEV record(s) now carry the KEV catalogue's description", fixed)
    return fixed


def refile_scoped_only(session: Session) -> int:
    """Re-file a stored CVE filed under a product NVD names only for one OS:
    a phone, or one OS with no version bounded while another product has a fix.

    The collector now prefers another product (nvd.py), but a CVE NVD has not
    changed since is never collected again, so the rows already written that
    way are mended here, from the ranges already stored: CVE-2026-50387, a
    Windows GDI flaw, filed under 365 Copilot for Android and then Microsoft
    365 for Mac. The first range that names no platform - one with a fix, where
    there is one - becomes the filed product, with its own fixes.
    Returns how many rows changed.
    """
    from sqlalchemy import String, cast, or_

    text = cast(Cve.affected_ranges, String)
    candidates = session.execute(select(Cve).where(or_(
        *(text.like(f'%"target_sw": "{p}"%') for p in TARGET_SW_OS)))).scalars()
    fixed = 0
    for cve in candidates:
        ranges = cve.affected_ranges or []
        named = [r for r in ranges if products_match(cve.product, r.get("product"))]
        unscoped = [r for r in ranges if r.get("product")
                    and not r.get("target_sw") and not r.get("platform")]
        with_fix = [r for r in unscoped if r.get("end_excluding")]
        if mobile_only(named):
            desk = (with_fix or unscoped or [None])[0]
        elif scoped_and_versionless(named):
            desk = (with_fix or [None])[0]
        else:
            continue
        if desk is None:
            continue
        fixes = []
        for r in ranges:
            end = r.get("end_excluding")
            if r.get("product") == desk["product"] and end and end not in fixes:
                fixes.append(end)
        cve.vendor = desk.get("vendor") or cve.vendor
        cve.product = desk["product"]
        cve.fixed_versions = fixes or None
        fixed += 1
    if fixed:
        log.info("CVE filing: %d record(s) re-filed off a one-OS product", fixed)
    return fixed


def relabel_java_packages(session: Session) -> int:
    """File Amazon's and Ubuntu's OpenJDK CVEs already stored under a package
    name (JAVA_PACKAGE_LABEL). Returns how many rows changed."""
    changed = 0
    for row in session.execute(select(Cve).where(
            func.lower(Cve.vendor).in_(("amazon", "ubuntu")), Cve.origin == "redhat")).scalars():
        if is_java_package(row.product):
            row.vendor, row.product = JAVA_PACKAGE_LABEL
            changed += 1
    session.flush()
    if changed:
        log.info("CVE filings: %d OpenJDK package advisory(ies) filed as Java OpenJDK", changed)
    return changed


def drop_layered_product_ranges(session: Session) -> int:
    """Remove stored ranges built from OpenShift's builds of RHEL packages
    (rpm.LAYERED): an older RHSA parser kept them, and a CVE that is not
    collected again would keep them for good. Returns how many CVE
    rows changed."""
    from sqlalchemy import String, cast

    from app.collectors import rpm

    changed = 0
    for row in session.execute(select(Cve).where(
            cast(Cve.affected_ranges, String).like("%rhaos%"))).scalars():
        kept = [r for r in row.affected_ranges or []
                if not (r.get("platform") and rpm.LAYERED.search(str(r.get("end_excluding") or "")))]
        if len(kept) != len(row.affected_ranges or []):
            row.affected_ranges = kept
            changed += 1
    if changed:
        log.info("CVE ranges: OpenShift builds dropped from %d record(s)", changed)
    return changed


def unescape_stored_names(session: Session) -> int:
    """Take CPE escapes out of names already stored ("notepad\\+\\+").

    split_cpe unescapes from now on, but a CVE NVD has not changed
    since is never collected again. Returns how many rows changed."""
    from sqlalchemy import String, cast, or_

    from app.core.matching import cpe_unescape

    fixed = 0
    rows = session.execute(select(Cve).where(or_(
        Cve.vendor.contains("\\"), Cve.product.contains("\\"),
        cast(Cve.affected_ranges, String).contains("\\\\")))).scalars()
    for cve in rows:
        changed = False
        for field in ("vendor", "product"):
            value = getattr(cve, field)
            if value and "\\" in value:
                setattr(cve, field, cpe_unescape(value))
                changed = True
        ranges = cve.affected_ranges or []
        if any("\\" in str(r.get(k) or "") for r in ranges for k in ("vendor", "product")):
            cve.affected_ranges = [
                {**r, **{k: cpe_unescape(r[k]) for k in ("vendor", "product")
                         if isinstance(r.get(k), str)}} for r in ranges]
            changed = True
        fixed += changed
    if fixed:
        log.info("CVE names: %d record(s) had CPE escapes removed", fixed)
    return fixed


def merge_bundled_copies(session: Session) -> int:
    """Add each carrier's fixed releases (config/bundled_copies.json) to its
    CVE's ranges: Node.js's own fix for the Brotli it carries, Node2Shell
    (app/core/bundled_copies.py). A merge as any feed's is, so it holds when
    NVD rewrites the record, and it is never filtered by estate: the carrier
    is named because the estate runs it. Returns how many rows changed."""
    from app.core.bundled_copies import ranges_by_cve

    wanted = ranges_by_cve()
    changed = 0
    for cve_id, ranges in wanted.items():
        row = session.get(Cve, cve_id)
        if row is None:
            continue
        merged = _merged_ranges(row.affected_ranges, ranges)
        if len(merged) != len(row.affected_ranges or []):
            row.affected_ranges = merged
            changed += 1
    if changed:
        log.info("CVE ranges: %d record(s) took a carrier's own fix", changed)
    return changed


def restore_kev_filings(session: Session) -> int:
    """Give a KEV filing back the vendor GitHub's no-product copy took from it.

    Until the upsert stopped it, GitHub's copy of a CVE outside
    every package ecosystem - vendor "GitHub Advisory", no product - re-filed
    rows that named one, and the product stayed: Weaver's E-cology read
    "GitHub Advisory E-cology", Chanjet's CRM "GitHub Advisory CRM". GitHub
    files no product under that vendor, so a row pairing them was re-filed,
    and the KEV feeds, which do not send an old entry again, never mend it.
    Returns how many rows changed."""
    rows = session.execute(
        select(Cve, KevEntry).join(KevEntry, KevEntry.cve_id == Cve.cve_id)
        .where(Cve.vendor == "GitHub Advisory", Cve.product.is_not(None), Cve.product != "")
    ).all()
    fixed = 0
    for cve, entry in rows:
        if not entry.vendor:
            continue
        cve.vendor = entry.vendor
        cve.product = entry.product or cve.product
        cve.origin = "kev" if entry.source == "cisa" else entry.source
        fixed += 1
    if fixed:
        log.info("CVE filing: %d KEV record(s) given back their vendor", fixed)
    return fixed


def _store_kev(session: Session, entries: list[dict], source: str = "cisa") -> None:
    """Upsert exploited-vulnerability entries, without letting a wider source
    overwrite a narrower one.

    CISA's catalogue is the conservative claim: a government confirmation
    against a federal-relevant product. VulnCheck's is broader and earlier. Both
    make `on_kev` true, which is why the second was added - but if VulnCheck
    were allowed to overwrite a CISA row, the board would quietly restate a
    confirmed finding as a third-party report, and the analyst defending a
    ticket would be holding the weaker citation.
    """
    for e in entries:
        row = session.get(KevEntry, e["cve_id"])
        if row is None:
            session.add(KevEntry(**e, source=source))
            continue
        if row.source == "cisa" and source != "cisa":
            # Already confirmed by the stricter catalogue. Nothing to add.
            continue
        for k, v in e.items():
            setattr(row, k, v)
        row.source = source


def _history_candidates(session: Session, limit: int = 80) -> list[str]:
    """CVEs worth 30 days of EPSS history: the ones that reached the board.

    Pulling a time series for every CVE we have ever seen would be thousands of
    requests. The movers panel only ever shows what is actionable, so that is
    what gets backfilled.
    """
    kev_tracked = list(
        session.execute(
            select(Cve.cve_id).join(KevEntry, KevEntry.cve_id == Cve.cve_id)
        ).scalars()
    )
    actioned = list(
        session.execute(
            select(Item.cve_id)
            .join(ItemDisposition, ItemDisposition.item_id == Item.id)
            .where(
                Item.cve_id.is_not(None),
                ItemDisposition.disposition == Disposition.ACTIONED.value,
            )
        ).scalars()
    )
    return list(dict.fromkeys([*kev_tracked, *actioned]))[:limit]


def _collect_epss(session: Session) -> None:
    """Append EPSS for every CVE we track. Never overwrites history."""
    tracked = list(session.execute(select(Cve.cve_id)).scalars())

    # Only backfill history for CVEs that have none yet - one run, then daily.
    have_history = {
        cve for (cve,) in session.execute(
            select(EpssScore.cve_id).group_by(EpssScore.cve_id).having(func.count() > 1)
        ).all()
    }
    history_for = [c for c in _history_candidates(session) if c not in have_history]

    collector = EpssCollector(cve_ids=tracked, history_for=history_for)
    src = _source_row(session, collector)
    try:
        collector.fetch()
    except Exception as exc:
        src.last_run_at = _utcnow()
        src.last_status = "error"
        src.last_error = for_people(exc)
        _note_run(session, src)
        log.error("EPSS failed: %s", exc)
        return

    existing = {
        (cve, as_of)
        for cve, as_of in session.execute(
            select(EpssScore.cve_id, EpssScore.as_of_date)
        ).all()
    }
    added = 0
    for row in collector.scores:
        key = (row["cve_id"], row["as_of_date"])
        if key in existing:
            continue
        existing.add(key)
        session.add(EpssScore(**row))
        added += 1

    src.last_run_at = _utcnow()
    src.last_status = "ok"
    src.last_error = None
    src.last_item_count = added
    _note_run(session, src)
    log.info("EPSS: %d new score row(s)", added)


if __name__ == "__main__":  # python -m app.jobs.collect
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from app.db import init_db, session_scope

    init_db()
    with session_scope() as s:
        result = run(s)
    for k, v in result.items():
        print(f"{k:>12}: {v}")
