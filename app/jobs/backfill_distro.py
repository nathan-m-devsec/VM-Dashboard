"""Reach back past the 7-day window for distro advisories.

The three distro collectors run on `collect_window_days`, which is 7. That
leaves the board's distro coverage almost exactly backwards from where risk
lives:

    CVEs carrying distro ranges, by year
    2026: 2,343   2025: 15   2024: 4   2023: 2   2022: 1   2021: 1

A host that patched last week can be judged. A host that has not patched in a
year - the actual exposure - has its fix in an advisory older than the window,
so we hold no range for it and cannot decide. Same shape as the NVD gap that
backfill_history.py exists to close.

ENRICHMENT ONLY, like backfill_cpe_update: it adds affected_ranges to CVEs the
board already tracks and never introduces one. A distro advisory naming a CVE
nobody here has is not evidence that the CVE matters to this estate.

    python -m app.jobs.backfill_distro --since-year 2023
    python -m app.jobs.backfill_distro --sources redhat,ubuntu

Idempotent and resumable: an advisory whose CVEs already carry ranges for that
platform is skipped without fetching anything, so a bounded run can simply be
repeated until it stops making progress.
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors import rpm
from app.collectors.amazon_linux import FEEDS as ALAS_FEEDS
from app.collectors.alas_cache import AlasCache
from app.collectors.amazon_linux import ITEM, TITLE, AmazonLinuxCollector, _field
from app.collectors.base import Collector
from app.collectors.redhat import RedHatCollector
from app.collectors.ubuntu import NOTICES
from app.collectors.ubuntu import PAGE_SIZE as USN_PAGE_SIZE
from app.collectors.ubuntu import UbuntuCollector
from app.jobs.collect import _merged_ranges, estate_product_keys
from app.models import Cve

log = logging.getLogger("exposurewall.backfill.distro")

DEFAULT_SINCE_YEAR = 2023

# Amazon needs one page fetch per advisory, so it is the only source with a
# hard ceiling. Red Hat and Ubuntu paginate their whole history cheaply.
DEFAULT_MAX_PAGE_FETCHES = 600

CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


class _Fetcher(Collector):
    """Just the retrying HTTP client from Collector, with no feed of its own."""

    name = "distro backfill"
    lane = "vendor_advisory"

    def fetch(self):  # pragma: no cover - never used
        return []


def _apply(session: Session, cve_id: str, ranges: list[dict], stats: Counter,
           estate_products: set[str] | None = None) -> None:
    row = session.get(Cve, cve_id)
    if row is None:
        stats["skipped_not_on_board"] += 1
        return
    before = len(row.affected_ranges or [])
    merged = _merged_ranges(row.affected_ranges, ranges, estate_products)
    if len(merged) == before:
        stats["already_had_them"] += 1
        return
    row.affected_ranges = merged
    stats["cves_enriched"] += 1
    stats["ranges_added"] += len(merged) - before


def _platforms_held(row: Cve) -> set[str]:
    return {r.get("platform") for r in (row.affected_ranges or []) if r.get("platform")}


# ---------------------------------------------------------------- Red Hat


def backfill_redhat(session: Session, http: _Fetcher, known: set[str],
                    since_year: int, stats: Counter, estate: set[str]) -> None:
    after = f"{since_year}-01-01"
    page = 1
    while True:
        payload = http.get(RedHatCollector.url, params={
            "after": after, "per_page": 1000, "page": page})
        advisories = payload or []
        if not advisories:
            break
        for adv in advisories:
            cves = [c.upper() for c in (adv.get("CVEs") or []) if c]
            wanted = [c for c in cves if c in known]
            if not wanted:
                continue
            ranges = rpm.ranges("Red Hat", adv.get("released_packages") or [])
            if not ranges:
                continue
            for cve_id in wanted:
                _apply(session, cve_id, ranges, stats, estate)
        stats["redhat_advisories"] += len(advisories)
        log.info("Red Hat page %d: %d advisory(ies), %s CVE(s) enriched so far",
                 page, len(advisories), f"{stats['cves_enriched']:,}")
        session.commit()
        page += 1


# ---------------------------------------------------------------- Ubuntu


def backfill_ubuntu(session: Session, http: _Fetcher, known: set[str],
                    since_year: int, stats: Counter, estate: set[str]) -> None:
    offset = 0
    while True:
        payload = http.get(NOTICES, params={
            "limit": USN_PAGE_SIZE, "offset": offset})
        notices = (payload or {}).get("notices") or []
        if not notices:
            break

        reached_the_end = False
        for notice in notices:
            published = (notice.get("published") or "")[:4]
            if published.isdigit() and int(published) < since_year:
                reached_the_end = True
                continue
            cves = [c.upper() for c in (notice.get("cves_ids") or []) if c]
            wanted = [c for c in cves if c in known]
            if not wanted:
                continue
            ranges = UbuntuCollector._ranges(notice)
            if not ranges:
                continue
            for cve_id in wanted:
                _apply(session, cve_id, ranges, stats, estate)
        stats["ubuntu_notices"] += len(notices)
        offset += len(notices)
        if offset % 400 == 0:
            log.info("USN offset %d: %s CVE(s) enriched so far",
                     offset, f"{stats['cves_enriched']:,}")
            session.commit()
        if reached_the_end:
            break
    session.commit()


# ---------------------------------------------------------------- Amazon


def backfill_amazon(session: Session, http: _Fetcher, known: set[str],
                    since_year: int, stats: Counter, budget: int,
                    estate: set[str], rebuild: bool = False) -> None:
    """The only source that costs a request per advisory.

    The RSS carries each advisory's CVEs, so an advisory that cannot help this
    board is discarded BEFORE its page is fetched - which is what makes a
    bounded run reach anything at all.
    """
    cache = AlasCache()
    # Everything below runs under `finally`, because the budget check
    # returns from the middle of two nested loops and cache.save() sits
    # after them. It never ran on a bounded run - so the 600 pages a run
    # fetched were thrown away, and "re-run to continue" re-fetched the
    # identical 600 and made no progress. The budget comment two screens
    # down says a cached advisory is free; that was only true if the
    # cache had been written.
    try:
        for release, feed in ALAS_FEEDS.items():
            try:
                body = http.get(feed, expect="text")
            except Exception as exc:
                log.warning("ALAS %s feed unreadable: %s", release, str(exc)[:120])
                continue

            for block in ITEM.findall(body or ""):
                if budget <= 0:
                    log.info("Amazon: page budget spent, re-run to continue")
                    return
                title = TITLE.match(_field(block, "title"))
                link = _field(block, "link")
                if not title or not link:
                    continue
                try:
                    when = parsedate_to_datetime(_field(block, "pubDate"))
                except (TypeError, ValueError):
                    continue
                if when.year < since_year:
                    continue

                cves = sorted({c.upper() for c in CVE.findall(block)})
                wanted = [c for c in cves if c in known]
                if not wanted:
                    continue
                # Skip without fetching if every CVE already carries Amazon ranges.
                #
                # `rebuild` turns that off, for when the ranges already held are
                # the wrong SHAPE rather than missing: the fix used to be stored
                # truncated at the stream tag, which threw away the rebuild
                # counter Amazon orders builds by. Cheap to re-derive - the ALAS
                # cache holds the parsed builds, so nothing is re-fetched unless
                # the cache misses.
                if not rebuild and all(
                        any(p.startswith("amzn") for p in _platforms_held(session.get(Cve, c)))
                        for c in wanted if session.get(Cve, c) is not None):
                    stats["amazon_pages_skipped"] += 1
                    continue

                published = when.isoformat()
                builds = cache.get(title.group("id"), published)
                if builds is None:
                    try:
                        page = http.get(link, expect="text")
                    except Exception as exc:
                        log.warning("ALAS page unreadable: %s", str(exc)[:120])
                        continue
                    builds = AmazonLinuxCollector._builds(page)
                    cache.put(title.group("id"), published, builds)
                    # Only a real fetch costs budget. A cached advisory is free, so
                    # a repeated bounded run keeps making progress instead of
                    # re-spending its allowance on pages it already read.
                    budget -= 1
                    stats["amazon_pages_fetched"] += 1
                else:
                    stats["amazon_pages_cached"] += 1
                ranges = rpm.ranges("Amazon", builds)
                if not ranges:
                    continue
                for cve_id in wanted:
                    _apply(session, cve_id, ranges, stats, estate)
                if stats["amazon_pages_fetched"] and stats["amazon_pages_fetched"] % 50 == 0:
                    log.info("Amazon: %d page(s) fetched, %s CVE(s) enriched so far",
                             stats["amazon_pages_fetched"], f"{stats['cves_enriched']:,}")
                    session.commit()
    finally:
        cache.save()
        session.commit()



# ---------------------------------------------------------------- the job


def run(session: Session, since_year: int = DEFAULT_SINCE_YEAR,
        sources: tuple[str, ...] = ("redhat", "ubuntu", "amazon"),
        max_page_fetches: int = DEFAULT_MAX_PAGE_FETCHES,
        rebuild: bool = False) -> dict:
    known = set(session.execute(select(Cve.cve_id)).scalars())
    log.info("backfilling distro advisories since %s against %s CVE(s) on the board",
             since_year, f"{len(known):,}")

    stats: Counter[str] = Counter()
    estate = estate_product_keys(session)
    log.info("keeping only ranges for the %s product(s) the estate runs",
             f"{len(estate):,}")
    http = _Fetcher()
    if "redhat" in sources:
        backfill_redhat(session, http, known, since_year, stats, estate)
    if "ubuntu" in sources:
        backfill_ubuntu(session, http, known, since_year, stats, estate)
    if "amazon" in sources:
        backfill_amazon(session, http, known, since_year, stats, max_page_fetches,
                        estate, rebuild=rebuild)
    session.commit()
    return dict(stats)


if __name__ == "__main__":  # python -m app.jobs.backfill_distro
    import argparse

    from app.db import init_db, session_scope

    parser = argparse.ArgumentParser(description="Backfill distro advisory ranges")
    parser.add_argument("--since-year", type=int, default=DEFAULT_SINCE_YEAR)
    parser.add_argument("--sources", default="redhat,ubuntu,amazon")
    parser.add_argument("--max-page-fetches", type=int, default=DEFAULT_MAX_PAGE_FETCHES)
    parser.add_argument("--rebuild", action="store_true",
                        help="re-derive ranges already held (after a format change)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        out = run(s, since_year=args.since_year,
                  sources=tuple(x.strip() for x in args.sources.split(",")),
                  max_page_fetches=args.max_page_fetches,
                  rebuild=args.rebuild)
    for key, value in sorted(out.items()):
        print(f"  {key:26}: {value:,}")
