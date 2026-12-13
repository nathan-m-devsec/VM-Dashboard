"""Amazon Linux ALAS - the amzn2 / amzn2023 gap, wired.

None of it reached the board: NVD does not publish Amazon's package builds, so
there was nothing to compare an installed `4.14.355-284.741.amzn2` against.

Amazon publishes no usable machine-readable index - the ALAS JSON and OVAL
endpoints both answer 403 - but the per-release RSS feed is open, and each
advisory page lists the fixed builds in ordinary NVR form. So: read the feed,
keep the advisories inside the collection window, and fetch only those pages.

That is ~150 page requests a run against ~6,400 published advisories, which is
why the window filter is applied BEFORE any page is fetched.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from app.collectors import rpm
from app.collectors.alas_cache import AlasCache
from app.collectors.base import Collector, RawItem
from app.config import settings

log = logging.getLogger("exposurewall.collect")

# One feed per release the estate actually runs. Adding a release is one line.
FEEDS = {
    "AL2023": "https://alas.aws.amazon.com/AL2023/alas.rss",
    "AL2": "https://alas.aws.amazon.com/AL2/alas.rss",
}

ITEM = re.compile(r"<item>(.*?)</item>", re.S)
FIELD = {
    tag: re.compile(rf"<{tag}>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</{tag}>", re.S)
    for tag in ("title", "link", "pubDate", "description")
}
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# "ALAS2023-2026-2070 (important): iperf3"
TITLE = re.compile(r"^(?P<id>ALAS[\w-]*)\s*\((?P<severity>[^)]*)\)\s*:\s*(?P<package>.*)$")
TAGS = re.compile(r"<[^>]+>")

# The advisory page lists builds under "New Packages", one per architecture.
NVR_ON_PAGE = re.compile(r"[A-Za-z0-9._+-]+-[0-9][^\s<]*\.(?:x86_64|aarch64|noarch|i686|src)")

# A page fetch per advisory in the window. Bounded so a feed that suddenly
# publishes a year of history cannot turn one run into thousands of requests.
MAX_ADVISORIES = 400


def _field(block: str, tag: str) -> str:
    match = FIELD[tag].search(block)
    return TAGS.sub(" ", match.group(1)).strip() if match else ""


class AmazonLinuxCollector(Collector):
    name = "Amazon Linux ALAS"
    lane = "vendor_advisory"
    kind = "rss"
    url = FEEDS["AL2023"]
    follow_hosts = ("alas.aws.amazon.com",)    # advisory links

    def fetch(self) -> list[RawItem]:
        cutoff = datetime.now(timezone.utc) - timedelta(
            days=max(settings.collect_window_days, 1))

        recent: list[tuple[str, str, str, str, list[str]]] = []
        for release, feed in FEEDS.items():
            try:
                body = self.get(feed, expect="text")
            except Exception as exc:      # one release must not lose the other
                log.warning("ALAS %s feed unreadable: %s", release, str(exc)[:120])
                continue
            recent.extend(self._recent(body, release, cutoff))

        recent.sort(key=lambda r: r[3], reverse=True)
        recent = recent[:MAX_ADVISORIES]
        log.info("ALAS: %d advisory page(s) inside the %dd window",
                 len(recent), settings.collect_window_days)

        cache = AlasCache()
        items: list[RawItem] = []
        fetched = cached = 0
        for advisory_id, package, link, published, cves in recent:
            builds = cache.get(advisory_id, published)
            if builds is None:
                try:
                    page = self.get(self.followed(link), expect="text")
                except Exception as exc:
                    log.warning("ALAS %s page unreadable: %s", advisory_id, str(exc)[:120])
                    continue
                builds = self._builds(page)
                cache.put(advisory_id, published, builds)
                fetched += 1
            else:
                cached += 1
            ranges = rpm.ranges("Amazon", builds)
            if not ranges or not cves:
                # No fixed builds, or nothing to attach them to. An advisory we
                # cannot turn into a comparison is not worth a row.
                continue
            items.append(RawItem(
                external_id=advisory_id,
                title=f"{advisory_id} - {package} security update on Amazon Linux",
                summary=(
                    f"Amazon published {advisory_id} covering {len(cves)} CVE(s) "
                    f"across {len(ranges)} package build(s). Arrived from the ALAS "
                    "feed, not from a news feed."
                ),
                url=link,
                published_at=_naive(published),
                cve_id=cves[0],
                extra={
                    "vendor": "Amazon",
                    "product": rpm.headline_product(package, ranges),
                    "advisory_id": advisory_id,
                    "cves": cves,
                    "affected_ranges": ranges,
                    # Same SHAPE as Red Hat - one advisory, many CVEs, ranges
                    # carrying the packages - but its own vendor.
                    "origin": "amazon",
                },
            ))
        cache.save()
        log.info("ALAS: %d page(s) fetched, %d served from cache", fetched, cached)
        return items

    # ---------------------------------------------------------------- parsing

    @staticmethod
    def _recent(body: str, release: str, cutoff: datetime):
        """Advisories published inside the window, without fetching any page."""
        for block in ITEM.findall(body or ""):
            title = _field(block, "title")
            match = TITLE.match(title)
            link = _field(block, "link")
            if not match or not link:
                continue
            published = _field(block, "pubDate")
            try:
                when = parsedate_to_datetime(published)
            except (TypeError, ValueError):
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when < cutoff:
                continue
            cves = sorted({c.upper() for c in CVE.findall(block)})
            yield (match.group("id"), match.group("package").strip(),
                   link, when.isoformat(), cves)

    @staticmethod
    def _builds(page: str) -> list[str]:
        """The fixed package builds an advisory page lists."""
        text = TAGS.sub(" ", page or "").replace("&nbsp;", " ")
        return sorted(set(NVR_ON_PAGE.findall(text)))


def _naive(iso: str) -> datetime | None:
    try:
        return datetime.fromisoformat(iso).astimezone(timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError):
        return None
