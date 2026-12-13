"""ransomware.live - leak-site activity, aggregated to sector level.

GUARDRAIL 2. This feed publishes the names, domains and extortion text of real
organisations that criminal groups CLAIM to have breached. A claim on a leak
site is not a verified fact, and a screenshot of this wall naming a real
company as breached could libel them.

So the collector never stores a victim name, domain, description, screenshot
or claim URL. It aggregates each run to (group, sector, country, count) and
emits one item per bucket. The threat-landscape signal - who is being hit, in
what sector, where - survives intact; the accusation does not.

The redaction happens here, at the collector, so a name cannot reach the
database at all. Do not "temporarily" widen this.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, timedelta

from app.collectors.base import Collector, RawItem, parse_dt
from app.config import settings

API = "https://api.ransomware.live/v2/recentvictims"

# Sectors close enough to the organisation to be worth a line on the board.
NEAR_SECTORS = {
    "software", "information technology", "it services", "technology",
    "financial services", "insurance", "business services", "telecommunications",
    "professional services", "consulting",
}

# Fields that must never be persisted. Asserted against below.
FORBIDDEN = ("victim", "domain", "description", "claim_url", "screenshot", "press", "url")


class RansomwareLiveCollector(Collector):
    name = "ransomware.live (aggregated)"
    lane = "situational"
    kind = "json"
    url = API

    def fetch(self) -> list[RawItem]:
        payload = self.get(API)
        if not isinstance(payload, list):
            return []

        cutoff = datetime.utcnow() - timedelta(days=max(settings.collect_window_days, 1) * 4)

        buckets: Counter[tuple[str, str, str]] = Counter()
        latest: dict[tuple[str, str, str], datetime] = {}

        for row in payload:
            discovered = parse_dt(row.get("discovered")) or parse_dt(row.get("attackdate"))
            if discovered and discovered < cutoff:
                continue
            group = (row.get("group") or "unattributed").strip().lower()
            sector = (row.get("activity") or "Unspecified sector").strip()
            country = (row.get("country") or "??").strip().upper()
            key = (group, sector, country)
            buckets[key] += 1
            if discovered and (key not in latest or discovered > latest[key]):
                latest[key] = discovered

        items: list[RawItem] = []
        for (group, sector, country), count in buckets.most_common(40):
            near = sector.lower() in NEAR_SECTORS
            digest = hashlib.sha256(f"{group}|{sector}|{country}".encode()).hexdigest()[:12]
            plural = "claims" if count != 1 else "claim"
            items.append(
                RawItem(
                    # Deterministic per bucket, so repeat runs update rather than duplicate.
                    external_id=f"rlive-{digest}",
                    title=(
                        f"Leak-site activity: {count} {plural} against {sector} "
                        f"organisations in {country}"
                    ),
                    summary=(
                        f"The {group} leak site posted {count} unverified extortion {plural} "
                        f"against organisations in the {sector} sector, {country}, in the "
                        f"current window. "
                        + (
                            "This sector overlaps the organisation's own and its supplier base, so it is "
                            "situational context worth reading."
                            if near
                            else "Recorded for landscape trend only."
                        )
                        + " Victim names, domains and extortion text are discarded at "
                        "collection: a leak-site claim is an accusation, not a finding."
                    ),
                    url="https://www.ransomware.live/",
                    published_at=latest.get((group, sector, country)),
                    cve_id=None,
                    extra={
                        "vendor": None,
                        "product": None,
                        "group": group,
                        "sector": sector,
                        "country": country,
                        "claim_count": count,
                        "near_sector": near,
                        "redacted": True,
                        "origin": "ransomware.live",
                    },
                )
            )

        _assert_redacted(items)
        return items


def _assert_redacted(items: list[RawItem]) -> None:
    """Fail loudly rather than let an identifying field slip through."""
    for item in items:
        for field in FORBIDDEN:
            if field in item.extra:
                raise AssertionError(
                    f"ransomware.live collector leaked '{field}' - guardrail 2 violated"
                )
