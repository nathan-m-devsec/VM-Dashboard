"""CISA Known Exploited Vulnerabilities catalogue.

Static JSON, no auth. Every entry is upserted into kev_entry; recent additions
also become intake items on the kev_epss lane, which never drops.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from app.collectors.base import Collector, RawItem
from app.config import settings

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KevCollector(Collector):
    name = "CISA KEV"
    lane = "kev_epss"
    kind = "json"
    url = FEED

    def __init__(self) -> None:
        self.entries: list[dict] = []

    def fetch(self) -> list[RawItem]:
        payload = self.get(FEED)
        self.entries = []
        items: list[RawItem] = []

        # Recent additions become items; the whole catalogue is still stored.
        cutoff = date.today() - timedelta(days=max(settings.collect_window_days, 1) * 4)

        for v in payload.get("vulnerabilities", []):
            cve_id = v.get("cveID")
            if not cve_id:
                continue
            added = _d(v.get("dateAdded"))
            self.entries.append(
                {
                    "cve_id": cve_id,
                    "vendor": v.get("vendorProject"),
                    "product": v.get("product"),
                    "name": v.get("vulnerabilityName"),
                    "date_added": added,
                    "due_date": _d(v.get("dueDate")),
                    "known_ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower()
                    == "known",
                }
            )
            if added and added >= cutoff:
                items.append(
                    RawItem(
                        external_id=cve_id,
                        title=f"{v.get('vendorProject')} {v.get('product')}: "
                        f"{v.get('vulnerabilityName')}",
                        summary=(v.get("shortDescription") or "")
                        + f" Required action: {v.get('requiredAction') or 'see catalogue'}.",
                        url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                        published_at=datetime.combine(added, datetime.min.time()),
                        cve_id=cve_id,
                        extra={
                            "vendor": v.get("vendorProject"),
                            "product": v.get("product"),
                            "kev": True,
                            "origin": "kev",
                        },
                    )
                )

        return items


def _d(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None
